"""Fixed Semgrep lab boundary and opt-in real CE acceptance test."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_workspace import collect_assessment, load_prepared_assessment
from magi_sec.adapters.process import ProcessResult
from magi_sec.adapters.semgrep_lab import ENGINE_VERSION, FIXTURES, _verify_scan, run_semgrep_lab
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation

KEY = bytes(range(32))


def fixture_scan() -> dict:
    """Minimal JSON shape observed from Semgrep CE 1.190.0, with fake prose."""
    return {
        "version": ENGINE_VERSION, "errors": [], "paths": {"scanned": [f.path for f in FIXTURES]},
        "results": [{
            "check_id": f.rule_id, "path": f.path,
            "start": {"line": 2, "col": 1}, "end": {"line": 2, "col": 20},
            "extra": {"severity": "WARNING", "engine_kind": "OSS", "validation_state": "NO_VALIDATOR",
                      "metadata": {"category": "security"}, "message": "PRIVATE-SYNTHETIC-PROSE",
                      "lines": "PRIVATE-SYNTHETIC-LINES"},
        } for f in FIXTURES if f.expected_match],
    }


def encode(value: dict) -> bytes:
    return json.dumps(value).encode()


def run_fake(destination: Path, data: dict | None = None, *, version: ProcessResult | None = None,
             scan: ProcessResult | None = None):
    with patch("magi_sec.adapters.semgrep_lab.sys.platform", "linux"), \
            patch("magi_sec.adapters.semgrep_lab._trusted_executable", return_value="/trusted/semgrep"), \
            patch("magi_sec.adapters.semgrep_lab.bounded_process", side_effect=[
                version or ProcessResult(0, ENGINE_VERSION.encode()),
                scan or ProcessResult(0, encode(data if data is not None else fixture_scan())),
            ]) as process:
        result = run_semgrep_lab(destination, KEY, "round")
        return result, process.call_args_list


class SemgrepLabTests(unittest.TestCase):
    def test_fixture_verification_requires_explicit_negative_coverage_and_exact_results(self):
        for mutate in (
            lambda d: d.update(version="1.189.0"),
            lambda d: d.update(errors=[{"message": "PRIVATE"}]),
            lambda d: d.update(skipped_rules=["unknown"]),
            lambda d: d["paths"].update(skipped=[{"path": "unknown"}]),
            lambda d: d["paths"]["scanned"].pop(),
            lambda d: d["paths"]["scanned"].append(FIXTURES[0].path),
            lambda d: d["paths"]["scanned"].__setitem__(0, "/outside/private.py"),
            lambda d: d["results"].pop(),
            lambda d: d["results"].append(deepcopy(d["results"][0])),
            lambda d: d["results"][0].update(path=FIXTURES[1].path),
            lambda d: d["results"][0].update(check_id="different-rule"),
            lambda d: d["results"][0].update(path=None),
        ):
            with self.subTest(mutate=mutate):
                data = fixture_scan()
                mutate(data)
                with self.assertRaises(DetectorInputError):
                    _verify_scan(encode(data))

    def test_failures_never_prepare_bundle_or_leak_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            for options in (
                {"version": ProcessResult(0, b"1.189.0")},
                {"version": ProcessResult(None, error="PRIVATE-TIMEOUT")},
                {"scan": ProcessResult(None, error="PRIVATE-OUTPUT-LIMIT")},
                {"scan": ProcessResult(2, b"PRIVATE-SCANNER-ERROR")},
                {"scan": ProcessResult(0, b'{"results":[]}')},
                {"scan": ProcessResult(0, b'{"version":"1.190.0","version":"1.190.0"}')},
            ):
                with self.subTest(options=options), self.assertRaises(DetectorInputError) as error:
                    run_fake(destination, **options)
                self.assertNotIn("PRIVATE", str(error.exception))
                self.assertFalse(destination.exists())

    def test_unsupported_secret_result_cannot_pass_lab_normalization(self):
        data = fixture_scan()
        data["results"][0]["extra"]["validation_state"] = "CONFIRMED_VALID"
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            with self.assertRaisesRegex(DetectorInputError, "normalization failed"):
                run_fake(destination, data)
            self.assertFalse(destination.exists())

    def test_fixed_argv_private_workspace_and_unvalidated_assessment_handoff(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            with patch.dict(os.environ, {"SEMGREP_APP_TOKEN": "PRIVATE-AUTH", "HTTPS_PROXY": "PRIVATE-PROXY"}):
                result, calls = run_fake(destination)
            self.assertEqual(len(calls), 2)
            scan = calls[1]
            argv = scan.args[0]
            self.assertEqual(argv[0], "/trusted/semgrep")
            self.assertEqual(argv[argv.index("--") + 1:], [f.path for f in FIXTURES])
            for option in ("--oss-only", "--metrics", "--disable-version-check", "--strict",
                           "--no-git-ignore", "--disable-nosem", "--no-rewrite-rule-ids"):
                self.assertIn(option, argv)
            self.assertEqual(argv[argv.index("--metrics") + 1], "off")
            self.assertEqual(scan.kwargs["timeout"], 30)
            self.assertEqual(scan.kwargs["stdin"], b"")
            env = scan.kwargs["env"]
            self.assertNotIn("SEMGREP_APP_TOKEN", env)
            self.assertNotIn("HTTPS_PROXY", env)
            self.assertEqual(env["HOME"], str(scan.kwargs["cwd"] / "home"))
            self.assertFalse(scan.kwargs["cwd"].exists())
            self.assertEqual(result["fixture_counts"], {"tested": 6, "matched": 3, "nonmatched": 3})
            self.assertEqual(result["network_isolation"], "not_attested")
            self.assertEqual(result["production_coverage"], "NOT_ATTESTED")
            manifest = result["assessment_manifest"]
            self.assertFalse(manifest["has_warnings"])
            self.assertEqual(len(manifest["requests"]), 3)
            self.assertEqual(manifest["sources"][0]["state"], "IMPORTED")
            self.assertEqual(manifest["coverage"], "NOT_ATTESTED")
            prepared = load_prepared_assessment(destination, KEY)
            for _, request in prepared.requests:
                self.assertTrue(all(e.validation is EvidenceValidation.UNVALIDATED for e in request.observations))
            exported = json.dumps(result) + "".join(p.read_text() for p in destination.rglob("*.json"))
            for text in ("PRIVATE-", "shell_enabled.py", "WeakDigest.java", "echo synthetic", "scan.json", KEY.hex()):
                self.assertNotIn(text, exported)
            self.assertFalse((destination / "scan.json").exists())
            report = collect_assessment(destination, KEY)
            self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 9)
            self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 3)

    def test_preflight_rejects_existing_directory_and_invalid_round_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            with patch("magi_sec.adapters.semgrep_lab.sys.platform", "linux"), \
                    patch("magi_sec.adapters.semgrep_lab.bounded_process") as process:
                with self.assertRaises(DetectorInputError):
                    run_semgrep_lab(destination, KEY, "../bad")
                destination.mkdir()
                with self.assertRaises(DetectorInputError):
                    run_semgrep_lab(destination, KEY, "round")
            process.assert_not_called()


REAL_BIN = os.environ.get("MAGI_TEST_SEMGREP_BIN")


@unittest.skipUnless(sys.platform == "linux" and REAL_BIN, "optional pinned real Semgrep CLI not selected")
class RealSemgrepLabTests(unittest.TestCase):
    def test_actual_engine_cli_to_three_review_requests_and_preview(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"

            def invoke(args):
                out, err = StringIO(), StringIO()
                with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                        redirect_stdout(out), redirect_stderr(err):
                    code = main(args)
                self.assertTrue(out.getvalue(), err.getvalue())
                return code, json.loads(out.getvalue())

            code, result = invoke(["scanner-lab", "--tool", "semgrep", "--output-dir", str(destination),
                                   "--round-id", "round", "--semgrep-bin", REAL_BIN])
            self.assertEqual(code, 0)
            self.assertEqual(result["fixture_counts"], {"tested": 6, "matched": 3, "nonmatched": 3})
            self.assertEqual(result["engine_version"], ENGINE_VERSION)
            self.assertEqual(len(result["assessment_manifest"]["requests"]), 3)
            code, report = invoke(["assessment-collect", "--run-dir", str(destination)])
            self.assertEqual(code, 3)
            self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 3)
            with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as adapter:
                code, preview = invoke(["assessment-run", "--run-dir", str(destination),
                                        "--all-candidates", "--client", "codex", "--auditor", "claude",
                                        "--dry-run"])
            adapter.assert_not_called()
            self.assertEqual(code, 0)
            self.assertEqual(preview["planned_sessions"], 9)
