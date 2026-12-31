"""Offline Trivy lab policy tests and opt-in official engine/DB gate."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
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
from magi_sec.adapters.trivy_lab import (
    ADVISORY, ENGINE_VERSION, FIXTURES, _database, _verify_scan, run_trivy_lab,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation

KEY = bytes(range(32))
OTHER = "TEST-SYNTHETIC-ADVISORY"  # parser-test-only identifier


def encode(value):
    return json.dumps(value).encode()


def fixture_scan(fixture):
    ids = [ADVISORY, OTHER] if fixture.expected_match else [OTHER]
    package = {"ID": "requests@" + fixture.version, "Name": "requests", "Version": fixture.version,
               "Identifier": {"PURL": fixture.purl}}
    return {"SchemaVersion": 2, "Trivy": {"Version": ENGINE_VERSION},
            "ArtifactName": fixture.filename, "ArtifactType": "cyclonedx",
            "Results": [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
                         "Packages": [package], "Vulnerabilities": [
                             {"VulnerabilityID": ident, "PkgName": "requests", "InstalledVersion": fixture.version,
                              "PkgID": package["ID"], "PkgIdentifier": {"PURL": fixture.purl},
                              "Severity": "MEDIUM", "FixedVersion": "2.33.0", "Status": "fixed",
                              "Description": "PRIVATE-SYNTHETIC-PROSE"} for ident in ids]}]}


def fake_cache(root, *, age=0):
    path = root / "source-cache/db"
    path.mkdir(parents=True)
    now = datetime.now(UTC)
    (path / "metadata.json").write_bytes(encode({"Version": 2, "UpdatedAt": (now - timedelta(days=age)).isoformat(),
                                                "NextUpdate": (now + timedelta(hours=8)).isoformat()}))
    (path / "trivy.db").write_bytes(b"synthetic-database-mock-only")
    return path.parent


def fake_run(destination, cache, *, results=None):
    with patch("magi_sec.adapters.trivy_lab.sys.platform", "linux"), \
            patch("magi_sec.adapters.trivy_lab.platform.machine", return_value="x86_64"), \
            patch("magi_sec.adapters.trivy_lab._binary", return_value="/trusted/trivy"), \
            patch("magi_sec.adapters.trivy_lab.bounded_process", side_effect=results or [
                ProcessResult(0, encode(fixture_scan(f))) for f in FIXTURES]) as process:
        receipt = run_trivy_lab(destination, KEY, "round", cache_dir=cache)
        return receipt, process.call_args_list


class TrivyLabTests(unittest.TestCase):
    def test_requires_exact_advisory_and_inventory_for_both_cases(self):
        for fixture in FIXTURES:
            for mutate in (
                lambda d: d.update(SchemaVersion=True),
                lambda d: d.update(Trivy={"Version": "bad"}),
                lambda d: d.update(ArtifactName="outside.json"),
                lambda d: d.update(ArtifactType="image"),
                lambda d: d.update(Results=[]),
                lambda d: d["Results"][0].update(Type="pip"),
                lambda d: d["Results"][0].update(Packages=[]),
                lambda d: d["Results"][0]["Packages"][0].update(Version="0"),
                lambda d: d["Results"][0]["Packages"][0]["Identifier"].update(PURL="wrong"),
                lambda d: d["Results"][0]["Vulnerabilities"][0].update(PkgName="wrong"),
                lambda d: d["Results"][0]["Vulnerabilities"].append(d["Results"][0]["Vulnerabilities"][0]),
                lambda d: d["Results"][0].update(Secrets=[{"match": "PRIVATE"}]),
            ):
                with self.subTest(case=fixture.case_id, mutate=mutate):
                    data = fixture_scan(fixture)
                    mutate(data)
                    with self.assertRaises(DetectorInputError):
                        _verify_scan(encode(data), fixture)
        affected, patched = FIXTURES
        data = fixture_scan(affected)
        data["Results"][0]["Vulnerabilities"].pop(0)
        with self.assertRaises(DetectorInputError):
            _verify_scan(encode(data), affected)
        data = fixture_scan(patched)
        data["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"] = ADVISORY
        with self.assertRaises(DetectorInputError):
            _verify_scan(encode(data), patched)
        data["Results"][0].pop("Vulnerabilities")
        self.assertEqual(_verify_scan(encode(data), patched), [])

    def test_snapshot_rejects_stale_missing_symlink_and_invalid_metadata(self):
        for kind in ("stale", "missing", "symlink", "invalid", "future", "size", "db-directory-link"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cache = fake_cache(root, age=8 if kind == "stale" else 0)
                file = cache / "db/trivy.db"
                meta = cache / "db/metadata.json"
                if kind == "missing":
                    file.unlink()
                elif kind == "symlink":
                    file.unlink()
                    file.symlink_to(meta)
                elif kind == "invalid":
                    meta.write_bytes(b'{"Version":2,"Version":2}')
                elif kind == "future":
                    data = json.loads(meta.read_bytes())
                    data["UpdatedAt"] = (datetime.now(UTC) + timedelta(days=1)).isoformat()
                    meta.write_bytes(encode(data))
                elif kind == "size":
                    meta.write_bytes(b"x" * 16385)
                elif kind == "db-directory-link":
                    (cache / "db").rename(cache / "elsewhere")
                    (cache / "db").symlink_to(cache / "elsewhere", target_is_directory=True)
                with self.assertRaises(DetectorInputError):
                    _database(cache, root / "private", datetime.now(UTC))

    def test_fixed_invocation_and_every_match_handed_off_as_unvalidated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = fake_cache(root)
            original = {p.name: p.read_bytes() for p in (cache / "db").iterdir()}
            with patch.dict(os.environ, {"TRIVY_USERNAME": "PRIVATE-AUTH", "HTTPS_PROXY": "PRIVATE-PROXY"}):
                receipt, calls = fake_run(root / "bundle", cache)
            self.assertEqual(len(calls), 2)
            for call, fixture in zip(calls, FIXTURES, strict=True):
                argv = call.args[0]
                self.assertEqual(argv[-2:], ["--", fixture.filename])
                self.assertEqual(argv[argv.index("--scanners") + 1], "vuln")
                self.assertEqual(argv[argv.index("--cache-dir") + 1], str(call.kwargs["cwd"] / "cache"))
                for flag in ("--offline-scan", "--skip-db-update", "--skip-java-db-update", "--disable-telemetry",
                             "--skip-version-check", "--skip-vex-repo-update", "--list-all-pkgs"):
                    self.assertIn(flag, argv)
                self.assertEqual(call.kwargs["timeout"], 40)
                self.assertEqual(call.kwargs["stdin"], b"")
                self.assertNotIn("TRIVY_USERNAME", call.kwargs["env"])
                self.assertNotIn("HTTPS_PROXY", call.kwargs["env"])
                self.assertFalse(call.kwargs["cwd"].exists())
            self.assertEqual(original, {p.name: p.read_bytes() for p in (cache / "db").iterdir()})
            self.assertEqual(receipt["fixture_counts"], {"tested": 2, "matched": 1, "nonmatched": 1})
            self.assertFalse(receipt["database"]["publisher_verified"])
            self.assertEqual(receipt["network_isolation"], "not_attested")
            self.assertEqual(receipt["cases"][1]["candidate_count"], 1)
            manifest = receipt["assessment_manifest"]
            self.assertFalse(manifest["has_warnings"])
            self.assertEqual(len(manifest["requests"]), 3)
            self.assertEqual(manifest["coverage"], "NOT_ATTESTED")
            prepared = load_prepared_assessment(root / "bundle", KEY)
            for _, request in prepared.requests:
                self.assertTrue(all(e.validation is EvidenceValidation.UNVALIDATED for e in request.observations))
            report = collect_assessment(root / "bundle", KEY)
            self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 3)
            exported = json.dumps(receipt) + "".join(p.read_text() for p in (root / "bundle").rglob("*.json"))
            for value in ("PRIVATE-", KEY.hex(), str(cache), "affected.raw.json", "patched.raw.json"):
                self.assertNotIn(value, exported)

    def test_process_and_normalization_failures_do_not_publish_bundle(self):
        malformed = fixture_scan(FIXTURES[0])
        malformed["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = {"invalid": "PRIVATE"}
        for result in (ProcessResult(0, encode(malformed)), ProcessResult(None, error="PRIVATE-TIMEOUT"), ProcessResult(2, b"PRIVATE-ERROR"),
                       ProcessResult(0, b'{}'), ProcessResult(0, b'{"Results":[],"Results":[]}')):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(DetectorInputError) as caught:
                    fake_run(root / "bundle", fake_cache(root), results=[result])
                self.assertNotIn("PRIVATE", str(caught.exception))
                self.assertFalse((root / "bundle").exists())

    def test_unpinned_binary_rejected_before_scanner_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "untrusted"
            binary.write_bytes(b"not-the-reviewed-binary")
            with patch("magi_sec.adapters.trivy_lab.sys.platform", "linux"), \
                    patch("magi_sec.adapters.trivy_lab.platform.machine", return_value="x86_64"), \
                    patch("magi_sec.adapters.trivy_lab.native_executable", return_value=binary), \
                    patch("magi_sec.adapters.trivy_lab.bounded_process") as process:
                with self.assertRaisesRegex(DetectorInputError, "unsupported Trivy binary"):
                    run_trivy_lab(root / "bundle", KEY, "round", cache_dir=root / "missing-cache")
            process.assert_not_called()
            self.assertFalse((root / "bundle").exists())

    def test_cli_rejects_cross_tool_options(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
            base = ["scanner-lab", "--output-dir", directory + "/bundle", "--round-id", "round"]
            for options in (["--tool", "semgrep", "--trivy-bin", "x"],
                            ["--tool", "trivy", "--allow-local-http"], ["--tool", "trivy"]):
                with redirect_stderr(StringIO()), redirect_stdout(StringIO()):
                    self.assertEqual(main(base + options), 2)


REAL_BIN, REAL_CACHE = os.environ.get("MAGI_TEST_TRIVY_BIN"), os.environ.get("MAGI_TEST_TRIVY_CACHE_DIR")


@unittest.skipUnless(REAL_BIN or REAL_CACHE, "optional pinned Trivy binary and DB not selected")
class RealTrivyLabTests(unittest.TestCase):
    def test_real_cli_to_sealed_review_bundle(self):
        self.assertTrue(REAL_BIN and REAL_CACHE, "provide both Trivy integration variables")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            out, err = StringIO(), StringIO()
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                    redirect_stdout(out), redirect_stderr(err):
                code = main(["scanner-lab", "--tool", "trivy", "--output-dir", str(destination),
                             "--round-id", "round", "--trivy-bin", REAL_BIN, "--trivy-cache-dir", REAL_CACHE])
            self.assertEqual(code, 0, err.getvalue())
            receipt = json.loads(out.getvalue())
            self.assertEqual(receipt["fixture_counts"], {"tested": 2, "matched": 1, "nonmatched": 1})
            n = sum(case["candidate_count"] for case in receipt["cases"])
            self.assertEqual(len(receipt["assessment_manifest"]["requests"]), n)
            self.assertEqual(collect_assessment(destination, KEY)["counts"]["finding_statuses"]["INCONCLUSIVE"], n)
