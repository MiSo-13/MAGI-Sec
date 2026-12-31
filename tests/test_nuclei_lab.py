"""Fixed Nuclei execution policy; real HTTP fixture integration is opt-in."""

from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from magi_sec.adapters.assessment_workspace import collect_assessment, load_prepared_assessment
from magi_sec.adapters.nuclei_fixture_worker import (
    ENGINE_SHA256, ENGINE_VERSION, FIXTURE_PATH, FIXTURES, TEMPLATE, TEMPLATE_ID,
    TEMPLATE_SHA256, WORKER_SCHEMA, FixtureHandler, _argv, _serve_once, verify_isolation,
)
from magi_sec.adapters.nuclei_lab import _check_binary, _sandbox_argv, _validate_worker, run_nuclei_lab
from magi_sec.adapters.process import ProcessResult, bounded_process
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation

KEY = bytes(range(32))
POSITIVE = "http://127.0.0.1:18781"
NEGATIVE = "http://127.0.0.1:18782"
PROBE = {"schema_version": WORKER_SCHEMA, "network_isolated": True}


def _encode(data):
    return json.dumps(data).encode()


def _row():
    return {
        "template-id": TEMPLATE_ID, "matcher-name": "fixture-marker",
        "info": {"severity": "info", "description": "PRIVATE-FIXTURE-PROSE"},
        "type": "http", "host": "127.0.0.1:18781", "url": POSITIVE,
        "matched-at": POSITIVE + FIXTURE_PATH, "matcher-status": True,
        "timestamp": "2026-01-01T00:00:00Z",
    }


def _worker(row=None):
    return {
        "schema_version": WORKER_SCHEMA, "network_isolated": True,
        "engine_version": ENGINE_VERSION, "engine_sha256": ENGINE_SHA256,
        "template_sha256": TEMPLATE_SHA256,
        "served": [{"case_id": ident, "requests": 1} for ident, _, _ in FIXTURES],
        "jsonl": json.dumps(row if row is not None else _row()) + "\n",
    }


def _run_mock(destination, *, probe=None, scan=None, allow=True):
    with patch("magi_sec.adapters.nuclei_lab.sys.platform", "linux"), \
            patch("magi_sec.adapters.nuclei_lab.platform.machine", return_value="x86_64"), \
            patch("magi_sec.adapters.nuclei_lab.native_executable", side_effect=lambda name, *args: Path("/trusted") / name), \
            patch("magi_sec.adapters.nuclei_lab._check_binary"), \
            patch("magi_sec.adapters.nuclei_lab.os.readlink", return_value="net:[123]"), \
            patch("magi_sec.adapters.nuclei_lab.bounded_process", side_effect=[
                probe or ProcessResult(0, _encode(PROBE)),
                scan or ProcessResult(0, _encode(_worker())),
            ]) as proc:
        outcome = run_nuclei_lab(destination, KEY, "round", allow_local_http=allow)
        return outcome, proc.call_args_list


class NucleiWorkerTests(unittest.TestCase):
    def test_isolation_requires_distinct_namespace_loopback_only_and_no_capabilities(self):
        caps = "CapEff:\t00000000\nCapPrm:\t00000000\nCapAmb:\t00000000\n"
        with patch("magi_sec.adapters.nuclei_fixture_worker.os.readlink", return_value="net:[2]"), \
                patch("magi_sec.adapters.nuclei_fixture_worker.socket.if_nameindex", return_value=[(1, "lo")]), \
                patch("magi_sec.adapters.nuclei_fixture_worker.Path.read_text", return_value=caps):
            self.assertTrue(verify_isolation("net:[1]"))
            self.assertFalse(verify_isolation("net:[2]"))
            self.assertFalse(verify_isolation("not-a-namespace"))
            with patch("magi_sec.adapters.nuclei_fixture_worker.socket.if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
                self.assertFalse(verify_isolation("net:[1]"))
            with patch("magi_sec.adapters.nuclei_fixture_worker.Path.read_text", return_value=caps.replace("CapEff:\t00000000", "CapEff:\t00000001")):
                self.assertFalse(verify_isolation("net:[1]"))
            with patch("magi_sec.adapters.nuclei_fixture_worker.socket.if_nameindex", side_effect=OSError):
                self.assertFalse(verify_isolation("net:[1]"))

    def test_worker_refuses_scan_before_any_socket_if_isolation_or_template_validation_fails(self):
        from magi_sec.adapters import nuclei_fixture_worker as worker
        with patch.object(worker.sys, "argv", ["worker", "scan", "net:[1]"]), \
                patch.object(worker, "verify_isolation", return_value=False), \
                patch.object(worker, "_scan") as scan:
            self.assertEqual(worker.main(), 2)
            scan.assert_not_called()
        for version_ok, validation_ok in ((False, True), (True, False)):
            with patch.object(worker, "_version_ok", return_value=version_ok), \
                    patch.object(worker, "_validation_ok", return_value=validation_ok), \
                    patch.object(worker.Path, "write_bytes"), \
                    patch.object(worker, "FixtureServer") as server:
                with self.assertRaises(RuntimeError):
                    worker._scan()
                server.assert_not_called()

    def test_binary_digest_invalid_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "wrong-binary"
            file.write_bytes(b"not the pinned binary")
            with self.assertRaisesRegex(DetectorInputError, "unsupported Nuclei binary"):
                _check_binary(file)

    def test_bubblewrap_explicit_network_namespace_and_no_host_paths_or_environment(self):
        args = _sandbox_argv(Path("/trusted/bwrap"), Path("/trusted/nuclei"), Path("/usr/bin/python3.13"), "scan", "net:[1]")
        for flag in ("--unshare-net", "--unshare-user", "--disable-userns", "--unshare-pid",
                     "--cap-drop", "--clearenv", "--die-with-parent"):
            self.assertIn(flag, args)
        self.assertNotIn("--share-net", args)
        self.assertNotIn("--bind", args)
        self.assertNotIn("/etc/resolv.conf", args)
        self.assertNotIn("/etc/hosts", args)
        self.assertNotIn("MAGI_EVIDENCE_HMAC_KEY", args)
        self.assertEqual(args[-3:], ["/magi/nuclei_fixture_worker.py", "scan", "net:[1]"])
        for token in ("-disable-update-check", "-no-interactsh", "-disable-redirects", "-no-httpx",
                      "-no-stdin", "-omit-raw", "-omit-template", "-disable-clustering"):
            self.assertIn(token, _argv())
        self.assertEqual(_argv()[_argv().index("-type") + 1], "http")
        self.assertEqual(_argv()[_argv().index("-rate-limit") + 1], "1")
        self.assertEqual(_argv()[_argv().index("-retries") + 1], "0")
        self.assertIn(b"method: GET", TEMPLATE)
        self.assertNotIn(b"interactsh", TEMPLATE)
        self.assertNotIn(b"code:", TEMPLATE)
        self.assertNotIn(b"raw:", TEMPLATE)
        self.assertEqual(len(FIXTURES), 2)

    def test_server_admits_one_exact_get_and_marker_only_for_positive(self):
        def handler(marker, path=FIXTURE_PATH, host="127.0.0.1:18781", transfer=None):
            item = object.__new__(FixtureHandler)
            item.server = SimpleNamespace(accepted=False, served=False, server_port=18781, has_marker=marker)
            item.path = path
            item.headers = Message()
            item.headers["Host"] = host
            if transfer:
                item.headers["Transfer-Encoding"] = transfer
            item.send_error = Mock()
            item.send_response = Mock()
            item.send_header = Mock()
            item.end_headers = Mock()
            item.wfile = Mock()
            return item

        for marker in (True, False):
            item = handler(marker)
            item.do_GET()
            self.assertTrue(item.server.accepted)
            self.assertTrue(item.server.served)
            item.send_response.assert_called_once_with(200)
            headers = [call.args[0] for call in item.send_header.call_args_list]
            self.assertEqual("X-Magi-Fixture" in headers, marker)
            item.do_GET()
            item.send_error.assert_called_once_with(400)
            self.assertEqual(item.wfile.write.call_count, 1)
        for options in ({"path": "/other"}, {"host": "example.invalid"}, {"transfer": "chunked"}):
            item = handler(True, **options)
            item.do_GET()
            item.send_error.assert_called_once_with(400)
            self.assertFalse(item.server.served)
        server = Mock()
        _serve_once(server)
        server.handle_request.assert_called_once()
        server.server_close.assert_called_once()

    def test_merged_metadata_capture_remains_bounded(self):
        result = bounded_process([sys.executable, "-c", "import sys; print('meta',file=sys.stderr)"],
                                 stdin=b"", env={}, timeout=3, merge_stderr=True)
        self.assertEqual(result.stdout.strip(), b"meta")
        result = bounded_process([sys.executable, "-c", "import sys; print('x'*20000,file=sys.stderr)"],
                                 stdin=b"", env={}, timeout=3, max_output=100, merge_stderr=True)
        self.assertEqual(result.error, "output_limit")


class NucleiLabTests(unittest.TestCase):
    def test_wrong_worker_identity_missing_negative_or_mismatched_template_rejected(self):
        for change in (
            lambda d: d.update(network_isolated=False),
            lambda d: d.update(engine_version="3.11.0"),
            lambda d: d.update(engine_sha256="0" * 64),
            lambda d: d.update(template_sha256="0" * 64),
            lambda d: d["served"].pop(),
            lambda d: d["served"][1].update(requests=True),
            lambda d: d["served"][0].update(requests=2),
            lambda d: d.update(jsonl=""),
            lambda d: d.update(jsonl=d["jsonl"] * 2),
            lambda d: d.update(jsonl="not json"),
            lambda d: d.update(extra="PRIVATE"),
        ):
            data = _worker()
            change(data)
            with self.subTest(change=change), self.assertRaises(DetectorInputError):
                _validate_worker(_encode(data), KEY)
        for change in (
            {"matched-at": NEGATIVE + FIXTURE_PATH},
            {"matched-at": POSITIVE + "/other"},
            {"matched-at": POSITIVE + FIXTURE_PATH + "?foo=bar"},
            {"host": "127.0.0.1:19999"},
            {"template-id": "CVE-2026-99999"},
            {"type": "dns"},
            {"matcher-status": False},
            {"matcher-name": "unexpected"},
            {"info": {"severity": "critical", "classification": {"cve-id": "CVE-2026-99999"}}},
        ):
            row = _row()
            row.update(change)
            with self.subTest(change=change), self.assertRaises(DetectorInputError):
                _validate_worker(_encode(_worker(row)), KEY)

    def test_preflight_without_consent_never_reads_executable_or_launches(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            with patch("magi_sec.adapters.nuclei_lab.native_executable") as native, \
                    patch("magi_sec.adapters.nuclei_lab.bounded_process") as process:
                with self.assertRaisesRegex(DetectorInputError, "allow-local-http"):
                    run_nuclei_lab(destination, KEY, "round")
            self.assertFalse(destination.exists())
            native.assert_not_called()
            process.assert_not_called()

    def test_probe_denial_never_dispatches_scan_or_creates_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            for result in (ProcessResult(None, error="PRIVATE-TIMEOUT"), ProcessResult(1, b"PRIVATE"),
                           ProcessResult(0, _encode({"schema_version": WORKER_SCHEMA, "network_isolated": False})),
                           ProcessResult(0, _encode({"schema_version": WORKER_SCHEMA, "network_isolated": 1})),
                           ProcessResult(0, b"malformed")):
                with patch("magi_sec.adapters.nuclei_lab.sys.platform", "linux"), \
                        patch("magi_sec.adapters.nuclei_lab.platform.machine", return_value="x86_64"), \
                        patch("magi_sec.adapters.nuclei_lab.native_executable", return_value=Path("/trusted/bin")), \
                        patch("magi_sec.adapters.nuclei_lab._check_binary"), \
                        patch("magi_sec.adapters.nuclei_lab.os.readlink", return_value="net:[123]"), \
                        patch("magi_sec.adapters.nuclei_lab.bounded_process", return_value=result) as process:
                    with self.assertRaises(DetectorInputError) as error:
                        run_nuclei_lab(destination, KEY, "round", allow_local_http=True)
                self.assertFalse(destination.exists())
                self.assertNotIn("PRIVATE", str(error.exception))
                self.assertEqual(process.call_count, 1)
                self.assertEqual(process.call_args.args[0][-2], "probe")

    def test_worker_failure_and_invalid_receipt_never_prepare_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            for result in (ProcessResult(None, error="PRIVATE-TIMEOUT"), ProcessResult(2, b"PRIVATE"),
                           ProcessResult(0, _encode(dict(_worker(), jsonl="")))):
                with self.assertRaises(DetectorInputError) as error:
                    _run_mock(destination, scan=result)
                self.assertFalse(destination.exists())
                self.assertNotIn("PRIVATE", str(error.exception))

    def test_synthetic_receipt_handoff_uses_normal_unvalidated_detector_path(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "bundle"
            with patch.dict(os.environ, {"NUCLEI_TOKEN": "PRIVATE", "HTTP_PROXY": "PRIVATE", "MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
                result, calls = _run_mock(destination)
            self.assertEqual(len(calls), 2)
            self.assertEqual([call.args[0][-2] for call in calls], ["probe", "scan"])
            for call in calls:
                self.assertEqual(set(call.kwargs["env"]), {"PATH", "LANG"})
                self.assertEqual(call.kwargs["stdin"], b"")
            self.assertEqual(result["fixture_counts"], {"tested": 2, "matched": 1, "nonmatched": 1})
            self.assertEqual(result["network_isolation"], "loopback_namespace_checked")
            self.assertEqual(result["production_coverage"], "NOT_ATTESTED")
            manifest = result["assessment_manifest"]
            self.assertFalse(manifest["has_warnings"])
            self.assertEqual(len(manifest["requests"]), 1)
            prepared = load_prepared_assessment(destination, KEY)
            for _, req in prepared.requests:
                self.assertTrue(all(e.validation is EvidenceValidation.UNVALIDATED for e in req.observations))
            exported = json.dumps(result) + "".join(p.read_text() for p in destination.rglob("*.json"))
            for forbidden in ("PRIVATE", POSITIVE, NEGATIVE, KEY.hex(), "scan.jsonl"):
                self.assertNotIn(forbidden, exported)
            report = collect_assessment(destination, KEY)
            self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 3)
            self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 1)


REAL_BIN = os.environ.get("MAGI_TEST_NUCLEI_BIN")


@unittest.skipUnless(sys.platform == "linux" and REAL_BIN, "optional isolated real Nuclei CLI not selected")
class RealNucleiLabTests(unittest.TestCase):
    def test_real_isolated_engine_to_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "bundle"
            out, err = StringIO(), StringIO()
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                    redirect_stdout(out), redirect_stderr(err):
                code = main(["scanner-lab", "--tool", "nuclei", "--allow-local-http",
                             "--nuclei-bin", REAL_BIN, "--output-dir", str(dest), "--round-id", "round"])
            self.assertEqual(code, 0, err.getvalue())
            report = json.loads(out.getvalue())
            self.assertEqual(report["fixture_counts"], {"tested": 2, "matched": 1, "nonmatched": 1})
            self.assertEqual(report["network_isolation"], "loopback_namespace_checked")
            self.assertEqual(len(load_prepared_assessment(dest, KEY).requests), 1)
