"""Spring fixture worker policy tests and opt-in real framework integration."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.benchmark_workspace import evaluate_benchmark, prepare_benchmark
from magi_sec.adapters.fixture_corpus import SPRING_CORPUS
from magi_sec.adapters.local_fixtures import Control
from magi_sec.adapters.process import ProcessResult
from magi_sec.adapters.spring_fixtures import (
    WORKER_SCHEMA, _binding, _decode_worker, _resources, _stage_libraries, run_spring_corpus, runtime_valid,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceDirection

KEY = bytes(range(32))


def worker_data(lock):
    results = []
    for case in SPRING_CORPUS.cases:
        if case.control is Control.CACHE:
            boundary = "no-store-present" if case.expected is EvidenceDirection.REFUTES else "no-store-absent"
        else:
            boundary = "denied-without-marker" if case.expected is EvidenceDirection.REFUTES else "permitted-with-marker"
        results.append({"case_id": case.case_id, "observations": [
            {"baseline_ok": True, "boundary": boundary} for _ in range(2)]})
    return {"schema_version": WORKER_SCHEMA, "runtime": {"java": "21.0.13.1+2", **lock["runtime"]}, "results": results}


def encode(data):
    return json.dumps(data).encode()


class SpringAdapterTests(unittest.TestCase):
    def test_packaged_resources_and_runtime_binding(self):
        source, lock_raw, lock = _resources()
        self.assertIn(b"NimbusJwtDecoder", source)
        self.assertEqual(len(lock["jars"]), 27)
        runtime = {"java": "21.0.13.1+2", **lock["runtime"], **_binding(source, lock_raw)}
        self.assertTrue(runtime_valid(runtime))
        for key, value in (("java", "11.0.2"), ("boot", "0.0.0"), ("dependency_lock_sha256", "0" * 64),
                           ("worker_sha256", "0" * 64), ("extra", "private")):
            self.assertFalse(runtime_valid({**runtime, key: value}))

    def test_worker_rejects_wrong_schema_runtime_identity_and_raw_data(self):
        _, _, lock = _resources()
        for mutate in (
            lambda d: d.update(schema_version="bad"), lambda d: d.update(raw="PRIVATE"),
            lambda d: d["runtime"].update(security="0.0.0"), lambda d: d["runtime"].update(java="11.0.2"),
            lambda d: d["results"].pop(), lambda d: d["results"][0].update(case_id="drf-01"),
            lambda d: d["results"][0]["observations"][0].update(baseline_ok=1),
            lambda d: d["results"][0]["observations"][0].update(boundary="PRIVATE"),
            lambda d: d["results"][0]["observations"][0].update(token="PRIVATE"),
        ):
            with self.subTest(mutate=mutate):
                data = worker_data(lock)
                mutate(data)
                with self.assertRaises(DetectorInputError) as caught:
                    _decode_worker(encode(data), lock)
                self.assertNotIn("PRIVATE", str(caught.exception))
        data = worker_data(lock)
        data["results"][0]["observations"][0]["boundary"] = "permitted-with-marker"
        data["results"][1]["observations"][0]["baseline_ok"] = False
        results, _ = _decode_worker(encode(data), lock)
        self.assertFalse(results["spring-01"].valid)
        self.assertFalse(results["spring-02"].valid)

    def test_lock_rejects_changed_missing_extra_or_linked_jars(self):
        blob = b"synthetic mock bytes, never loaded"
        lock = {"jars": {"trusted.jar": hashlib.sha256(blob).hexdigest()}}
        for kind in ("ok", "extra", "missing", "changed", "symlink", "directory-symlink", "oversized"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "source"
                source.mkdir()
                jar = source / "trusted.jar"
                jar.write_bytes(blob)
                if kind == "extra":
                    (source / "outside.jar").write_bytes(blob)
                elif kind == "missing":
                    jar.unlink()
                elif kind == "changed":
                    jar.write_bytes(b"wrong")
                elif kind == "symlink":
                    jar.unlink()
                    (root / "outside").write_bytes(blob)
                    jar.symlink_to(root / "outside")
                elif kind == "directory-symlink":
                    source.rename(root / "other")
                    source.symlink_to(root / "other", target_is_directory=True)
                elif kind == "oversized":
                    with jar.open("wb") as stream:
                        stream.truncate(32 * 1024 * 1024 + 1)
                if kind == "ok":
                    self.assertEqual(_stage_libraries(source, root / "private", lock), ["lib/trusted.jar"])
                    self.assertEqual((root / "private/trusted.jar").read_bytes(), blob)
                else:
                    with self.assertRaises(DetectorInputError):
                        _stage_libraries(source, root / "private", lock)

    def test_missing_setup_prevents_execution_and_bundle(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True), \
                patch("magi_sec.adapters.spring_fixtures.sys.platform", "linux"), \
                patch("magi_sec.adapters.spring_fixtures.bounded_process") as process:
            dest = Path(directory) / "bundle"
            with self.assertRaisesRegex(DetectorInputError, "MAGI_SPRING_LIB_DIR"):
                prepare_benchmark(dest, KEY, "round", corpus_name="spring")
            self.assertFalse(dest.exists())
            process.assert_not_called()

    def test_worker_fixed_private_argv_and_no_inherited_java_options(self):
        source, lock_raw, lock = _resources()
        with patch.dict(os.environ, {"MAGI_SPRING_LIB_DIR": "/trusted", "JAVA_TOOL_OPTIONS": "PRIVATE",
                                    "HTTPS_PROXY": "PRIVATE", "CLASSPATH": "PRIVATE"}), \
                patch("magi_sec.adapters.spring_fixtures.sys.platform", "linux"), \
                patch("magi_sec.adapters.spring_fixtures.native_executable", return_value=Path("/trusted/java")), \
                patch("magi_sec.adapters.spring_fixtures._stage_libraries", return_value=["lib/fixture.jar"]), \
                patch("magi_sec.adapters.spring_fixtures.bounded_process",
                      side_effect=[ProcessResult(0), ProcessResult(0, encode(worker_data(lock)))]) as process:
            results, runtime = run_spring_corpus()
        self.assertTrue(all(result.valid for result in results.values()))
        self.assertEqual(runtime["worker_sha256"], _binding(source, lock_raw)["worker_sha256"])
        self.assertEqual(process.call_count, 2)
        compile_call, run_call = process.call_args_list
        self.assertIn("-proc:none", compile_call.args[0])
        self.assertIn("jdk.compiler/com.sun.tools.javac.Main", compile_call.args[0])
        self.assertEqual(compile_call.kwargs["timeout"], 40)
        argv = run_call.args[0]
        self.assertEqual(argv[-2:], ["classes:lib/fixture.jar", "SpringFixtureWorker"])
        self.assertEqual(set(process.call_args.kwargs["env"]), {"PATH", "HOME", "LANG"})
        self.assertEqual(process.call_args.kwargs["stdin"], b"")
        self.assertEqual(process.call_args.kwargs["timeout"], 90)
        self.assertFalse(process.call_args.kwargs["cwd"].exists())

    def test_compiler_or_worker_failure_is_sanitized_and_never_prepares_bundle(self):
        for outcomes in ([ProcessResult(None, error="PRIVATE-TIMEOUT")],
                         [ProcessResult(0), ProcessResult(1, b"PRIVATE-DIAGNOSTIC")],
                         [ProcessResult(0), ProcessResult(0, b"PRIVATE-INVALID-JSON")]):
            with self.subTest(outcomes=outcomes), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(os.environ, {"MAGI_SPRING_LIB_DIR": "/trusted"}), \
                    patch("magi_sec.adapters.spring_fixtures.sys.platform", "linux"), \
                    patch("magi_sec.adapters.spring_fixtures.native_executable", return_value=Path("/trusted/java")), \
                    patch("magi_sec.adapters.spring_fixtures._stage_libraries", return_value=["lib/fixture.jar"]), \
                    patch("magi_sec.adapters.spring_fixtures.bounded_process", side_effect=outcomes) as process:
                dest = Path(directory) / "bundle"
                with self.assertRaises(DetectorInputError) as caught:
                    prepare_benchmark(dest, KEY, "round", corpus_name="spring")
                self.assertNotIn("PRIVATE", str(caught.exception))
                self.assertEqual(process.call_count, len(outcomes))
                self.assertFalse(dest.exists())

    def test_runtime_mismatch_and_oracle_failure_fail_closed(self):
        source, lock_raw, lock = _resources()
        data = worker_data(lock)
        results, runtime = _decode_worker(encode(data), lock)
        runtime.update(_binding(source, lock_raw))
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "bundle"
            with patch("magi_sec.adapters.benchmark_workspace.run_spring_corpus", return_value=(results, runtime)):
                manifest = prepare_benchmark(dest, KEY, "round", corpus_name="spring")
            self.assertEqual(manifest["fixture_cases"], 12)
            with patch("magi_sec.adapters.benchmark_workspace.run_spring_corpus",
                       return_value=(results, {**runtime, "java": "17.0.9"})):
                with self.assertRaisesRegex(DetectorInputError, "runtime changed"):
                    evaluate_benchmark(dest, KEY)
            data["results"][0]["observations"][0]["baseline_ok"] = False
            invalid, _ = _decode_worker(encode(data), lock)
            other = Path(directory) / "broken"
            with patch("magi_sec.adapters.benchmark_workspace.run_spring_corpus", return_value=(invalid, runtime)):
                with self.assertRaises(DetectorInputError):
                    prepare_benchmark(other, KEY, "round", corpus_name="spring")
            self.assertFalse(other.exists())


@unittest.skipUnless(os.environ.get("MAGI_SPRING_LIB_DIR"), "optional locked Spring libraries not selected")
class SpringIntegrationTests(unittest.TestCase):
    def test_real_cli_prepare_evaluate_and_dry_run(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "bundle"

            def invoke(args):
                out, err = StringIO(), StringIO()
                with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), \
                        redirect_stdout(out), redirect_stderr(err):
                    code = main(args)
                self.assertTrue(out.getvalue(), err.getvalue())
                return code, json.loads(out.getvalue())

            code, manifest = invoke(["benchmark-prepare", "--corpus", "spring", "--output-dir", str(bundle),
                                     "--round-id", "round"])
            self.assertEqual(code, 0)
            self.assertTrue(runtime_valid(manifest["runtime"]))
            self.assertEqual(manifest["fixture_cases"], 12)
            code, report = invoke(["benchmark-evaluate", "--run-dir", str(bundle)])
            self.assertEqual(code, 3)
            self.assertEqual(report["counts"]["valid_oracles"], 12)
            self.assertEqual(report["counts"]["invalid_oracles"], 0)
            code, preview = invoke(["benchmark-run", "--run-dir", str(bundle), "--all-candidates", "--client", "codex",
                                    "--auditor", "claude", "--max-sessions", "36", "--max-seconds", "600", "--dry-run"])
            self.assertEqual(code, 0)
            self.assertEqual(preview["planned_sessions"], 36)
