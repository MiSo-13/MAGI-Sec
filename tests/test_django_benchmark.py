"""Optional real framework fixture and mandatory fail-closed adapter regressions."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.metadata
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.benchmark_workspace import (
    _seal, _sha, evaluate_benchmark, load_prepared_benchmark, prepare_benchmark,
)
from magi_sec.adapters.django_fixture_worker import WORKER_SCHEMA
from magi_sec.adapters.django_fixtures import _decode_worker, run_django_corpus
from magi_sec.adapters.fixture_corpus import DJANGO_CORPUS
from magi_sec.adapters.local_fixtures import Control
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceDirection

from test_benchmark_batch import SyntheticClient
from magi_sec.application.execution import Client

KEY = bytes(range(32))


def worker_data():
    results = []
    for case in DJANGO_CORPUS.cases:
        boundary = (
            "no-store-present" if case.expected is EvidenceDirection.REFUTES else "no-store-absent"
        ) if case.control is Control.CACHE else (
            "denied-without-marker" if case.expected is EvidenceDirection.REFUTES else "permitted-with-marker"
        )
        results.append({"case_id": case.case_id, "observations": [
            {"baseline_ok": True, "boundary": boundary} for _ in range(2)
        ]})
    return {"schema_version": WORKER_SCHEMA,
            "runtime": {"django": "5.2.20", "drf": "3.16.1", "python": "3.12.16", "sqlite": "3.55.0"},
            "results": results}


def decode(data):
    return _decode_worker(json.dumps(data).encode())


class DjangoAdapterTests(unittest.TestCase):
    def test_decode_rejects_extra_data_unknown_version_wrong_identity(self):
        for mutate in (
            lambda d: d.update(raw="PRIVATE"),
            lambda d: d["runtime"].update(django="6.0.0"),
            lambda d: d["runtime"].update(extra="1.0.0"),
            lambda d: d["results"][0].update(case_id="api-01"),
            lambda d: d["results"][0]["observations"][0].update(baseline_ok=1),
            lambda d: d["results"][0]["observations"][0].update(boundary="raw-secret"),
            lambda d: d["results"][0]["observations"][0].update(token="PRIVATE"),
            lambda d: d["results"].pop(),
        ):
            with self.subTest(mutate=mutate):
                data = worker_data()
                mutate(data)
                with self.assertRaises(DetectorInputError):
                    decode(data)

    def test_worker_direction_is_derived_and_inconsistent_or_failed_baseline_unvalidated(self):
        data = worker_data()
        data["results"][0]["observations"][0]["boundary"] = "permitted-with-marker"
        data["results"][1]["observations"][0]["baseline_ok"] = False
        results, _ = decode(data)
        self.assertFalse(results["drf-01"].valid)
        self.assertFalse(results["drf-02"].valid)
        data["results"][0]["observations"][1]["boundary"] = "permitted-with-marker"
        results, _ = decode(data)
        self.assertEqual(results["drf-01"].direction, EvidenceDirection.SUPPORTS)

    def test_optional_missing_dependency_fails_without_worker_or_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "bundle"
            with patch("magi_sec.adapters.django_fixtures.sys.platform", "linux"), \
                    patch("magi_sec.adapters.django_fixtures.importlib.metadata.distribution",
                          side_effect=importlib.metadata.PackageNotFoundError), \
                    patch("magi_sec.adapters.django_fixtures.bounded_process") as worker:
                with self.assertRaisesRegex(DetectorInputError, "django-lab"):
                    prepare_benchmark(dest, KEY, "round", corpus_name="django")
            self.assertFalse(dest.exists())
            worker.assert_not_called()

    def test_worker_failure_never_exports_process_diagnostics(self):
        from types import SimpleNamespace
        with patch("magi_sec.adapters.django_fixtures.sys.platform", "linux"), \
                patch("magi_sec.adapters.django_fixtures._dependency_roots", return_value=["/trusted"]), \
                patch("magi_sec.adapters.django_fixtures.bounded_process",
                      return_value=SimpleNamespace(returncode=1, error="PRIVATE", stdout=b"PRIVATE")) as worker:
            with self.assertRaises(DetectorInputError) as error:
                run_django_corpus()
        self.assertNotIn("PRIVATE", str(error.exception))
        self.assertEqual(worker.call_args.kwargs["stdin"], b"")
        self.assertEqual(set(worker.call_args.kwargs["env"]), {"PATH", "LANG"})
        self.assertEqual(worker.call_args.kwargs["timeout"], 60)

    def test_runtime_binding_and_request_binding_without_optional_framework(self):
        result, runtime = decode(worker_data())
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "bundle"
            with patch("magi_sec.adapters.benchmark_workspace.run_django_corpus", return_value=(result, runtime)):
                manifest = prepare_benchmark(dest, KEY, "round", corpus_name="django")
            with patch("magi_sec.adapters.benchmark_workspace.run_django_corpus",
                       return_value=(result, {**runtime, "django": "5.2.21"})):
                with self.assertRaisesRegex(DetectorInputError, "runtime changed"):
                    evaluate_benchmark(dest, KEY)
            # Even a key holder cannot cross fixture scope or dispatch arbitrary prompt content.
            request = dest / "requests" / "drf-01.json"
            data = json.loads(request.read_bytes())
            data["observations"][0]["reference"] = "Noncanonical synthetic text"
            raw = json.dumps(data).encode()
            request.write_bytes(raw)
            manifest["requests"][0]["request_sha256"] = _sha(raw)
            manifest.pop("manifest_hmac_sha256")
            manifest["manifest_hmac_sha256"] = _seal(KEY, manifest)
            (dest / "manifest.json").write_text(json.dumps(manifest))
            with patch("magi_sec.adapters.benchmark_workspace.run_django_corpus", return_value=(result, runtime)):
                with self.assertRaisesRegex(DetectorInputError, "differs"):
                    load_prepared_benchmark(dest, KEY, require_valid=True)
                report = evaluate_benchmark(dest, KEY)
            self.assertEqual(report["counts"]["invalid_oracles"], 1)
            self.assertFalse(report["findings"][0]["coverage_complete"])
            self.assertEqual(report["findings"][0]["validated_evidence"], [])


HAS_FRAMEWORK = (sys.platform == "linux" and importlib.util.find_spec("django") is not None
                 and importlib.util.find_spec("rest_framework") is not None)


@unittest.skipUnless(HAS_FRAMEWORK, "optional Linux Django/DRF lab dependencies not installed")
class DjangoIntegrationTests(unittest.TestCase):
    def test_real_framework_reproduces_all_oracles(self):
        results, runtime = run_django_corpus()
        self.assertEqual(set(results), {case.case_id for case in DJANGO_CORPUS.cases})
        self.assertTrue(runtime["django"].startswith("5.2."))
        self.assertTrue(runtime["drf"].startswith("3.16."))
        for case in DJANGO_CORPUS.cases:
            with self.subTest(case=case.case_id):
                result = results[case.case_id]
                self.assertTrue(result.valid)
                self.assertEqual(result.direction, case.expected)
                self.assertEqual(result.observations[0], result.observations[1])

    def test_real_cli_prepare_evaluate_preview_and_mocked_hosted_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "drf"

            def invoke(args):
                out, err = StringIO(), StringIO()
                with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                        redirect_stdout(out), redirect_stderr(err):
                    code = main(args)
                return code, json.loads(out.getvalue()) if out.getvalue() else None

            code, manifest = invoke(["benchmark-prepare", "--corpus", "django", "--round-id", "round",
                                     "--output-dir", str(bundle)])
            self.assertEqual(code, 0)
            self.assertEqual(manifest["scope_id"], DJANGO_CORPUS.scope_id)
            self.assertIn("runtime", manifest)
            for path in (bundle / "requests").glob("*.json"):
                raw = path.read_bytes()
                for token in (b'"expected"', b'"validation"', b'"omitted"', b"fixture-verified-behavior",
                              b"Token ", b"MAGI-SYNTHETIC-FIXTURE"):
                    self.assertNotIn(token, raw)
            code, report = invoke(["benchmark-evaluate", "--run-dir", str(bundle)])
            self.assertEqual(code, 3)
            self.assertEqual(report["runtime"], manifest["runtime"])
            self.assertEqual(report["counts"]["valid_oracles"], 12)
            self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 36)
            self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 12)
            self.assertEqual(report["production_coverage"], "NOT_ATTESTED")
            for finding in report["findings"]:
                self.assertEqual(finding["validated_evidence"][0]["source_version"], DJANGO_CORPUS.version)
            args = ["benchmark-run", "--run-dir", str(bundle), "--all-candidates", "--auditor", "claude"]
            with patch("magi_sec.adapters.benchmark_batch.LocalCLIAdapter") as factory:
                code, plan = invoke(args + ["--dry-run"])
            factory.assert_not_called()
            self.assertEqual(code, 0)
            self.assertEqual(plan["planned_sessions"], 36)
            self.assertEqual(plan["runtime"], manifest["runtime"])
            self.assertEqual(plan["scope_id"], DJANGO_CORPUS.scope_id)
            clients = {client: SyntheticClient(client) for client in Client}
            with patch("magi_sec.adapters.benchmark_batch.LocalCLIAdapter",
                       side_effect=lambda client, **kwargs: clients[client]):
                code, report = invoke(args + ["--allow-provider-transfer"])
            self.assertEqual(code, 0)
            self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 6)
            self.assertEqual(report["counts"]["finding_statuses"]["NOT_DETECTED"], 6)
            self.assertEqual(report["execution"]["dispatched_sessions"], 36)
            self.assertEqual(report["runtime"], manifest["runtime"])
            self.assertEqual(len(clients[Client.CODEX].calls), 24)
            self.assertEqual(len(clients[Client.CLAUDE].calls), 12)
            for client in clients.values():
                for request, _, _, _ in client.calls:
                    self.assertEqual(request.candidate.scope_id, DJANGO_CORPUS.scope_id)
                    self.assertEqual({e.evidence_id for e in request.observations},
                                     {"fixture-policy", "fixture-observation"})
