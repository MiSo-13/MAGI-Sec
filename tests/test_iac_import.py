"""Synthetic local IaC import, privacy, scope, and consensus regression tests."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import hmac
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.iac_import import import_checkov, import_trivy_config
from magi_sec.adapters.scanner_import import ScanLimitError, import_gitleaks, import_semgrep
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import render_detector_report, render_detector_request, export_detector_requests
from magi_sec.application.review import collect_review, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation, FindingStatus, ParticipantRole

EXAMPLES = Path(__file__).resolve().parents[1] / "examples/iac-import"
ROOT = "/synthetic/project"
KEY = bytes(range(32))
TIME = "2026-01-01T00:00:00Z"


def raw(value):
    return value if isinstance(value, bytes) else json.dumps(value).encode()


class IaCTests(unittest.TestCase):
    def setUp(self):
        self.scope = parse_artifact_scope((EXAMPLES / "scope.json").read_bytes(), "source")
        self.trivy = json.loads((EXAMPLES / "trivy.json").read_text())
        self.checkov = json.loads((EXAMPLES / "checkov.json").read_text())

    def t(self, data=None, **kwargs):
        return import_trivy_config(raw(self.trivy if data is None else data), self.scope,
                                   kwargs.get("key", KEY), source_root=kwargs.get("root", ROOT),
                                   engine_version="0.69.0", rules_version="synthetic", observed_at=TIME)

    def c(self, data=None, **kwargs):
        return import_checkov(raw(self.checkov if data is None else data), self.scope,
                              kwargs.get("key", KEY), source_root=kwargs.get("root", ROOT),
                              engine_version="3.2.1", rules_version="synthetic", observed_at=TIME)

    def test_example_report_contract_and_keyed_source(self):
        for report, data, detector, rule in (
            (self.t(), self.trivy, "trivy-config", "AVD-DS-0002"),
            (self.c(), self.checkov, "checkov", "CKV_DOCKER_3"),
        ):
            with self.subTest(detector=detector):
                candidate = report.candidates[0]
                self.assertEqual(report.detector, detector)
                self.assertEqual(report.category, "IAC")
                self.assertEqual(candidate.rule_id, rule)
                self.assertEqual(candidate.config_framework, "dockerfile")
                self.assertEqual(candidate.source_location.start_line, 2)
                self.assertIsNone(candidate.source_location.start_column)
                self.assertEqual(candidate.status, "UNVERIFIED")
                self.assertEqual(candidate.evidence_validation, "UNVALIDATED")
                self.assertEqual(report.coverage, "NOT_ATTESTED")
                self.assertFalse(report.provenance_verified)
                self.assertFalse(report.has_warnings)
                expected = hmac.new(KEY, f"{detector}-report/1\0".encode() + self.scope.scope_id.encode() + b"\0" + raw(data), hashlib.sha256).hexdigest()
                self.assertEqual(report.source_hmac_sha256, expected)
                self.assertIsNone(report.source_sha256)
                self.assertEqual(len(report.source_root_hmac_sha256), 64)
                self.assertEqual(report.counts["reported_failures"], 1)

    def test_secret_bearing_fields_never_exported(self):
        t = self.trivy["Results"][0]["Misconfigurations"][0]
        t["ID"] = t["AVDID"] = "PRIVATE-SYNTHETIC-RULE"
        t["References"] = ["https://example.invalid/private"]
        t["Resolution"] = "PRIVATE-SYNTHETIC-FIX"
        t["CauseMetadata"]["Resource"] = "PRIVATE-SYNTHETIC-RESOURCE"
        t["CauseMetadata"]["RenderedCause"] = {"Raw": "PRIVATE-SYNTHETIC-VALUE"}
        self.trivy["Trivy"] = {"Version": "PRIVATE-SYNTHETIC-VERSION"}
        c = self.checkov["results"]["failed_checks"][0]
        c["check_id"] = "PRIVATE-SYNTHETIC-RULE"
        c["check_name"] = "PRIVATE-SYNTHETIC-NAME"
        c["repo_file_path"] = "PRIVATE-SYNTHETIC-PATH"
        c["code_block"] = [[1, "PRIVATE-SYNTHETIC-CODE"]]
        c["guideline"] = "https://example.invalid/private"
        c["resource"] = "PRIVATE-SYNTHETIC-RESOURCE"
        self.checkov["summary"]["checkov_version"] = "PRIVATE-SYNTHETIC-VERSION"
        for report in (self.t(), self.c()):
            candidate = report.candidates[0]
            self.assertTrue(candidate.rule_id.startswith("opaque-rule-"))
            output = render_detector_report(report) + render_detector_request(report, candidate.candidate_id, "r1")
            self.assertTrue(report.has_warnings)
            self.assertNotIn("PRIVATE-SYNTHETIC", output)
            self.assertNotIn("SYNTHETIC-CODE", output)
            self.assertNotIn("example.invalid", output)
            self.assertNotIn("infra/Dockerfile", output)
            self.assertNotIn(ROOT, output)
            self.assertNotIn(KEY.hex(), output)

    def test_scope_and_root_constraints(self):
        original = deepcopy(self.trivy["Results"][0])
        self.trivy["Results"] = [
            dict(original, Target="infra-other/Dockerfile"),
            dict(original, Target="/outside/infra/Dockerfile"),
            dict(original, Target="/synthetic/project-other/infra/Dockerfile"),
            dict(original, Target="infra/../private"),
            dict(original, Target="/synthetic/project/infra/Dockerfile"),
        ]
        result = self.t()
        self.assertEqual(result.counts["out_of_scope"], 3)
        self.assertEqual(result.counts["malformed"], 1)
        self.assertEqual(result.counts["unique_candidates"], 1)
        for root in ("/", "relative", "/synthetic/../project", "/synthetic//project", "/synthetic/project/"):
            with self.subTest(root=root), self.assertRaises(DetectorInputError):
                self.t(root=root)
        self.trivy["ArtifactName"] = "/unapproved/project"
        with self.assertRaises(DetectorInputError):
            self.t()
        self.trivy["ArtifactName"] = ROOT
        self.assertEqual(len(self.t().candidates), 1)
        self.trivy["ArtifactType"] = "container_image"
        with self.assertRaises(DetectorInputError):
            self.t()

    def test_checkov_absolute_path_corroboration(self):
        row = self.checkov["results"]["failed_checks"][0]
        rows = [
            dict(row, file_abs_path="/outside/infra/Dockerfile"),
            dict(row, file_abs_path=ROOT + "-other/infra/Dockerfile"),
            dict(row, file_abs_path=ROOT + "/infra/../Dockerfile"),
            dict(row, file_abs_path=ROOT + "/infra-other/Dockerfile", file_path="/infra-other/Dockerfile"),
            dict(row, file_path="/wrong/Dockerfile"),
            dict(row, file_abs_path="infra/Dockerfile"),
            row,
        ]
        self.checkov["results"]["failed_checks"] = rows
        self.checkov["summary"]["failed"] = len(rows)
        report = self.c()
        self.assertEqual(report.counts["out_of_scope"], 3)
        self.assertEqual(report.counts["malformed"], 3)
        self.assertEqual(report.counts["unique_candidates"], 1)

    def test_trivy_pass_exception_and_non_config_results(self):
        result = self.trivy["Results"][0]
        row = result["Misconfigurations"][0]
        result["MisconfSummary"] = {"Successes": 5, "Failures": 1, "Exceptions": 2}
        result["Misconfigurations"] = [row, dict(row, Status="PASS"), dict(row, Status="EXCEPTION")]
        self.trivy["Results"].append({"Class": "os-pkgs", "Vulnerabilities": [{"PRIVATE": "marker"}]})
        report = self.t()
        self.assertEqual(report.counts["reported_passes"], 5)
        self.assertEqual(report.counts["reported_failures"], 1)
        self.assertEqual(report.counts["scanner_skipped"], 2)
        self.assertGreaterEqual(report.counts["unsupported"], 1)
        self.assertEqual(len(report.candidates), 1)
        self.assertTrue(report.has_warnings)

    def test_summary_mismatch_and_invalid_status(self):
        self.trivy["Results"][0]["MisconfSummary"]["Failures"] = 5
        report = self.t()
        self.assertTrue(report.has_warnings)
        self.assertEqual(report.counts["reported_failures"], 5)
        self.assertEqual(len(report.candidates), 1)
        self.trivy["Results"][0]["Misconfigurations"][0]["Status"] = "INVENTED"
        report = self.t()
        self.assertEqual(len(report.candidates), 0)
        self.assertTrue(report.has_warnings)
        self.checkov["results"]["failed_checks"][0]["check_result"]["result"] = "PASSED"
        self.assertEqual(self.c().counts["malformed"], 1)

    def test_checkov_quiet_summary_and_multiframework(self):
        del self.checkov["results"]["passed_checks"], self.checkov["results"]["skipped_checks"], self.checkov["results"]["parsing_errors"]
        self.checkov["summary"].update(passed=6, skipped=2, parsing_errors=1)
        report = self.c()
        self.assertEqual(report.counts["reported_passes"], 6)
        self.assertEqual(report.counts["scanner_skipped"], 2)
        self.assertEqual(report.counts["scanner_errors"], 1)
        self.assertEqual(len(report.candidates), 1)
        second = deepcopy(self.checkov)
        second["check_type"] = "kubernetes"
        mixed = self.c([self.checkov, second])
        self.assertEqual(len(mixed.candidates), 2)
        self.assertEqual({c.config_framework for c in mixed.candidates}, {"kubernetes", "dockerfile"})
        self.assertEqual({c.source_refs[0] for c in mixed.candidates},
                         {"/0/results/failed_checks/0", "/1/results/failed_checks/0"})
        self.assertEqual(mixed.counts["reported_passes"], 12)

    def test_checkov_parsing_errors_and_summary_conflict(self):
        self.checkov["results"]["parsing_errors"] = ["PRIVATE-SYNTHETIC-FILE"]
        self.checkov["results"]["skipped_checks"] = [{"check_result": {"result": "SKIPPED"}}]
        report = self.c()
        self.assertEqual(report.counts["scanner_errors"], 1)
        self.assertEqual(report.counts["scanner_skipped"], 1)
        self.assertEqual(report.counts["malformed"], 2)
        self.assertTrue(report.has_warnings)
        self.assertNotIn("PRIVATE-SYNTHETIC", render_detector_report(report))

    def test_unsupported_frameworks_and_generated_locations(self):
        self.trivy["Results"][0]["Type"] = "helm"
        self.assertFalse(self.t().candidates)
        self.trivy["Results"][0]["Type"] = ["invalid"]
        self.assertTrue(self.t().has_warnings)
        self.trivy["Results"][0]["Type"] = "dockerfile"
        self.trivy["Results"][0]["Misconfigurations"][0]["CauseMetadata"]["Occurrences"] = [{"Filename": "private"}]
        self.assertEqual(self.t().counts["unsupported"], 1)
        for framework in ("secrets", "sca_package", "terraform_plan", "helm", ["invalid"]):
            other = dict(self.checkov, check_type=framework)
            self.assertFalse(self.c(other).candidates)
            self.assertTrue(self.c(other).has_warnings)
        self.checkov["results"]["failed_checks"][0]["caller_file_path"] = "/private/module.tf"
        self.assertEqual(self.c().counts["unsupported"], 1)

    def test_distinct_resources_and_stable_identity(self):
        result = self.trivy["Results"][0]
        row = result["Misconfigurations"][0]
        another = deepcopy(row)
        another["CauseMetadata"]["Resource"] = "other-resource"
        result["Misconfigurations"] = [row, deepcopy(row), another]
        result["MisconfSummary"]["Failures"] = 3
        report = self.t()
        self.assertEqual(report.counts["duplicates"], 1)
        self.assertEqual(report.counts["unique_candidates"], 2)
        self.assertEqual(report.candidates, self.t().candidates)
        self.assertNotEqual(report.candidates, self.t(key=b"x" * 32).candidates)
        self.assertNotEqual(report.source_hmac_sha256, self.t(key=b"x" * 32).source_hmac_sha256)
        self.assertNotEqual(report.source_root_hmac_sha256, self.t(root="/another/checkout").source_root_hmac_sha256)
        row = self.checkov["results"]["failed_checks"][0]
        self.checkov["results"]["failed_checks"] = [row, deepcopy(row), dict(row, resource="other-resource")]
        self.checkov["summary"]["failed"] = 3
        self.assertEqual(self.c().counts["unique_candidates"], 2)

    def test_line_validation_and_resource_only(self):
        row = self.trivy["Results"][0]["Misconfigurations"][0]
        for start, end in ((True, 2), (2, 1), (0.0, 0.0), (1, 10_000_001)):
            row["CauseMetadata"].update(StartLine=start, EndLine=end)
            self.assertEqual(self.t().counts["malformed"], 1)
        row["CauseMetadata"].update(StartLine=0, EndLine=0)
        self.assertIsNone(self.t().candidates[0].source_location)
        row["CauseMetadata"]["Resource"] = ""
        self.assertFalse(self.t().candidates)
        self.checkov["results"]["failed_checks"][0]["file_line_range"] = [0, 0]
        self.assertIsNone(self.c().candidates[0].source_location)
        self.checkov["results"]["failed_checks"][0]["file_line_range"] = [2, 1]
        self.assertFalse(self.c().candidates)

    def test_versions_and_empty_reports(self):
        self.checkov["summary"]["checkov_version"] = "3.4.0"
        self.assertTrue(self.c().has_warnings)
        self.assertEqual(self.c().counts["version_mismatch"], 1)
        self.trivy["Results"] = []
        r = self.t()
        self.assertFalse(r.candidates)
        self.assertEqual(r.coverage, "NOT_ATTESTED")
        del self.trivy["Results"]
        self.assertTrue(self.t().has_warnings)
        self.checkov["results"]["failed_checks"] = []
        self.checkov["summary"]["failed"] = 0
        self.assertFalse(self.c().candidates)
        self.assertEqual(self.c().coverage, "NOT_ATTESTED")

    def test_reject_invalid_docs_and_limits(self):
        for importer in (self.t, self.c):
            for data in (b'{"id":1,"id":2}', b'null', b'{"x":NaN}', b'{"x":', b'[]'):
                with self.subTest(importer=importer.__name__, data=data), self.assertRaises(DetectorInputError):
                    importer(data)
            with patch("magi_sec.adapters.scanner_import.MAX_JSON_BYTES", 1), self.assertRaises(ScanLimitError):
                importer()
            with patch("magi_sec.adapters.scanner_import.MAX_CANDIDATES", 0), self.assertRaises(ScanLimitError):
                importer()
        self.checkov["summary"]["passed"] = 100001
        with self.assertRaises(ScanLimitError):
            self.c()
        self.trivy["Results"][0]["MisconfSummary"]["Successes"] = 100001
        with self.assertRaises(ScanLimitError):
            self.t()

    def test_existing_detector_report_shapes_unchanged(self):
        examples = EXAMPLES.parent
        scanner = examples / "scanner-import"
        semgrep = import_semgrep(
            (scanner / "semgrep.json").read_bytes(),
            parse_artifact_scope((scanner / "semgrep-scope.json").read_bytes(), "source"),
            KEY, engine_version="1.100.0", rules_version="synthetic", observed_at=TIME,
        )
        gitleaks = examples / "gitleaks-import"
        leaks = import_gitleaks(
            (gitleaks / "dir.json").read_bytes(),
            parse_artifact_scope((gitleaks / "scope.json").read_bytes(), "source"),
            KEY, engine_version="8.30.1", rules_version="synthetic", observed_at=TIME,
            scan_mode="dir",
        )
        for report in (semgrep, leaks):
            data = json.loads(render_detector_report(report))
            self.assertNotIn("source_root_hmac_sha256", data)
            self.assertNotIn("config_framework", data["candidates"][0])
            self.assertIsInstance(data["candidates"][0]["source_location"]["start_column"], int)
        self.assertIsNotNone(semgrep.source_sha256)
        self.assertIsNone(leaks.source_sha256)
        self.assertIsNotNone(leaks.source_hmac_sha256)

    def test_review_request_consensus_and_export(self):
        for report in (self.t(), self.c()):
            item = report.candidates[0]
            text = render_detector_request(report, item.candidate_id, "r1")
            request = parse_request(text.encode())
            self.assertEqual(request.observations[0].validation, EvidenceValidation.UNVALIDATED)
            self.assertIn("Reported framework=dockerfile", text)
            self.assertIn("source HMAC-SHA-256=", text)
            responses = {}
            for role in (ParticipantRole.ANALYZER, ParticipantRole.VERIFIER):
                responses[role] = raw({
                    "schema_version": "magi-participant-verdict/1",
                    "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
                    "round_id": request.round_id, "role": role.value, "run_id": role.value + "-demo",
                    "verdict": "VULNERABLE", "rationale": "Synthetic metadata only",
                    "evidence_ids": [request.observations[0].evidence_id],
                    "checks_attempted": [], "limitations": ["not independently validated"],
                })
            self.assertEqual(collect_review(request, responses).status, FindingStatus.POTENTIAL)
            with tempfile.TemporaryDirectory() as folder:
                dest = Path(folder) / "requests"
                self.assertEqual(export_detector_requests(report, dest, "r1"), 1)
                with self.assertRaises(FileExistsError):
                    export_detector_requests(report, dest, "r2")


class IaCCLITests(unittest.TestCase):
    def args(self, tool):
        return ["scan-import", "--tool", tool, "--input",
                str(EXAMPLES / ("trivy.json" if tool == "trivy-config" else "checkov.json")),
                "--scope", str(EXAMPLES / "scope.json"), "--source-root", ROOT,
                "--engine-version", "0.69.0" if tool == "trivy-config" else "3.2.1",
                "--rules-version", "synthetic", "--observed-at", TIME]

    def run_cli(self, args):
        output, errors = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
            with redirect_stdout(output), redirect_stderr(errors):
                code = main(args)
        return code, output.getvalue(), errors.getvalue()

    def test_cli_single_batch_and_required_root(self):
        for tool in ("trivy-config", "checkov"):
            args = self.args(tool)
            code, output, _ = self.run_cli(args)
            self.assertEqual(code, 0)
            candidate = json.loads(output)["candidates"][0]["candidate_id"]
            code, output, _ = self.run_cli(args + ["--review-candidate", candidate, "--round-id", "r1"])
            self.assertEqual(code, 0)
            self.assertEqual(parse_request(output.encode()).candidate.candidate_id, candidate)
            with tempfile.TemporaryDirectory() as folder:
                dest = Path(folder) / "requests"
                code, output, _ = self.run_cli(args + ["--requests-dir", str(dest), "--round-id", "r1"])
                self.assertEqual(code, 0)
                self.assertEqual(len(list(dest.glob("*.json"))), 1)
            i = args.index("--source-root")
            self.assertEqual(self.run_cli(args[:i] + args[i+2:])[0], 2)
            args[args.index(tool)] = "semgrep"
            self.assertEqual(self.run_cli(args)[0], 2)

    def test_cli_bad_report_and_scope_warnings(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkov.json"
            data = json.loads((EXAMPLES / "checkov.json").read_text())
            data["results"]["failed_checks"][0]["file_abs_path"] = "/private/SYNTHETIC-FILE"
            path.write_bytes(raw(data))
            args = self.args("checkov")
            args[args.index("--input") + 1] = str(path)
            code, output, errors = self.run_cli(args)
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(output)["counts"]["out_of_scope"], 1)
            self.assertNotIn("SYNTHETIC-FILE", output + errors)
            path.write_bytes(b'{"PRIVATE": "SYNTHETIC-FILE"}')
            code, output, errors = self.run_cli(args)
            self.assertEqual(code, 2)
            self.assertEqual(output, "")
            self.assertNotIn("SYNTHETIC-FILE", errors)
