"""Detector-neutral SAST/SCA/DAST imports; no scanner or model execution."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.nuclei_import import import_nuclei
from magi_sec.adapters.nuclei_scope import parse_scope
from magi_sec.adapters.scanner_import import (
    ScanLimitError, import_semgrep, import_trivy, normalize_nuclei,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import (
    export_detector_requests, render_detector_report, render_detector_request,
)
from magi_sec.application.review import collect_review, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation, FindingStatus, ParticipantRole

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples/scanner-import"
NUCLEI = ROOT / "examples/nuclei-import"
KEY = bytes(range(32))
OBSERVED = "2026-01-01T00:00:00Z"


def raw(data):
    return json.dumps(data).encode()


class ScannerImportTests(unittest.TestCase):
    def setUp(self):
        self.semgrep = json.loads((EXAMPLES / "semgrep.json").read_text())
        self.trivy = json.loads((EXAMPLES / "trivy.json").read_text())
        self.source_scope = parse_artifact_scope((EXAMPLES / "semgrep-scope.json").read_bytes(), "source")
        self.artifact_scope = parse_artifact_scope((EXAMPLES / "trivy-scope.json").read_bytes(), "artifact")

    def sast(self, data=None, **kwargs):
        return import_semgrep(raw(self.semgrep if data is None else data), self.source_scope, KEY,
                              engine_version="1.100.0", rules_version="demo-rules",
                              observed_at=kwargs.get("observed_at", OBSERVED))

    def sca(self, data=None):
        return import_trivy(raw(self.trivy if data is None else data), self.artifact_scope, KEY,
                            engine_version="0.69.0", rules_version="demo-db", observed_at=OBSERVED)

    def test_semgrep_candidate_has_structure_not_source(self):
        report = self.sast()
        candidate = report.candidates[0]
        self.assertEqual(report.category, "SAST")
        self.assertEqual(candidate.cwe_ids, ("CWE-862",))
        self.assertEqual(candidate.source_location.start_line, 10)
        self.assertEqual(candidate.source_refs, ("/results/0",))
        self.assertEqual(candidate.evidence_validation, "UNVALIDATED")
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertFalse(report.has_warnings)
        self.assertEqual(report.source_sha256, hashlib.sha256(raw(self.semgrep)).hexdigest())
        for output in (render_detector_report(report), render_detector_request(report, candidate.candidate_id, "r1")):
            for private in ("src/synthetic/handlers.py", "SYNTHETIC-DESCRIPTION",
                            "SYNTHETIC-SOURCE", "SYNTHETIC-METAVAR", KEY.hex()):
                self.assertNotIn(private, output)

    def test_semgrep_scope_boundary_traversal_and_absolute_paths(self):
        base = self.semgrep["results"][0]
        for path, category in (
            ("src-other/file.py", "out_of_scope"), ("/src/file.py", "malformed"),
            ("src/../private/file.py", "malformed"), ("C:\\src\\file.py", "malformed"),
        ):
            with self.subTest(path=path):
                self.semgrep["results"] = [dict(base, path=path)]
                report = self.sast()
                self.assertEqual(report.counts[category], 1)
                self.assertFalse(report.candidates)
                self.assertTrue(report.has_warnings)

    def test_semgrep_distinct_rules_and_ranges_stay_distinct(self):
        base = self.semgrep["results"][0]
        changed = deepcopy(base)
        changed["start"]["line"] = 11
        self.semgrep["results"] = [base, deepcopy(base), changed,
                                   dict(base, check_id="synthetic.other-rule")]
        report = self.sast()
        self.assertEqual(len(report.candidates), 3)
        self.assertEqual(report.counts["duplicates"], 1)
        duplicate = next(c for c in report.candidates if c.occurrences == 2)
        self.assertEqual(duplicate.source_refs, ("/results/0", "/results/1"))
        self.assertEqual(self.sast().candidates, report.candidates)

    def test_semgrep_ignored_and_secrets_do_not_become_findings(self):
        base = self.semgrep["results"][0]
        ignored, secret, correctness = (deepcopy(base) for _ in range(3))
        ignored["extra"]["is_ignored"] = True
        secret["extra"]["validation_state"] = "confirmed_valid"
        correctness["extra"]["metadata"]["category"] = "correctness"
        self.semgrep["results"] = [base, ignored, secret, correctness]
        report = self.sast()
        self.assertEqual(report.counts["ignored"], 1)
        self.assertEqual(report.counts["unsupported"], 2)
        self.assertEqual(len(report.candidates), 1)
        self.assertTrue(report.has_warnings)

    def test_modern_oss_no_validator_code_matches_remain_unvalidated(self):
        base = self.semgrep["results"][0]
        base["extra"].update(engine_kind="OSS", validation_state="NO_VALIDATOR")
        base["extra"]["metadata"]["category"] = "security"
        report = self.sast()
        self.assertFalse(report.has_warnings)
        self.assertEqual(len(report.candidates), 1)
        self.assertEqual(report.candidates[0].evidence_validation, "UNVALIDATED")
        for key, value in (("engine_kind", "PRO"), ("validation_state", "CONFIRMED_VALID"),
                           ("validation_state", "CONFIRMED_INVALID"), ("validation_state", "VALIDATION_ERROR")):
            changed = deepcopy(base)
            changed["extra"][key] = value
            self.semgrep["results"] = [changed]
            report = self.sast()
            self.assertEqual(report.counts["unsupported"], 1)
            self.assertFalse(report.candidates)
        for category in ("secrets", "correctness", None):
            changed = deepcopy(base)
            changed["extra"]["metadata"]["category"] = category
            self.semgrep["results"] = [changed]
            self.assertEqual(self.sast().counts["unsupported"], 1)

    def test_semgrep_errors_skips_and_version_mismatch(self):
        self.semgrep["errors"] = [{"message": "SYNTHETIC-SECRET-ERROR"}]
        self.semgrep["paths"]["skipped"] = [{"path": "private/file.py"}]
        self.semgrep["skipped_rules"] = ["synthetic-disabled-rule"]
        self.semgrep["version"] = "1.99.0"
        report = self.sast()
        self.assertEqual(report.counts["scanner_errors"], 1)
        self.assertEqual(report.counts["scanner_skipped"], 2)
        self.assertEqual(report.counts["version_mismatch"], 1)
        self.assertNotIn("SYNTHETIC-SECRET-ERROR", render_detector_report(report))
        self.assertTrue(report.has_warnings)

    def test_semgrep_bad_coordinates_no_candidate(self):
        self.semgrep["results"][0]["start"]["line"] = True
        report = self.sast()
        self.assertEqual(report.counts["malformed"], 1)
        self.assertFalse(report.candidates)

    def test_source_scope_overlapping_prefixes_rejected(self):
        scope = json.loads((EXAMPLES / "semgrep-scope.json").read_text())
        scope["assets"].append({"asset_id": "other", "path_prefix": "src/subdir"})
        with self.assertRaises(DetectorInputError):
            parse_artifact_scope(raw(scope), "source")

    def test_trivy_package_versions_and_provenance_not_validated(self):
        report = self.sca()
        candidate = report.candidates[0]
        self.assertEqual(report.category, "SCA")
        self.assertEqual(candidate.package.name, "example.synthetic:sample-library")
        self.assertEqual(candidate.package.installed_version, "1.0.0")
        self.assertEqual(candidate.package.reported_fixed_versions, ("1.0.1",))
        self.assertEqual(candidate.package.reported_statuses, ("fixed",))
        self.assertEqual(candidate.status, "UNVERIFIED")
        self.assertFalse(report.provenance_verified)
        for output in (render_detector_report(report),
                       render_detector_request(report, candidate.candidate_id, "r1")):
            for private in ("synthetic/backend:demo", "private/synthetic", "pkg:maven/", "SYNTHETIC-ADVISORY-TEXT"):
                self.assertNotIn(private, output)

    def test_trivy_exact_artifact_scope_required(self):
        for key, value in (("ArtifactName", "synthetic/other:demo"), ("ArtifactType", "filesystem")):
            with self.subTest(key=key):
                data = dict(self.trivy, **{key: value})
                with self.assertRaises(DetectorInputError):
                    self.sca(data)

    def test_trivy_schema_version_and_missing_results_rejected(self):
        with self.assertRaises(DetectorInputError):
            self.sca(dict(self.trivy, SchemaVersion=3))
        data = dict(self.trivy)
        del data["Results"]
        with self.assertRaises(DetectorInputError):
            self.sca(data)

    def test_trivy_duplicate_preserves_fixed_version_disagreement(self):
        result = self.trivy["Results"][0]
        base = result["Vulnerabilities"][0]
        result["Vulnerabilities"] = [base, dict(base, FixedVersion="1.1.0, 1.2.0", Severity="CRITICAL")]
        candidate = self.sca().candidates[0]
        self.assertEqual(candidate.occurrences, 2)
        self.assertEqual(candidate.package.reported_fixed_versions, ("1.0.1", "1.1.0", "1.2.0"))
        self.assertEqual(candidate.reported_severities, ("critical", "high"))

    def test_trivy_distinct_package_version_and_location_stay_distinct(self):
        result = self.trivy["Results"][0]
        base = result["Vulnerabilities"][0]
        result["Vulnerabilities"] = [base, dict(base, InstalledVersion="2.0.0"),
                                     dict(base, PkgPath="private/other.jar")]
        self.assertEqual(len(self.sca().candidates), 3)

    def test_trivy_does_not_retain_secrets_or_misconfigurations(self):
        self.trivy["Results"][0]["Secrets"] = [{"Match": "SYNTHETIC-SECRET"}]
        self.trivy["Results"][0]["Misconfigurations"] = [{"CauseMetadata": "SYNTHETIC-CONFIG"}]
        report = self.sca()
        self.assertEqual(report.counts["unsupported"], 2)
        self.assertEqual(len(report.candidates), 1)
        self.assertNotIn("SYNTHETIC-SECRET", render_detector_report(report))
        self.assertNotIn("SYNTHETIC-CONFIG", render_detector_report(report))

    def test_trivy_cve_only_reference_not_confirmation(self):
        self.trivy["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"] = "CVE-2021-44228"
        report = self.sca()
        self.assertEqual(report.candidates[0].cve_ids, ("CVE-2021-44228",))
        self.assertEqual(report.candidates[0].status, "UNVERIFIED")
        self.assertEqual(report.coverage, "NOT_ATTESTED")

    def test_zero_results_does_not_attest_coverage(self):
        self.semgrep["results"] = []
        self.trivy["Results"] = None
        for report in (self.sast(), self.sca()):
            self.assertFalse(report.candidates)
            self.assertEqual(report.coverage, "NOT_ATTESTED")
            self.assertEqual(report.asset_summary[0].coverage, "NOT_ATTESTED")

    def test_report_bound_duplicate_json_and_timestamp(self):
        with patch("magi_sec.adapters.scanner_import.MAX_JSON_BYTES", 10):
            with self.assertRaises(ScanLimitError):
                self.sast()
        with self.assertRaises(DetectorInputError):
            self.sast(observed_at="2026-01-01")
        with self.assertRaises(DetectorInputError):
            import_semgrep(b'{"results":[],"results":[]}', self.source_scope, KEY,
                           engine_version="1.0", rules_version="rules", observed_at=OBSERVED)
        with patch("magi_sec.adapters.scanner_import.MAX_CANDIDATES", 0):
            with self.assertRaises(ScanLimitError):
                self.sast()

    def test_nuclei_bridge_keeps_legacy_candidate_ids_and_scope(self):
        legacy = import_nuclei(BytesIO((NUCLEI / "results.jsonl").read_bytes()),
                               parse_scope((NUCLEI / "scope.json").read_bytes()), KEY,
                               engine_version="v3.4.10", template_version="demo")
        report = normalize_nuclei(legacy)
        self.assertEqual(report.category, "DAST")
        self.assertEqual([c.candidate_id for c in report.candidates],
                         [c.candidate_id for c in legacy.candidates])
        self.assertEqual(report.counts, legacy.counts)
        self.assertEqual(report.scope_sha256, legacy.scope_sha256)
        self.assertEqual(report.candidates[0].evidence_validation, "UNVALIDATED")

    def test_each_detector_request_enters_same_consensus_without_promotion(self):
        legacy = import_nuclei(BytesIO((NUCLEI / "results.jsonl").read_bytes()),
                               parse_scope((NUCLEI / "scope.json").read_bytes()), KEY,
                               engine_version="v3.4.10", template_version="demo")
        for report in (self.sast(), self.sca(), normalize_nuclei(legacy)):
            with self.subTest(tool=report.detector):
                candidate = report.candidates[0]
                request = parse_request(render_detector_request(report, candidate.candidate_id, "r1").encode())
                self.assertEqual(request.observations[0].validation, EvidenceValidation.UNVALIDATED)
                responses = {}
                for role in (ParticipantRole.ANALYZER, ParticipantRole.VERIFIER):
                    responses[role] = raw({
                        "schema_version": "magi-participant-verdict/1",
                        "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
                        "round_id": request.round_id, "role": role.value, "run_id": role.value + "-demo",
                        "verdict": "VULNERABLE", "rationale": "Synthetic observation",
                        "evidence_ids": [request.observations[0].evidence_id],
                        "checks_attempted": [], "limitations": ["not verified"],
                    })
                decision = collect_review(request, responses)
                self.assertEqual(decision.status, FindingStatus.POTENTIAL)

    def test_neutral_batch_export_never_overwrites(self):
        report = self.sca()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "requests"
            self.assertEqual(export_detector_requests(report, path, "round-1"), 1)
            file = next(path.glob("*.json"))
            original = file.read_bytes()
            self.assertEqual(parse_request(original).round_id, "round-1")
            with self.assertRaises(FileExistsError):
                export_detector_requests(report, path, "round-2")
            self.assertEqual(file.read_bytes(), original)


class DetectorCLITests(unittest.TestCase):
    def args(self, tool):
        root = NUCLEI if tool == "nuclei" else EXAMPLES
        args = ["scan-import", "--tool", tool,
                "--input", str(root / ("results.jsonl" if tool == "nuclei" else tool + ".json")),
                "--scope", str(root / ("scope.json" if tool == "nuclei" else tool + "-scope.json")),
                "--engine-version", {"nuclei": "v3.4.10", "semgrep": "1.100.0", "trivy": "0.69.0"}[tool],
                "--rules-version", "synthetic"]
        if tool != "nuclei":
            args += ["--observed-at", OBSERVED]
        return args

    def invoke(self, args):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_all_three_tools_share_command_and_report_schema(self):
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            for tool in ("nuclei", "semgrep", "trivy"):
                with self.subTest(tool=tool):
                    code, output, _ = self.invoke(self.args(tool))
                    self.assertEqual(code, 0)
                    report = json.loads(output)
                    self.assertEqual(report["schema_version"], "magi-detector-report/1")
                    self.assertEqual(report["detector"], tool)

    def test_export_selection_and_missing_observed_at(self):
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            code, output, _ = self.invoke(self.args("trivy"))
            self.assertEqual(code, 0)
            candidate = json.loads(output)["candidates"][0]["candidate_id"]
            code, output, _ = self.invoke(self.args("trivy") + ["--review-candidate", candidate, "--round-id", "r1"])
            self.assertEqual(code, 0)
            self.assertEqual(parse_request(output.encode()).candidate.candidate_id, candidate)
            code, output, _ = self.invoke(self.args("trivy")[:-2])
            self.assertEqual(code, 2)
            self.assertEqual(output, "")
