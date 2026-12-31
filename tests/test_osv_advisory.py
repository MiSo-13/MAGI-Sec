"""Test local advisory comparison with synthetic records and no network."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.osv_advisory import (
    MATCH, NO_MATCH, UNKNOWN, UNVERIFIED, compare_advisories, render_advisory_request,
)
from magi_sec.adapters.scanner_import import import_trivy
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import collect_review, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation, FindingStatus, ParticipantRole

EXAMPLES = Path(__file__).resolve().parents[1] / "examples/advisory-check"
KEY = bytes(range(32))
SCAN = "2026-01-02T00:00:00Z"
RETRIEVED = "2026-01-03T00:00:00Z"
EVALUATED = "2026-01-04T00:00:00Z"


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        self.trivy = json.loads((EXAMPLES / "trivy.json").read_text())
        self.osv = json.loads((EXAMPLES / "osv.json").read_text())
        self.scope = parse_artifact_scope((EXAMPLES / "scope.json").read_bytes(), "artifact")

    def report(self):
        return import_trivy(json.dumps(self.trivy).encode(), self.scope, KEY,
                            engine_version="0.69.0", rules_version="synthetic-db", observed_at=SCAN)

    def compare(self, data=None, **kwargs):
        if data is None:
            data = self.osv
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return compare_advisories(self.report(), raw,
                                  retrieved_at=kwargs.pop("retrieved_at", RETRIEVED),
                                  evaluated_at=kwargs.pop("evaluated_at", EVALUATED), **kwargs)

    def python_relation(self, version=None, events=None, versions=None, range_type="ECOSYSTEM"):
        if version is not None:
            self.trivy["Results"][1]["Vulnerabilities"][0]["InstalledVersion"] = version
        entry = self.osv["vulns"][1]["affected"][0]
        if events is not None:
            entry["ranges"] = [{"type": range_type, "events": events}]
        if versions is not None:
            entry["versions"] = versions
        return next(x["relation"] for x in self.compare()["candidates"] if x["ecosystem"] == "PyPI")

    def test_example_matches_both_ecosystems(self):
        result = self.compare()
        self.assertEqual(result["counts"][MATCH], 2)
        self.assertFalse(result["provenance_verified"])
        self.assertEqual(result["coverage"], "NOT_ATTESTED")
        self.assertTrue(all(row["evidence_validation"] == "UNVALIDATED" for row in result["candidates"]))

    def test_fixed_exclusive(self):
        for version, expected in (("0.9", NO_MATCH), ("1.0", MATCH), ("2.0.9", MATCH), ("2.1", NO_MATCH)):
            with self.subTest(version=version):
                self.assertEqual(self.python_relation(version), expected)

    def test_last_affected_inclusive_and_zero_sentinel(self):
        events = [{"introduced": "0"}, {"last_affected": "2.0"}]
        for version, expected in (("0.0.dev1", MATCH), ("2.0.0", MATCH), ("2.0.1", NO_MATCH)):
            self.assertEqual(self.python_relation(version, events), expected)

    def test_reintroduced_and_open_end(self):
        events = [{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}]
        for version, expected in (("0.5", MATCH), ("1.5", NO_MATCH), ("3", MATCH)):
            self.assertEqual(self.python_relation(version, events), expected)

    def test_pep440_epoch_prerelease_and_ordering(self):
        events = [{"introduced": "1!2.0rc1"}, {"fixed": "1!2.0"}]
        for version, expected in (("9.9", NO_MATCH), ("1!2.0rc2", MATCH), ("1!2.0", NO_MATCH)):
            self.assertEqual(self.python_relation(version, events), expected)

    def test_explicit_versions_union_and_normalization(self):
        self.assertEqual(self.python_relation("3.0.0", versions=["3.0"]), MATCH)
        self.assertEqual(self.python_relation("3.1"), NO_MATCH)

    def test_unsupported_or_malformed_ranges(self):
        cases = [
            [{"introduced": "0"}, {"limit": "3"}],
            [{"fixed": "3"}],
            [{"introduced": "0"}, {"fixed": "3"}, {"introduced": "2"}],
            [{"introduced": "0"}, {"fixed": "3"}, {"introduced": "4"}, {"last_affected": "5"}],
            [{"introduced": "0", "fixed": "3"}],
            [{"introduced": "0"}, {"fixed": "nonsense"}],
            [{"introduced": "2"}, {"introduced": "3"}],
            [],
        ]
        for events in cases:
            with self.subTest(events=events):
                self.assertEqual(self.python_relation("2.0", events), UNKNOWN)
        self.assertEqual(self.python_relation("2.0", [{"introduced": "0"}], range_type="GIT"), UNKNOWN)
        self.assertEqual(self.python_relation("2.0", [{"introduced": "0"}], range_type="SEMVER"), UNKNOWN)

    def test_exact_hit_with_unorderable_range(self):
        self.assertEqual(self.python_relation("2.0", [{"introduced": "0"}],
                                              versions=["2.0"], range_type="GIT"), MATCH)

    def test_local_build_and_unparseable_installed_version(self):
        self.assertEqual(self.python_relation("2.0+downstream"), UNKNOWN)
        self.assertEqual(self.python_relation("not-a-version"), UNKNOWN)

    def test_maven_inequality_does_not_prove_exclusion(self):
        self.trivy["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.0"
        self.assertEqual(self.compare()["counts"][UNKNOWN], 1)

    def test_direct_id_or_alias_requires_same_package(self):
        self.osv["vulns"][0]["id"] = "SYNTHETIC-ADVISORY-001"
        self.osv["vulns"][0]["aliases"] = []
        self.assertEqual(self.compare()["counts"][MATCH], 2)
        self.osv["vulns"][0]["affected"][0]["package"]["name"] = "other:package"
        self.assertEqual(self.compare()["counts"][UNVERIFIED], 1)

    def test_unsupported_ecosystem_and_no_records(self):
        self.trivy["Results"][0]["Type"] = "debian"
        self.assertEqual(self.compare()["counts"][UNVERIFIED], 1)
        self.assertEqual(self.compare({})["counts"][UNVERIFIED], 2)

    def test_conflicting_advisories_remain_inconclusive(self):
        other = deepcopy(self.osv["vulns"][1])
        other["id"] = "SYNTHETIC-OTHER"
        other["affected"][0]["ranges"][0]["events"] = [{"introduced": "3"}]
        self.osv["vulns"].append(other)
        self.assertEqual(self.compare()["counts"][UNKNOWN], 1)

    def test_withdrawn_records_and_stale_snapshot(self):
        self.osv["vulns"][0]["withdrawn"] = "2026-01-02T00:00:00Z"
        self.assertEqual(self.compare()["counts"][UNVERIFIED], 1)
        result = self.compare(evaluated_at="2026-01-11T00:00:01Z")
        self.assertTrue(result["snapshot_stale"])
        self.assertEqual(result["counts"][UNVERIFIED], 2)

    def test_pagination_does_not_hide_partial_input(self):
        self.osv["next_page_token"] = "SYNTHETIC-PRIVATE-TOKEN"
        result = self.compare()
        self.assertTrue(result["response_partial"])
        self.assertEqual(result["counts"][UNVERIFIED], 2)
        self.assertNotIn("SYNTHETIC-PRIVATE-TOKEN", json.dumps(result))

    def test_invalid_timestamps_and_budget(self):
        for kwargs in (
            {"retrieved_at": "2026-01-03"},
            {"retrieved_at": "2025-12-31T00:00:00Z"},
            {"evaluated_at": SCAN},
            {"max_age_days": 0},
            {"max_age_days": 366},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(DetectorInputError):
                self.compare(**kwargs)
        with patch("magi_sec.adapters.osv_advisory.MAX_COMPARISON_WORK", 0):
            with self.assertRaises(DetectorInputError):
                self.compare()

    def test_duplicate_keys_records_and_oversized_input(self):
        for raw in (b'{"id":"A","id":"B"}', b'{"vulns": NaN}', b'[]'):
            with self.assertRaises(DetectorInputError):
                self.compare(raw)
        self.osv["vulns"].append(self.osv["vulns"][0])
        with self.assertRaises(DetectorInputError):
            self.compare()
        with patch("magi_sec.adapters.osv_advisory.MAX_ADVISORY_BYTES", 2):
            with self.assertRaises(DetectorInputError):
                self.compare()

    def test_single_record_supported(self):
        result = self.compare(self.osv["vulns"][0])
        self.assertEqual(result["counts"][MATCH], 1)
        self.assertEqual(result["counts"][UNVERIFIED], 1)

    def test_review_handoff_and_privacy(self):
        self.osv["vulns"][0]["details"] = "SYNTHETIC-PRIVATE-DESCRIPTION"
        self.osv["vulns"][0]["references"] = [{"url": "https://example.invalid/private"}]
        report, result = self.report(), self.compare()
        candidate_id = report.candidates[0].candidate_id
        output = render_advisory_request(report, result, candidate_id, "round-one", KEY)
        request = parse_request(output.encode())
        self.assertEqual(len(request.observations), 2)
        self.assertTrue(all(e.validation == EvidenceValidation.UNVALIDATED for e in request.observations))
        self.assertEqual(collect_review(request, {}).status, FindingStatus.INCONCLUSIVE)
        responses = {}
        for role in (ParticipantRole.ANALYZER, ParticipantRole.VERIFIER):
            responses[role] = json.dumps({
                "schema_version": "magi-participant-verdict/1",
                "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
                "round_id": request.round_id, "role": role.value, "run_id": role.value + "-synthetic",
                "verdict": "VULNERABLE", "rationale": "Synthetic version observation",
                "evidence_ids": [item.evidence_id for item in request.observations],
                "checks_attempted": [], "limitations": ["not independently validated"],
            }).encode()
        self.assertEqual(collect_review(request, responses).status, FindingStatus.POTENTIAL)
        self.assertEqual(output, render_advisory_request(report, result, candidate_id, "round-one", KEY))
        for private in ("SYNTHETIC-PRIVATE-DESCRIPTION", "example.invalid", "private/synthetic", KEY.hex()):
            self.assertNotIn(private, output + json.dumps(result))

    def test_cli(self):
        args = [
            "advisory-check", "--input", str(EXAMPLES / "trivy.json"),
            "--scope", str(EXAMPLES / "scope.json"), "--advisories", str(EXAMPLES / "osv.json"),
            "--engine-version", "0.69.0", "--rules-version", "synthetic-db",
            "--observed-at", SCAN, "--retrieved-at", RETRIEVED, "--evaluated-at", EVALUATED,
        ]
        def run(extra=()):
            output, errors = StringIO(), StringIO()
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
                with redirect_stdout(output), redirect_stderr(errors):
                    code = main(args + list(extra))
            return code, output.getvalue(), errors.getvalue()
        code, output, _ = run()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["counts"][MATCH], 2)
        candidate = json.loads(output)["candidates"][0]["candidate_id"]
        code, output, _ = run(["--review-candidate", candidate, "--round-id", "review-1"])
        self.assertEqual(code, 0)
        self.assertEqual(len(parse_request(output.encode()).observations), 2)
        self.assertEqual(run(["--round-id", "review-1"])[0], 2)
        self.assertEqual(run(["--max-age-days", "0"])[0], 2)
        self.assertEqual(run(["--evaluated-at", "2026-02-01T00:00:00Z"])[0], 3)

    def test_cli_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            link = Path(folder) / "link.json"
            link.symlink_to(EXAMPLES / "osv.json")
            args = ["advisory-check", "--input", str(EXAMPLES / "trivy.json"),
                    "--scope", str(EXAMPLES / "scope.json"), "--advisories", str(link),
                    "--engine-version", "0.69.0", "--rules-version", "synthetic",
                    "--observed-at", SCAN, "--retrieved-at", RETRIEVED, "--evaluated-at", EVALUATED]
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
                with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
                    self.assertEqual(main(args), 2)
            self.assertEqual(output.getvalue(), "")
