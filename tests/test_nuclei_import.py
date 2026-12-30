"""Offline Nuclei results: scope, privacy, deduplication and review handoff."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.nuclei_import import (
    ImportLimitError, export_review_requests, has_import_warnings, import_nuclei,
    render_import_json, render_review_request,
)
from magi_sec.adapters.nuclei_scope import (
    NucleiInputError, Origin, origin_only, parse_fingerprint_key, parse_scope,
)
from magi_sec.application.review import collect_review, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation, FindingStatus, ParticipantRole

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/nuclei-import"
KEY = bytes(range(32))  # deterministic synthetic key only


def json_bytes(value):
    return json.dumps(value).encode("utf-8")


class NucleiImportTests(unittest.TestCase):
    def setUp(self):
        self.scope_data = json.loads((EXAMPLE / "scope.json").read_text())
        self.scope = parse_scope(json_bytes(self.scope_data))
        self.base = json.loads((EXAMPLE / "results.jsonl").read_text().splitlines()[0])

    def ingest(self, rows, *, key=KEY, scope=None):
        content = b"".join(json_bytes(row) + b"\n" if isinstance(row, dict) else row for row in rows)
        return import_nuclei(BytesIO(content), scope or self.scope, key,
                             engine_version="v3.4.10", template_version="catalog-demo")

    def test_example_deduplicates_and_preserves_provenance(self):
        raw = (EXAMPLE / "results.jsonl").read_bytes()
        report = import_nuclei(BytesIO(raw), self.scope, KEY,
                               engine_version="v3.4.10", template_version="catalog-demo")
        self.assertEqual(report.source_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(report.source_bytes, len(raw))
        self.assertEqual(report.scope_sha256, self.scope.manifest_sha256)
        self.assertEqual(report.authorization_ref, "SYNTHETIC-REVIEW")
        self.assertEqual(report.counts["accepted_matches"], 3)
        self.assertEqual(report.counts["duplicates"], 1)
        self.assertEqual(report.counts["unique_candidates"], 2)
        self.assertEqual(report.counts["non_match"], 1)
        duplicate = next(c for c in report.candidates if c.occurrences == 2)
        self.assertEqual(duplicate.sample_lines, (1, 2))
        self.assertEqual(duplicate.first_seen, "2026-01-01T00:00:00+00:00")
        self.assertEqual(duplicate.last_seen, "2026-01-01T00:01:00+00:00")
        self.assertFalse(report.provenance_verified)
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertEqual(report.asset_summary[0].unique_candidates, 2)
        self.assertEqual(report.asset_summary[0].accepted_matches, 3)
        self.assertEqual(duplicate.evidence_validation, "UNVALIDATED")
        self.assertFalse(has_import_warnings(report))

    def test_output_never_copies_raw_evidence_or_urls(self):
        report = self.ingest([self.base])
        result = render_import_json(report)
        request = render_review_request(report, report.candidates[0].candidate_id, "round-1")
        for output in (result, request):
            for private in ("api.example.test", "/synthetic/orders", "session", "SYNTHETIC-QUERY-A",
                            "SYNTHETIC-RAW", "SYNTHETIC-PLACEHOLDER", "SYNTHETIC-EXTRACTED", KEY.hex()):
                self.assertNotIn(private, output)
        self.assertEqual(report.candidates[0].asset_id, "api-dev")

    def test_same_scope_and_key_stable_but_key_rotation_changes_ids(self):
        first = self.ingest([self.base]).candidates[0]
        next_row = dict(self.base, **{"matched-at": "https://API.EXAMPLE.TEST:443/synthetic/orders?session=changed",
                                     "timestamp": "2026-01-01T01:00:00Z"})
        second = self.ingest([next_row]).candidates[0]
        rotated = self.ingest([next_row], key=b"x" * 32).candidates[0]
        self.assertEqual(first.candidate_id, second.candidate_id)
        self.assertEqual(first.endpoint_fingerprint, second.endpoint_fingerprint)
        self.assertNotEqual(first.candidate_id, rotated.candidate_id)

    def test_distinct_endpoints_query_names_and_matchers_remain_distinct(self):
        report = self.ingest([
            self.base,
            dict(self.base, **{"matched-at": "https://api.example.test/synthetic/reports?session=a"}),
            dict(self.base, **{"matched-at": "https://api.example.test/synthetic/orders?other=a"}),
            dict(self.base, **{"matcher-name": "other-matcher"}),
        ])
        self.assertEqual(len(report.candidates), 4)

    def test_scope_exact_port_scheme_and_subdomain(self):
        for host in ("https://api.example.test:8443", "http://api.example.test",
                     "https://sub.api.example.test", "https://api.example.test.evil.test"):
            with self.subTest(host=host):
                report = self.ingest([dict(self.base, host=host, **{"matched-at": host + "/x"})])
                self.assertEqual(report.counts["out_of_scope"], 1)
                self.assertFalse(report.candidates)
                self.assertTrue(has_import_warnings(report))

    def test_disagreeing_origin_never_reinterprets_redirect(self):
        for override in ({"host": "https://other.example.test"}, {"url": "https://other.example.test/x"},
                         {"host": "api.example.test:444"}):
            with self.subTest(override=override):
                report = self.ingest([dict(self.base, **override)])
                self.assertEqual(report.counts["origin_conflict"], 1)
                self.assertFalse(report.candidates)

    def test_non_match_unsupported_and_invalid_rows_are_separate(self):
        report = self.ingest([self.base, dict(self.base, **{"matcher-status": False}),
                              dict(self.base, type="dns"), dict(self.base, **{"matcher-status": "true"}),
                              b"not-json\n", b'{"type":"http","type":"http"}\n', b"\n"])
        self.assertEqual(report.counts["non_match"], 1)
        self.assertEqual(report.counts["unsupported_protocol"], 1)
        self.assertEqual(report.counts["malformed"], 3)
        self.assertEqual(report.counts["blank"], 1)
        self.assertEqual(report.counts["accepted_matches"], 1)
        self.assertTrue(has_import_warnings(report))

    def test_userinfo_control_bad_port_and_non_absolute_url_rejected(self):
        for target in ("https://user:synthetic-password@api.example.test/x",
                       "https://api.example.test:0/x", "https://api.example.test:/x",
                       "https://api.example.test:65536/x", "https://api.example.test/with space",
                       "https://api.example.test\\outside.test/x", "api.example.test/x"):
            with self.subTest(target=target):
                report = self.ingest([dict(self.base, **{"matched-at": target})])
                self.assertEqual(report.counts["malformed"], 1)
                self.assertNotIn("synthetic-password", render_import_json(report))

    def test_ipv6_and_default_ports_normalize(self):
        self.assertEqual(origin_only("HTTPS://API.EXAMPLE.TEST.:443"), Origin("https", "api.example.test", 443))
        self.assertEqual(origin_only("https://[2001:db8:0::1]"), Origin("https", "2001:db8::1", 443))
        scope_data = dict(self.scope_data, assets=[{"asset_id": "ipv6-dev", "origin": "https://[2001:db8::1]"}])
        scope = parse_scope(json_bytes(scope_data))
        row = dict(self.base, host="[2001:db8::1]:443",
                   **{"matched-at": "https://[2001:db8:0:0::1]:443/synthetic"})
        self.assertEqual(self.ingest([row], scope=scope).candidates[0].asset_id, "ipv6-dev")

    def test_scope_rejects_wildcards_non_origin_and_duplicates(self):
        for origin in ("https://*.example.test", "https://api.example.test/path",
                       "https://api.example.test?x=y", "ftp://api.example.test", "https://user@api.example.test"):
            with self.subTest(origin=origin), self.assertRaises(NucleiInputError):
                parse_scope(json_bytes(dict(self.scope_data, assets=[{"asset_id": "a", "origin": origin}])))
        with self.assertRaises(NucleiInputError):
            parse_scope(json_bytes(dict(self.scope_data, assets=[
                {"asset_id": "a", "origin": "https://api.example.test"},
                {"asset_id": "b", "origin": "https://API.EXAMPLE.TEST:443"},
            ])))

    def test_classification_is_reference_not_applicability(self):
        info = {"severity": "HIGH", "classification": {
            "cve-id": ["cve-2021-44228", "not-a-cve"], "cwe-id": "cwe-862",
        }}
        report = self.ingest([dict(self.base, info=info)])
        candidate = report.candidates[0]
        self.assertEqual(candidate.cve_ids, ("CVE-2021-44228",))
        self.assertEqual(candidate.cwe_ids, ("CWE-862",))
        self.assertEqual(candidate.reported_severities, ("high",))
        self.assertEqual(candidate.status, "UNVERIFIED")
        self.assertEqual(report.counts["discarded_classification_values"], 1)
        self.assertNotIn("not-a-cve", render_import_json(report))

    def test_repeat_observations_preserve_reported_severity_disagreement(self):
        report = self.ingest([self.base, dict(self.base, info={"severity": "critical"})])
        self.assertEqual(report.candidates[0].reported_severities, ("critical", "medium"))
        self.assertEqual(report.candidates[0].status, "UNVERIFIED")

    def test_timestamp_timezone_and_missing_identity_rejected(self):
        for row in (dict(self.base, timestamp="2026-01-01"), dict(self.base, **{"template-id": None}),
                    dict(self.base, **{"matched-at": None}), dict(self.base, info=None)):
            with self.subTest(row=row.keys()):
                self.assertEqual(self.ingest([row]).counts["malformed"], 1)

    def test_input_limits_abort_not_partial(self):
        for limit, value in (("MAX_LINE_BYTES", 4), ("MAX_FILE_BYTES", 4),
                             ("MAX_LINES", 1), ("MAX_CANDIDATES", 1)):
            with self.subTest(limit=limit), patch(f"magi_sec.adapters.nuclei_import.{limit}", value):
                with self.assertRaises(ImportLimitError):
                    self.ingest([self.base, dict(self.base, **{"matcher-name": "other"})])

    def test_diagnostics_and_sample_lines_are_bounded(self):
        report = self.ingest([b"bad\n"] * 60 + [self.base] * 10)
        self.assertEqual(report.counts["malformed"], 60)
        self.assertEqual(len(report.diagnostics), 50)
        self.assertEqual(report.candidates[0].occurrences, 10)
        self.assertEqual(len(report.candidates[0].sample_lines), 5)

    def test_empty_report_is_not_proof_of_safety(self):
        report = self.ingest([])
        self.assertEqual(len(report.candidates), 0)
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertEqual(report.asset_summary[0].accepted_matches, 0)
        self.assertEqual(report.asset_summary[0].coverage, "NOT_ATTESTED")

    def test_review_request_integration_does_not_promote_scanner_evidence(self):
        report = self.ingest([self.base])
        request = parse_request(render_review_request(report, report.candidates[0].candidate_id, "round-1").encode())
        roles = tuple(ParticipantRole)
        responses = {}
        for role in roles[:2]:
            responses[role] = json_bytes({
                "schema_version": "magi-participant-verdict/1",
                "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
                "round_id": request.round_id, "role": role.value, "run_id": role.value + "-synthetic",
                "verdict": "VULNERABLE", "rationale": "Synthetic scanner observation",
                "evidence_ids": [request.observations[0].evidence_id], "checks_attempted": [],
                "limitations": ["Not verified"],
            })
        decision = collect_review(request, responses)
        self.assertEqual(decision.status, FindingStatus.POTENTIAL)
        self.assertEqual(decision.evidence[0].validation, EvidenceValidation.UNVALIDATED)
        self.assertFalse(decision.coverage.complete)

    def test_batch_export_no_overwrite(self):
        report = self.ingest([self.base, dict(self.base, **{"matcher-name": "other"})])
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "requests"
            self.assertEqual(export_review_requests(report, output, "round-1"), 2)
            files = sorted(output.glob("*.json"))
            self.assertEqual(len(files), 2)
            original = files[0].read_bytes()
            self.assertEqual(parse_request(original).round_id, "round-1")
            with self.assertRaises(FileExistsError):
                export_review_requests(report, output, "round-2")
            self.assertEqual(files[0].read_bytes(), original)

    def test_key_required_and_exact_length(self):
        self.assertEqual(parse_fingerprint_key(KEY.hex()), KEY)
        for invalid in (None, "", "x" * 64, "00" * 31):
            with self.subTest(invalid=invalid), self.assertRaises(NucleiInputError):
                parse_fingerprint_key(invalid)


class NucleiCLITests(unittest.TestCase):
    def args(self, path=None):
        return ["nuclei-import", "--scope", str(EXAMPLE / "scope.json"),
                "--input", str(path or EXAMPLE / "results.jsonl"),
                "--engine-version", "v3.4.10", "--template-version", "catalog-demo"]

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_clean_import_and_selected_review(self):
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            code, output, _ = self.invoke(self.args())
            self.assertEqual(code, 0)
            candidate = json.loads(output)["candidates"][0]["candidate_id"]
            code, output, _ = self.invoke(self.args() + ["--review-candidate", candidate, "--round-id", "r1"])
            self.assertEqual(code, 0)
            self.assertEqual(parse_request(output.encode()).candidate.candidate_id, candidate)

    def test_cli_missing_key_and_round_return_two(self):
        with patch.dict(os.environ, {}, clear=True):
            code, output, _ = self.invoke(self.args())
            self.assertEqual(code, 2)
            self.assertEqual(output, "")
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            code, output, _ = self.invoke(self.args() + ["--review-candidate", "missing"])
            self.assertEqual(code, 2)
            self.assertEqual(output, "")

    def test_warning_exit_is_not_successful_safety_check(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "bad.jsonl"
            file.write_bytes(b"bad-secret\n" + (EXAMPLE / "results.jsonl").read_bytes())
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
                code, output, error = self.invoke(self.args(file))
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(output)["counts"]["malformed"], 1)
            self.assertNotIn("bad-secret", output + error)
