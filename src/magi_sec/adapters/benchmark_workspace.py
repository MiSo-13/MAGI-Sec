"""Private fixed-corpus evaluation; only built-in probes can validate evidence."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

from magi_sec.application.benchmark import Metrics, majority_prediction, verified_prediction
from magi_sec.application.detector_identity import DetectorInputError, fingerprint, safe_label
from magi_sec.application.review import (
    REQUEST_SCHEMA, ReviewInputError, collect_review, decode_object, parse_request,
)
from magi_sec.domain.consensus import POLICY_VERSION
from magi_sec.domain.models import (
    AssessmentState, CheckState, EvidenceDirection, EvidenceRecord, EvidenceValidation,
    FindingStatus, ParticipantRole, RequiredCheck, VerificationCoverage,
)

from .document_io import read_document, require_directory, write_new_document
from .local_fixtures import CASES, CORPUS_VERSION, FIXTURE_SCOPE, FixtureCase, FixtureResult, execute_fixture

MANIFEST_SCHEMA = "magi-benchmark-manifest/1"
REPORT_SCHEMA = "magi-benchmark-report/1"


def _encode(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _seal(key: bytes, data: dict) -> str:
    return fingerprint(key, "benchmark-manifest/1", _encode(data).decode("ascii"))


def _request(case: FixtureCase, result: FixtureResult, round_id: str, observed_at: str) -> bytes:
    # No expected label, omitted control, validated direction or trusted check
    # state is copied. The reviewer sees the policy and minimized observations.
    observation = result.observations[0]
    return _encode({
        "schema_version": REQUEST_SCHEMA, "scope_id": FIXTURE_SCOPE,
        "candidate_id": case.case_id, "round_id": round_id, "asset": "in-process-synthetic-api",
        "weakness": case.weakness, "location": case.control.value,
        "observations": [
            {"evidence_id": "fixture-policy", "source": "synthetic API contract",
             "method": "policy review", "reference": case.policy, "observed_at": observed_at},
            {"evidence_id": "fixture-observation", "source": "in-process fixture response",
             "method": "bounded local behavior check", "reference":
                 f"Authorized baseline: {'available' if observation.baseline_ok else 'unavailable'}; "
                 f"boundary observation: {observation.boundary}.", "observed_at": observed_at},
        ],
    })


def _oracle_valid(case: FixtureCase, result: FixtureResult) -> bool:
    return result.valid and result.direction is case.expected


def prepare_benchmark(destination: Path, key: bytes, round_id: str) -> dict:
    """Execute only the fixed corpus, then prepare separate local review requests."""
    safe_label(round_id)
    if os.path.lexists(destination):
        raise DetectorInputError("benchmark destination already exists")
    observed_at = datetime.now(UTC).isoformat()
    requests = {}
    for case in CASES:
        result = execute_fixture(case)
        if not _oracle_valid(case, result):
            raise DetectorInputError("benchmark fixture failed its labeled oracle; no bundle prepared")
        requests[case.case_id] = _request(case, result, round_id, observed_at)
    manifest = {
        "schema_version": MANIFEST_SCHEMA, "corpus_version": CORPUS_VERSION,
        "scope_id": FIXTURE_SCOPE, "round_id": round_id, "policy_version": POLICY_VERSION,
        "observed_at": observed_at, "fixture_cases": len(CASES),
        "requests": [{"candidate_id": ident, "request_sha256": _sha(raw)} for ident, raw in requests.items()],
    }
    manifest["manifest_hmac_sha256"] = _seal(key, manifest)
    destination.mkdir(mode=0o700)
    (destination / "requests").mkdir(mode=0o700)
    (destination / "verdicts").mkdir(mode=0o700)
    for role in ParticipantRole:
        (destination / "verdicts" / role.value).mkdir(mode=0o700)
    for ident, raw in requests.items():
        write_new_document(destination / "requests" / f"{ident}.json", raw)
    write_new_document(destination / "manifest.json", _encode(manifest))
    return manifest


def _load(directory: Path, key: bytes) -> tuple[dict, dict[str, bytes]]:
    require_directory(directory)
    manifest = decode_object(read_document(directory / "manifest.json"))
    seal = manifest.pop("manifest_hmac_sha256", None)
    if not isinstance(seal, str) or not re.fullmatch(r"[0-9a-f]{64}", seal) or not hmac.compare_digest(seal, _seal(key, manifest)):
        raise DetectorInputError("benchmark manifest seal mismatch")
    manifest["manifest_hmac_sha256"] = seal
    if (
        manifest.get("schema_version") != MANIFEST_SCHEMA
        or manifest.get("corpus_version") != CORPUS_VERSION
        or manifest.get("scope_id") != FIXTURE_SCOPE
        or manifest.get("policy_version") != POLICY_VERSION
        or manifest.get("fixture_cases") != len(CASES)
    ):
        raise DetectorInputError("benchmark corpus, scope or policy version mismatch")
    safe_label(manifest.get("round_id"))
    observed_at = manifest.get("observed_at")
    try:
        if not isinstance(observed_at, str) or datetime.fromisoformat(observed_at).utcoffset() is None:
            raise ValueError
    except (ValueError, OverflowError):
        raise DetectorInputError("invalid benchmark observation time") from None
    entries = manifest.get("requests")
    if not isinstance(entries, list) or len(entries) != len(CASES):
        raise DetectorInputError("invalid benchmark request inventory")
    require_directory(directory / "requests")
    require_directory(directory / "verdicts")
    for role in ParticipantRole:
        require_directory(directory / "verdicts" / role.value)
    requests = {}
    for case, entry in zip(CASES, entries, strict=True):
        if not isinstance(entry, dict) or entry.get("candidate_id") != case.case_id:
            raise DetectorInputError("benchmark candidate identity mismatch")
        raw = read_document(directory / "requests" / f"{case.case_id}.json")
        if _sha(raw) != entry.get("request_sha256"):
            raise DetectorInputError("benchmark request integrity mismatch")
        request = parse_request(raw)
        if (
            request.candidate.scope_id != FIXTURE_SCOPE or request.candidate.candidate_id != case.case_id
            or request.round_id != manifest["round_id"] or request.candidate.weakness != case.weakness
            or request.candidate.location != case.control.value
        ):
            raise DetectorInputError("benchmark request identity mismatch")
        requests[case.case_id] = raw
    return manifest, requests


def _read_verdicts(directory: Path, case_id: str, key: bytes) -> tuple[dict, dict]:
    responses, digests = {}, {}
    for role in ParticipantRole:
        try:
            raw = read_document(directory / "verdicts" / role.value / f"{case_id}.json")
        except FileNotFoundError:
            responses[role] = AssessmentState.UNAVAILABLE
        except ReviewInputError:
            responses[role] = AssessmentState.INVALID
        except OSError:
            responses[role] = AssessmentState.FAILED
        else:
            responses[role] = raw
            digests[role] = fingerprint(key, "benchmark-verdict/1", case_id, role.value, _sha(raw))
    return responses, digests


def evaluate_benchmark(directory: Path, key: bytes) -> dict:
    """Reexecute the fixed oracle, then score initial votes and verified decisions.

    Neither request, label file, model response, nor editable report may
    assert validation or coverage. Evidence is minted only within this
    fixed fixture scope from this invocation's repeatable behavior tests.
    """
    manifest, requests = _load(directory, key)
    majority_metrics, verified_metrics = Metrics(), Metrics()
    states, statuses = Counter(), Counter()
    findings = []
    invalid_oracles = 0
    validated_cases = 0
    evidence_count = 0
    for case in CASES:
        raw = requests[case.case_id]
        request = parse_request(raw)
        result = execute_fixture(case)
        # Verify the prepared observation is still exactly what this build
        # produces. A changed fixture cannot inherit earlier review evidence.
        valid = _oracle_valid(case, result) and hmac.compare_digest(
            raw, _request(case, result, manifest["round_id"], manifest["observed_at"]),
        )
        trusted_evidence = ()
        if valid:
            validated_cases += 1
            evidence_count += 1
            assert result.direction is not None
            trusted_evidence = (EvidenceRecord(
                evidence_id="fixture-verified-behavior", scope_id=FIXTURE_SCOPE,
                candidate_id=case.case_id, round_id=manifest["round_id"],
                source="built-in local fixture verifier", method="two fresh in-process probe sequences",
                observed_at=datetime.now(UTC), reference=result.observations[0].boundary,
                direction=result.direction, validation=EvidenceValidation.VALIDATED,
                reproducible=True, source_version=CORPUS_VERSION,
            ),)
            coverage_checks = result.checks
        else:
            invalid_oracles += 1
            # A changed or broken oracle grants no trusted coverage.
            coverage_checks = tuple(RequiredCheck(check.check_id, CheckState.UNAVAILABLE) for check in result.checks)
        coverage = VerificationCoverage(FIXTURE_SCOPE, case.case_id, manifest["round_id"], coverage_checks)
        responses, digests = _read_verdicts(directory, case.case_id, key)
        decision = collect_review(request, responses, trusted_evidence=trusted_evidence, trusted_coverage=coverage)
        majority = majority_prediction(decision)
        verified = verified_prediction(decision)
        if valid:
            expected_positive = case.expected is EvidenceDirection.SUPPORTS
            majority_metrics.add(expected_positive=expected_positive, prediction=majority)
            verified_metrics.add(expected_positive=expected_positive, prediction=verified)
        # Failed/invalid and abstaining participants remain visible. No model
        # free text, claimed provider, raw run ID or response is exported.
        participants = []
        for assessment in decision.assessments:
            states[assessment.state.value] += 1
            participants.append({
                "role": assessment.role.value, "state": assessment.state.value,
                "verdict": assessment.verdict.value if assessment.verdict else None,
                "evidence_ids": assessment.evidence_ids,
                "run_id_hmac_sha256": fingerprint(key, "benchmark-run/1", case.case_id, assessment.run_id),
                "response_hmac_sha256": digests.get(assessment.role),
            })
        statuses[decision.status.value] += 1
        findings.append({
            "candidate_id": case.case_id, "control": case.control.value, "weakness": case.weakness,
            "request_sha256": _sha(raw),
            "expected": "POLICY_VIOLATION" if case.expected is EvidenceDirection.SUPPORTS else "POLICY_SATISFIED",
            "oracle_valid": valid, "observed_direction": result.direction.value if result.direction else None,
            "observations": [{"baseline_ok": obs.baseline_ok, "boundary": obs.boundary} for obs in result.observations],
            "checks": [asdict(check) for check in coverage.checks], "coverage_complete": coverage.complete,
            "evidence_validation": "VALIDATED_FIXTURE_ONLY" if valid else "UNVALIDATED",
            "validated_evidence": [{"evidence_id": e.evidence_id, "direction": e.direction.value,
                                    "reproducible": e.reproducible, "source_version": e.source_version,
                                    "source": e.source, "method": e.method, "reference": e.reference,
                                    "observed_at": e.observed_at.isoformat()}
                                   for e in trusted_evidence],
            "majority_prediction": majority.value, "verified_prediction": verified.value,
            "status": decision.status.value, "reason": decision.reason.value, "votes": asdict(decision.votes),
            "participants": participants,
        })
    expected_results = len(CASES) * len(ParticipantRole)
    return {
        "schema_version": REPORT_SCHEMA, "corpus_version": CORPUS_VERSION,
        "scope_id": FIXTURE_SCOPE, "round_id": manifest["round_id"], "policy_version": POLICY_VERSION,
        "manifest_hmac_sha256": manifest["manifest_hmac_sha256"],
        "prepared_at": manifest["observed_at"],
        "evaluated_at": datetime.now(UTC).isoformat(),
        "evaluation_scope": "built_in_in_process_fixtures_only",
        "session_isolation": "not_attested", "production_coverage": "NOT_ATTESTED",
        "has_warnings": invalid_oracles > 0 or states[AssessmentState.COMPLETED.value] != expected_results,
        "counts": {
            "cases": len(CASES), "valid_oracles": validated_cases, "invalid_oracles": invalid_oracles,
            "validated_fixture_records": evidence_count, "expected_participant_results": expected_results,
            "participant_states": {state.value: states[state.value] for state in AssessmentState},
            "finding_statuses": {status.value: statuses[status.value] for status in FindingStatus},
            "abstaining_participants": sum(f["votes"]["abstain"] for f in findings),
        },
        "metrics": {"initial_majority": majority_metrics.report(), "evidence_aware_consensus": verified_metrics.report()},
        "findings": findings,
    }


def render_benchmark_markdown(report: dict) -> str:
    lines = [
        f"# MAGI local fixture benchmark — {report['corpus_version']}",
        "", "**Synthetic in-process policy fixtures only; no production coverage or real-model accuracy attestation.**",
        "", f"Cases: {report['counts']['cases']} · Valid oracles: {report['counts']['valid_oracles']} · "
        f"Invalid oracles: {report['counts']['invalid_oracles']}",
        "", "| Metric | Initial majority | Evidence-aware consensus |", "| --- | ---: | ---: |",
    ]
    left, right = report["metrics"]["initial_majority"], report["metrics"]["evidence_aware_consensus"]

    def display(value: float | int | None) -> str:
        if value is None:
            return "—"
        return f"{value:.1%}" if isinstance(value, float) else str(value)

    for name in left:
        lines.append(f"| {name} | {display(left[name])} | {display(right[name])} |")
    lines.extend(["", "## Fixture-level results", "",
                  "| Candidate | Control | Expected | Oracle valid | Majority | Consensus |",
                  "| --- | --- | --- | --- | --- | --- |"])
    for item in report["findings"]:
        lines.append(f"| {item['candidate_id']} | {item['control']} | {item['expected']} | "
                     f"{'Yes' if item['oracle_valid'] else 'No'} | {item['majority_prediction']} | {item['status']} |")
    return "\n".join(lines) + "\n"
