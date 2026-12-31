"""Private fixed-corpus evaluation; only built-in probes can validate evidence."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

from magi_sec.application.benchmark import Metrics, majority_prediction, participant_prediction, verified_prediction
from magi_sec.application.detector_identity import DetectorInputError, fingerprint, safe_label
from magi_sec.application.review import (
    REQUEST_SCHEMA, ReviewInputError, ReviewRequest, collect_review, decode_object, parse_request,
)
from magi_sec.domain.consensus import POLICY_VERSION, evaluate_consensus
from magi_sec.domain.models import (
    AssessmentState, CheckState, ConsensusDecision, EvidenceDirection, EvidenceRecord, EvidenceValidation,
    FindingStatus, ParticipantRole, RequiredCheck, VerificationCoverage,
)

from .document_io import read_document, require_directory, write_new_document
from .django_fixtures import run_django_corpus, runtime_valid
from .spring_fixtures import run_spring_corpus, runtime_valid as spring_runtime_valid
from .fixture_corpus import DJANGO_CORPUS, LOCAL_CORPUS, SPRING_CORPUS, FixtureCorpus, corpus_by_name, corpus_by_version
from .local_fixtures import FixtureCase, FixtureResult, execute_fixture

MANIFEST_SCHEMA = "magi-benchmark-manifest/1"
REPORT_SCHEMA = "magi-benchmark-report/1"


def _encode(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _seal(key: bytes, data: dict) -> str:
    return fingerprint(key, "benchmark-manifest/1", _encode(data).decode("ascii"))


def _request(case: FixtureCase, result: FixtureResult, round_id: str, observed_at: str,
             corpus: FixtureCorpus = LOCAL_CORPUS) -> bytes:
    # No expected label, omitted control, validated direction or trusted check
    # state is copied. The reviewer sees the policy and minimized observations.
    observation = result.observations[0]
    return _encode({
        "schema_version": REQUEST_SCHEMA, "scope_id": corpus.scope_id,
        "candidate_id": case.case_id, "round_id": round_id, "asset": corpus.asset,
        "weakness": case.weakness, "location": case.control.value,
        "observations": [
            {"evidence_id": "fixture-policy", "source": "synthetic API contract",
             "method": "policy review", "reference": case.policy, "observed_at": observed_at},
            {"evidence_id": "fixture-observation", "source": corpus.observation_source,
             "method": corpus.observation_method, "reference":
                 f"Authorized baseline: {'available' if observation.baseline_ok else 'unavailable'}; "
                 f"boundary observation: {observation.boundary}.", "observed_at": observed_at},
        ],
    })


def _oracle_valid(case: FixtureCase, result: FixtureResult) -> bool:
    return result.valid and result.direction is case.expected


def _execute_corpus(corpus: FixtureCorpus) -> tuple[dict[str, FixtureResult], dict[str, str] | None]:
    if corpus == LOCAL_CORPUS:
        return {case.case_id: execute_fixture(case) for case in corpus.cases}, None
    if corpus == DJANGO_CORPUS:
        return run_django_corpus()
    if corpus == SPRING_CORPUS:
        return run_spring_corpus()
    raise DetectorInputError("unsupported benchmark corpus")


def _manifest_runtime_valid(manifest: dict, corpus: FixtureCorpus) -> bool:
    if corpus == LOCAL_CORPUS:
        return "runtime" not in manifest
    if corpus == DJANGO_CORPUS:
        return runtime_valid(manifest.get("runtime"))
    return corpus == SPRING_CORPUS and spring_runtime_valid(manifest.get("runtime"))


def prepare_benchmark(destination: Path, key: bytes, round_id: str, *, corpus_name: str = "local") -> dict:
    """Execute only the fixed corpus, then prepare separate local review requests."""
    safe_label(round_id)
    if os.path.lexists(destination):
        raise DetectorInputError("benchmark destination already exists")
    corpus = corpus_by_name(corpus_name)
    observed_at = datetime.now(UTC).isoformat()
    results, runtime = _execute_corpus(corpus)
    requests = {}
    for case in corpus.cases:
        result = results[case.case_id]
        if not _oracle_valid(case, result):
            raise DetectorInputError("benchmark fixture failed its labeled oracle; no bundle prepared")
        requests[case.case_id] = _request(case, result, round_id, observed_at, corpus)
    manifest = {
        "schema_version": MANIFEST_SCHEMA, "corpus_version": corpus.version,
        "scope_id": corpus.scope_id, "round_id": round_id, "policy_version": POLICY_VERSION,
        "observed_at": observed_at, "fixture_cases": len(corpus.cases),
        "requests": [{"candidate_id": ident, "request_sha256": _sha(raw)} for ident, raw in requests.items()],
    }
    if runtime is not None:
        manifest["runtime"] = runtime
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


def _load(directory: Path, key: bytes) -> tuple[dict, dict[str, bytes], FixtureCorpus]:
    require_directory(directory)
    manifest = decode_object(read_document(directory / "manifest.json"))
    seal = manifest.pop("manifest_hmac_sha256", None)
    if not isinstance(seal, str) or not re.fullmatch(r"[0-9a-f]{64}", seal) or not hmac.compare_digest(seal, _seal(key, manifest)):
        raise DetectorInputError("benchmark manifest seal mismatch")
    manifest["manifest_hmac_sha256"] = seal
    corpus = corpus_by_version(manifest.get("corpus_version"))
    if (
        manifest.get("schema_version") != MANIFEST_SCHEMA
        or not _manifest_runtime_valid(manifest, corpus)
        or manifest.get("scope_id") != corpus.scope_id
        or manifest.get("policy_version") != POLICY_VERSION
        or manifest.get("fixture_cases") != len(corpus.cases)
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
    if not isinstance(entries, list) or len(entries) != len(corpus.cases):
        raise DetectorInputError("invalid benchmark request inventory")
    require_directory(directory / "requests")
    require_directory(directory / "verdicts")
    for role in ParticipantRole:
        require_directory(directory / "verdicts" / role.value)
    requests = {}
    for case, entry in zip(corpus.cases, entries, strict=True):
        if not isinstance(entry, dict) or entry.get("candidate_id") != case.case_id:
            raise DetectorInputError("benchmark candidate identity mismatch")
        raw = read_document(directory / "requests" / f"{case.case_id}.json")
        if _sha(raw) != entry.get("request_sha256"):
            raise DetectorInputError("benchmark request integrity mismatch")
        request = parse_request(raw)
        if (
            request.candidate.scope_id != corpus.scope_id or request.candidate.candidate_id != case.case_id
            or request.round_id != manifest["round_id"] or request.candidate.weakness != case.weakness
            or request.candidate.location != case.control.value
        ):
            raise DetectorInputError("benchmark request identity mismatch")
        requests[case.case_id] = raw
    return manifest, requests, corpus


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


@dataclass(frozen=True, slots=True)
class PreparedCase:
    case: FixtureCase
    raw: bytes
    request: ReviewRequest
    result: FixtureResult
    valid: bool
    verified_at: datetime


@dataclass(frozen=True, slots=True)
class PreparedBenchmark:
    manifest: dict
    cases: tuple[PreparedCase, ...]
    corpus: FixtureCorpus = LOCAL_CORPUS


def load_prepared_benchmark(directory: Path, key: bytes, *, require_valid: bool = False) -> PreparedBenchmark:
    """Verify the entire inventory, then rerun the fixed local fixture oracle.

    Hosted review requires every request to be exactly regenerated from the
    built-in corpus, even if an operator selects only a subset. A key holder
    cannot use a resealed arbitrary request as a hosted benchmark prompt.
    """
    manifest, requests, corpus = _load(directory, key)
    results, runtime = _execute_corpus(corpus)
    if runtime != manifest.get("runtime"):
        raise DetectorInputError("benchmark fixture runtime changed; prepare a new bundle")
    prepared = []
    for case in corpus.cases:
        raw = requests[case.case_id]
        request = parse_request(raw)
        result = results[case.case_id]
        valid = _oracle_valid(case, result) and hmac.compare_digest(
            raw, _request(case, result, manifest["round_id"], manifest["observed_at"], corpus),
        )
        prepared.append(PreparedCase(case, raw, request, result, valid, datetime.now(UTC)))
    benchmark = PreparedBenchmark(manifest, tuple(prepared), corpus)
    if require_valid:
        require_hosted_corpus(benchmark)
    return benchmark


def require_hosted_corpus(prepared: PreparedBenchmark) -> tuple[str, ...]:
    """Reject any noncanonical in-memory request before hosted dispatch."""
    manifest = prepared.manifest
    corpus = corpus_by_version(manifest.get("corpus_version"))
    if (
        prepared.corpus != corpus
        or manifest.get("scope_id") != corpus.scope_id
        or not _manifest_runtime_valid(manifest, corpus)
        or manifest.get("policy_version") != POLICY_VERSION
        or tuple(item.case for item in prepared.cases) != corpus.cases
    ):
        raise DetectorInputError("hosted benchmark requires the intact built-in fixture corpus")
    for item in prepared.cases:
        if (
            not item.valid or not _oracle_valid(item.case, item.result)
            or not hmac.compare_digest(item.raw, _request(
                item.case, item.result, manifest["round_id"], manifest["observed_at"], corpus,
            ))
            or item.request != parse_request(item.raw)
        ):
            raise DetectorInputError("benchmark request or fixture differs from built-in oracle; prepare a new bundle")
    return tuple(item.case.case_id for item in prepared.cases)


def evaluate_benchmark(directory: Path, key: bytes) -> dict:
    """Reexecute the fixed oracle, then score independent local verdict files."""
    prepared = load_prepared_benchmark(directory, key)

    def review(request: ReviewRequest) -> tuple[ConsensusDecision, dict, dict]:
        responses, digests = _read_verdicts(directory, request.candidate.candidate_id, key)
        return collect_review(request, responses), digests, {}

    return build_benchmark_report(prepared, key, review)


def build_benchmark_report(
    prepared: PreparedBenchmark, key: bytes,
    review: Callable[[ReviewRequest], tuple[ConsensusDecision, dict, dict]],
    *, review_mode: str = "manual_files",
) -> dict:
    """Apply fixture-only evidence after initial independent judgments.

    The trusted fixture records are built here, never passed to the reviewer.
    The original typed assessments are re-adjudicated without trusting model
    claims, saved aggregate decisions or uploaded verification artifacts.
    """
    manifest = prepared.manifest
    corpus = prepared.corpus
    majority_metrics, verified_metrics = Metrics(), Metrics()
    role_metrics = {role: Metrics() for role in ParticipantRole}
    states, statuses = Counter(), Counter()
    findings = []
    invalid_oracles = 0
    validated_cases = 0
    evidence_count = 0
    for item in prepared.cases:
        case, raw, request, result, valid = item.case, item.raw, item.request, item.result, item.valid
        initial, digests, execution = review(request)
        trusted_evidence = ()
        if valid:
            validated_cases += 1
            evidence_count += 1
            assert result.direction is not None
            trusted_evidence = (EvidenceRecord(
                evidence_id="fixture-verified-behavior", scope_id=corpus.scope_id,
                candidate_id=case.case_id, round_id=manifest["round_id"],
                source=corpus.evidence_source, method=corpus.evidence_method,
                observed_at=item.verified_at, reference=result.observations[0].boundary,
                direction=result.direction, validation=EvidenceValidation.VALIDATED,
                reproducible=True, source_version=corpus.version,
            ),)
            coverage_checks = result.checks
        else:
            invalid_oracles += 1
            # A changed or broken oracle grants no trusted coverage.
            coverage_checks = tuple(RequiredCheck(check.check_id, CheckState.UNAVAILABLE) for check in result.checks)
        coverage = VerificationCoverage(corpus.scope_id, case.case_id, manifest["round_id"], coverage_checks)
        decision = evaluate_consensus(
            request.candidate, request.round_id, initial.assessments,
            (*request.observations, *trusted_evidence), coverage,
        )
        majority = majority_prediction(initial)
        verified = verified_prediction(decision)
        if valid:
            expected_positive = case.expected is EvidenceDirection.SUPPORTS
            majority_metrics.add(expected_positive=expected_positive, prediction=majority)
            verified_metrics.add(expected_positive=expected_positive, prediction=verified)
        # Failed/invalid and abstaining participants remain visible. No model
        # free text, claimed provider, raw run ID or response is exported.
        participants = []
        for assessment in decision.assessments:
            if valid:
                role_metrics[assessment.role].add(
                    expected_positive=case.expected is EvidenceDirection.SUPPORTS,
                    prediction=participant_prediction(assessment.verdict),
                )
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
            **({"execution": execution} if execution else {}),
        })
    expected_results = len(corpus.cases) * len(ParticipantRole)
    return {
        "schema_version": REPORT_SCHEMA, "corpus_version": corpus.version,
        "scope_id": corpus.scope_id, "round_id": manifest["round_id"], "policy_version": POLICY_VERSION,
        "manifest_hmac_sha256": manifest["manifest_hmac_sha256"],
        "prepared_at": manifest["observed_at"],
        "evaluated_at": datetime.now(UTC).isoformat(),
        "evaluation_scope": corpus.evaluation_scope,
        **({"runtime": manifest["runtime"]} if "runtime" in manifest else {}),
        "review_mode": review_mode,
        "session_isolation": "not_attested", "production_coverage": "NOT_ATTESTED",
        "has_warnings": invalid_oracles > 0 or states[AssessmentState.COMPLETED.value] != expected_results,
        "counts": {
            "cases": len(corpus.cases), "valid_oracles": validated_cases, "invalid_oracles": invalid_oracles,
            "validated_fixture_records": evidence_count, "expected_participant_results": expected_results,
            "participant_states": {state.value: states[state.value] for state in AssessmentState},
            "finding_statuses": {status.value: statuses[status.value] for status in FindingStatus},
            "abstaining_participants": sum(f["votes"]["abstain"] for f in findings),
        },
        "metrics": {"initial_majority": majority_metrics.report(), "evidence_aware_consensus": verified_metrics.report()},
        "role_metrics": {role.value: role_metrics[role].report() for role in ParticipantRole},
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
    if "execution" in report:
        execution = report["execution"]
        lines[6:6] = [
            f"Hosted review: {execution['selected_candidates']}/{execution['total_candidates']} cases selected · "
            f"{execution['dispatched_sessions']}/{execution['planned_sessions']} sessions dispatched · "
            f"Stop: {execution['stop_reason']}",
            "Metrics include all oracle-valid cases; unselected roles are unresolved.", "",
        ]
    if "runtime" in report:
        versions = " · ".join(f"{name}: {version}" for name, version in sorted(report["runtime"].items()))
        lines[4:4] = [f"Fixture runtime: {versions}", ""]
    left, right = report["metrics"]["initial_majority"], report["metrics"]["evidence_aware_consensus"]

    def display(value: float | int | None) -> str:
        if value is None:
            return "—"
        return f"{value:.1%}" if isinstance(value, float) else str(value)

    for name in left:
        lines.append(f"| {name} | {display(left[name])} | {display(right[name])} |")
    lines.extend(["", "## Individual role metrics", "",
                  "| Metric | MAGI-01 | MAGI-02 | MAGI-03 |", "| --- | ---: | ---: | ---: |"])
    for name in left:
        values = " | ".join(display(report["role_metrics"][role.value][name]) for role in ParticipantRole)
        lines.append(f"| {name} | {values} |")
    lines.extend(["", "## Fixture-level results", "",
                  "| Candidate | Control | Expected | Oracle valid | Majority | Consensus |",
                  "| --- | --- | --- | --- | --- | --- |"])
    for item in report["findings"]:
        lines.append(f"| {item['candidate_id']} | {item['control']} | {item['expected']} | "
                     f"{'Yes' if item['oracle_valid'] else 'No'} | {item['majority_prediction']} | {item['status']} |")
    if "execution" in report:
        lines.extend(["", "## Hosted review sessions", "",
                      "| Candidate | Role | Client | State | Dispatched |",
                      "| --- | --- | --- | --- | --- |"])
        for finding in report["findings"]:
            execution = finding["execution"]
            if not execution["selected"]:
                lines.append(f"| {finding['candidate_id']} | — | — | NOT_SELECTED | No |")
                continue
            for session in execution["sessions"]:
                lines.append(
                    f"| {finding['candidate_id']} | {session['role']} | {session['client']} | "
                    f"{session['state']} | {'Yes' if session['dispatched'] else 'No'} |"
                )
    return "\n".join(lines) + "\n"
