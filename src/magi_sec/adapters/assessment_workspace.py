"""Bounded, offline multi-source assessment workspace.

Only explicit operator-provided local reports are read. Scanner data and
participant responses cannot launch tools or attest validation. The workspace
seal binds prepared inputs to the request inventory, not to scanner truth.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass
import hmac
from io import BytesIO
import json
import os
from pathlib import Path
import re

from magi_sec.application.detector_identity import DetectorInputError, fingerprint, safe_label
from magi_sec.application.detector_report import REPORT_SCHEMA as DETECTOR_REPORT_SCHEMA, DetectorReport, render_detector_report, render_detector_request
from magi_sec.application.review import MAX_INPUT_BYTES, ReviewInputError, ReviewRequest, collect_review, decode_object, parse_request
from magi_sec.domain.consensus import POLICY_VERSION
from magi_sec.domain.models import AssessmentState, ConsensusDecision, FindingStatus, ParticipantRole
from magi_sec.local_filesystem import is_local_path, is_portable_filename

from .artifact_scope import opaque_text
from .document_io import (
    open_regular_document, read_document, require_directory as _directory,
    write_new_document as _write_new,
)
from .osv_advisory import MAX_ADVISORY_BYTES, compare_advisories, render_advisory_request
from .scanner_import import _decode_json
from .detector_import import TOOLS, detector_input_limit, import_detector
from .artifact_codec import (
    HEX_DIGEST, canonical_json, keyed_digest,
    sha256_hex, read_assessment_document,
)
from .source_snapshot import MAX_SNAPSHOT_BYTES, verify_source_snapshot

PLAN_SCHEMA = "magi-assessment-plan/1"
MANIFEST_SCHEMA = "magi-assessment-manifest/1"
REPORT_SCHEMA = "magi-assessment-report/1"
MAX_SOURCES = 16
DEFAULT_CANDIDATE_LIMIT = 256
MAX_CANDIDATES = 1000
MAX_TOTAL_INPUT = 128 * 1024 * 1024
MAX_TOTAL_ARTIFACTS = 64 * 1024 * 1024
MAX_MANIFEST = 2 * 1024 * 1024
MAX_ARTIFACT = 16 * 1024 * 1024
_CANDIDATE = re.compile(r"(?:nuclei|semgrep|trivy|gitleaks|trivy-config|checkov|source-review)-[0-9a-f]{64}")


class AssessmentLimitError(DetectorInputError):
    """Assessment-wide budget exceeded; no usable bundle should be emitted."""


def _pretty(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=True, indent=2) + "\n").encode("ascii")


class _InputBudget:
    def __init__(self) -> None:
        self.used = 0

    def reserve(self, count: int) -> None:
        self.used += count
        if self.used > MAX_TOTAL_INPUT:
            raise AssessmentLimitError("assessment input budget exceeded")

    def read(self, path: Path, limit: int) -> bytes:
        with open_regular_document(path) as stream:
            raw = stream.read(min(limit, MAX_TOTAL_INPUT - self.used) + 1)
        self.reserve(len(raw))
        if len(raw) > limit:
            raise DetectorInputError("assessment source size limit exceeded")
        return raw


def _operator_path(value: object, parent: Path) -> Path:
    # A plan is operator configuration. Relative references use its directory;
    # no implicit search, globbing, environment expansion or parent traversal.
    path = Path(opaque_text(value))
    if ".." in path.parts or str(path) == "." or not is_local_path(path):
        raise DetectorInputError("invalid assessment input path")
    return path if path.is_absolute() else parent / path


def _source_file_label(value: object, *, portable: bool = False) -> str:
    """New workspaces use portable filenames; retain legacy POSIX reads."""
    ident = safe_label(value)
    if (portable or os.name == "nt") and not is_portable_filename(f"{ident}.json"):
        raise DetectorInputError("assessment source ID is not a portable filename")
    return ident


def _fields(obj: object, required: set[str], optional: set[str] | None = None) -> dict:
    if not isinstance(obj, dict) or not required <= obj.keys() or not obj.keys() <= required | (optional or set()):
        raise DetectorInputError("invalid assessment plan fields")
    return obj


def _parse_plan(raw: bytes, parent: Path) -> tuple[dict, list[dict]]:
    plan = _fields(decode_object(raw), {"schema_version", "assessment_id", "round_id", "sources"},
                   {"max_candidates"})
    if plan["schema_version"] != PLAN_SCHEMA:
        raise DetectorInputError("unsupported assessment plan schema")
    safe_label(plan["assessment_id"])
    safe_label(plan["round_id"])
    limit = plan.get("max_candidates", DEFAULT_CANDIDATE_LIMIT)
    if type(limit) is not int or not 1 <= limit <= MAX_CANDIDATES:
        raise DetectorInputError("invalid assessment candidate budget")
    sources = plan["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_SOURCES:
        raise DetectorInputError("invalid number of assessment sources")
    parsed, ids = [], set()
    for source in sources:
        item = dict(_fields(source, {"source_id", "tool", "input", "scope", "engine_version", "rules_version"},
                            {"observed_at", "gitleaks_mode", "source_root", "advisory",
                             "source_snapshot", "snapshot_root"}))
        ident = _source_file_label(item["source_id"], portable=True)
        if ident.casefold() in ids:
            raise DetectorInputError("duplicate assessment source ID")
        ids.add(ident.casefold())
        tool = item["tool"]
        if tool not in TOOLS:
            raise DetectorInputError("unsupported assessment detector")
        if ((tool != "nuclei") != ("observed_at" in item)
                or (tool == "gitleaks") != ("gitleaks_mode" in item)
                or (tool in ("trivy-config", "checkov")) != ("source_root" in item)
                or ("advisory" in item and tool != "trivy")
                or ("source_snapshot" in item) != ("snapshot_root" in item)
                or ("source_snapshot" in item and tool != "source-review")):
            raise DetectorInputError("invalid detector-specific assessment options")
        safe_label(item["engine_version"])
        safe_label(item["rules_version"])
        if "observed_at" in item:
            opaque_text(item["observed_at"], maximum=64)
        if item.get("gitleaks_mode") not in (None, "dir", "git") or (
            tool == "gitleaks" and item["gitleaks_mode"] is None
        ):
            raise DetectorInputError("invalid assessment Gitleaks mode")
        if "source_root" in item:
            opaque_text(item["source_root"])
        item["input"] = _operator_path(item["input"], parent)
        item["scope"] = _operator_path(item["scope"], parent)
        if "source_snapshot" in item:
            item["source_snapshot"] = _operator_path(item["source_snapshot"], parent)
            # A root of "." is useful and explicit; only accepted here, never
            # as a document path. Parent traversal remains disallowed.
            root = Path(opaque_text(item["snapshot_root"]))
            if ".." in root.parts or not is_local_path(root):
                raise DetectorInputError("invalid source snapshot root path")
            item["snapshot_root"] = root if root.is_absolute() else parent / root
        if "advisory" in item:
            advisory = dict(_fields(item["advisory"], {"input", "retrieved_at", "evaluated_at"}, {"max_age_days"}))
            advisory["input"] = _operator_path(advisory["input"], parent)
            for label in ("retrieved_at", "evaluated_at"):
                opaque_text(advisory[label], maximum=64)
            age = advisory.get("max_age_days", 7)
            if type(age) is not int or not 1 <= age <= 365:
                raise DetectorInputError("invalid assessment advisory age")
            advisory["max_age_days"] = age
            item["advisory"] = advisory
        parsed.append(item)
    return plan, parsed


def _import_source(source: dict, budget: _InputBudget, key: bytes) -> DetectorReport:
    tool = source["tool"]
    scope = budget.read(source["scope"], MAX_INPUT_BYTES)
    raw = budget.read(source["input"], detector_input_limit(tool))

    def load_snapshot(artifact_scope):
        return verify_source_snapshot(
            budget.read(source["source_snapshot"], MAX_SNAPSHOT_BYTES),
            source["snapshot_root"], artifact_scope, key, reserve_bytes=budget.reserve,
        )

    return import_detector(
        tool, BytesIO(raw), scope, key,
        engine_version=source["engine_version"], rules_version=source["rules_version"],
        observed_at=source.get("observed_at"), gitleaks_mode=source.get("gitleaks_mode"),
        source_root=source.get("source_root"),
        load_snapshot=load_snapshot if "source_snapshot" in source else None,
    )


def _candidate_id(value: object) -> str:
    if not isinstance(value, str) or not _CANDIDATE.fullmatch(value):
        raise DetectorInputError("invalid assessment candidate ID")
    return value


def prepare_assessment(plan_path: Path, destination: Path, key: bytes) -> dict:
    """Import authorized local sources and create a new sealed review bundle."""
    return prepare_assessment_document(read_document(plan_path), plan_path.parent, destination, key)


def prepare_assessment_document(plan_raw: bytes, input_base: Path, destination: Path, key: bytes) -> dict:
    """Prepare from explicit plan bytes, resolving relative inputs from input_base."""
    if len(plan_raw) > MAX_INPUT_BYTES:
        raise ReviewInputError("input exceeds size limit")
    plan, sources = _parse_plan(plan_raw, input_base)
    plan_digest = keyed_digest(key, b"assessment-plan/1", plan_raw)
    # Do not overwrite or follow an existing destination, even if empty.
    if not is_local_path(destination):
        raise DetectorInputError("assessment output must use an ordinary local path")
    if os.path.lexists(destination):
        raise DetectorInputError("assessment output directory already exists")
    budget = _InputBudget()
    limit = plan.get("max_candidates", DEFAULT_CANDIDATE_LIMIT)
    artifacts: dict[str, bytes] = {}
    artifact_bytes = 0
    entries, requests, seen = [], [], set()

    def retain(path: str, raw: bytes) -> str:
        nonlocal artifact_bytes
        artifact_bytes += len(raw)
        if len(raw) > MAX_ARTIFACT or artifact_bytes > MAX_TOTAL_ARTIFACTS:
            raise AssessmentLimitError("assessment output budget exceeded")
        artifacts[path] = raw
        return sha256_hex(raw)

    for source in sources:
        ident, tool = source["source_id"], source["tool"]
        entry = {"source_id": ident, "tool": tool, "state": "FAILED", "candidate_count": 0,
                 "advisory_state": "NOT_REQUESTED"}
        if "advisory" in source:
            entry["advisory_state"] = "NOT_RUN"
        entries.append(entry)
        try:
            report = _import_source(source, budget, key)
        except AssessmentLimitError:
            raise
        except FileNotFoundError:
            entry["reason"] = "source_file_missing"
            continue
        except OSError:
            entry["reason"] = "source_io_failure"
            continue
        except (ReviewInputError, DetectorInputError):
            entry["reason"] = "source_input_invalid"
            continue
        except Exception:
            # Isolate an unexpected adapter failure; never echo its exception,
            # which may contain a private path, source snippet or credential.
            entry["reason"] = "source_adapter_failure"
            continue
        if len(requests) + len(report.candidates) > limit:
            raise AssessmentLimitError("assessment candidate budget exceeded; reduce sources or raise max_candidates")
        ids = {_candidate_id(candidate.candidate_id) for candidate in report.candidates}
        if len(ids) != len(report.candidates) or seen & ids:
            raise DetectorInputError("duplicate candidate across assessment sources; use one report per candidate")
        seen.update(ids)
        entry.update(
            state="IMPORTED_WITH_WARNINGS" if report.has_warnings else "IMPORTED",
            scope_id=report.scope_id, authorization_ref=report.authorization_ref,
            candidate_count=len(report.candidates), counts=report.counts,
            report_sha256=retain(f"sources/{ident}.json", render_detector_report(report).encode("ascii")),
        )
        comparison = None
        if "advisory" in source:
            advisory = source["advisory"]
            try:
                comparison = compare_advisories(
                    report, budget.read(advisory["input"], MAX_ADVISORY_BYTES),
                    retrieved_at=advisory["retrieved_at"], evaluated_at=advisory["evaluated_at"],
                    max_age_days=advisory["max_age_days"],
                )
            except AssessmentLimitError:
                raise
            except (OSError, ReviewInputError, DetectorInputError) as exc:
                entry["advisory_state"] = "FAILED"
                entry["advisory_reason"] = (
                    "advisory_file_missing" if isinstance(exc, FileNotFoundError) else
                    "advisory_io_failure" if isinstance(exc, OSError) else "advisory_input_invalid"
                )
                entry["state"] = "IMPORTED_WITH_WARNINGS"
            except Exception:
                entry["advisory_state"] = "FAILED"
                entry["advisory_reason"] = "advisory_adapter_failure"
                entry["state"] = "IMPORTED_WITH_WARNINGS"
            else:
                incomplete = comparison["snapshot_stale"] or comparison["response_partial"]
                entry["advisory_state"] = "IMPORTED_WITH_WARNINGS" if incomplete else "IMPORTED"
                if incomplete:
                    entry["state"] = "IMPORTED_WITH_WARNINGS"
                entry["advisory_sha256"] = retain(f"advisories/{ident}.json", _pretty(comparison))
                entry["advisory_counts"] = comparison["counts"]
        for candidate in report.candidates:
            candidate_id = candidate.candidate_id
            text = (render_advisory_request(report, comparison, candidate_id, plan["round_id"], key)
                    if comparison is not None else render_detector_request(report, candidate_id, plan["round_id"]))
            raw = text.encode("ascii")
            if len(raw) > MAX_INPUT_BYTES:
                raise AssessmentLimitError("assessment review request limit exceeded")
            requests.append({
                "candidate_id": candidate_id, "scope_id": report.scope_id, "source_id": ident,
                "request_sha256": retain(f"requests/{candidate_id}.json", raw),
            })

    manifest = {
        "schema_version": MANIFEST_SCHEMA, "assessment_id": plan["assessment_id"],
        "round_id": plan["round_id"], "policy_version": POLICY_VERSION,
        "plan_hmac_sha256": plan_digest, "max_candidates": limit,
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        "has_warnings": any(entry["state"] != "IMPORTED" for entry in entries),
        "sources": entries, "requests": sorted(requests, key=lambda item: item["candidate_id"]),
    }
    manifest["manifest_hmac_sha256"] = keyed_digest(key, b"assessment-manifest/1", canonical_json(manifest))
    encoded = _pretty(manifest)
    if len(encoded) > MAX_MANIFEST:
        raise AssessmentLimitError("assessment manifest size limit exceeded")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name in ("sources", "advisories", "requests", "verdicts"):
        (destination / name).mkdir(mode=0o700)
    for role in ParticipantRole:
        (destination / "verdicts" / role.value).mkdir(mode=0o700)
    for name, raw in artifacts.items():
        _write_new(destination / name, raw)
    # Publish the seal only after all prepared artifacts are written.
    _write_new(destination / "manifest.json", encoded)
    return manifest


def _verify_digest(path: Path, expected: object, limit: int) -> bytes:
    if not isinstance(expected, str) or not HEX_DIGEST.fullmatch(expected):
        raise DetectorInputError("invalid assessment artifact digest")
    raw = read_assessment_document(path, limit)
    if not hmac.compare_digest(sha256_hex(raw), expected):
        raise DetectorInputError("prepared assessment artifact changed")
    return raw



def read_verified_source_report(directory: Path, entry: dict) -> dict:
    """Recheck sealed detector bytes when a consumer needs candidate metadata."""
    ident = _source_file_label(entry.get("source_id"))
    _directory(directory / "sources")
    raw = _verify_digest(directory / "sources" / f"{ident}.json", entry.get("report_sha256"), MAX_ARTIFACT)
    data = _decode_json(raw)
    if not isinstance(data, dict):
        raise DetectorInputError("invalid sealed detector report")
    return data

def _load_manifest(directory: Path, key: bytes) -> dict:
    _directory(directory)
    data = _decode_json(read_assessment_document(directory / "manifest.json", MAX_MANIFEST))
    if not isinstance(data, dict) or data.get("schema_version") != MANIFEST_SCHEMA:
        raise DetectorInputError("unsupported assessment manifest")
    seal = data.pop("manifest_hmac_sha256", None)
    if not isinstance(seal, str) or not HEX_DIGEST.fullmatch(seal) or not hmac.compare_digest(
        seal, keyed_digest(key, b"assessment-manifest/1", canonical_json(data))
    ):
        raise DetectorInputError("assessment manifest seal mismatch")
    data["manifest_hmac_sha256"] = seal
    if data.get("policy_version") != POLICY_VERSION:
        raise DetectorInputError("assessment consensus policy version changed; prepare a new bundle")
    safe_label(data.get("assessment_id"))
    safe_label(data.get("round_id"))
    if not isinstance(data.get("sources"), list) or not 1 <= len(data["sources"]) <= MAX_SOURCES:
        raise DetectorInputError("invalid assessment sources")
    if not isinstance(data.get("requests"), list) or len(data["requests"]) > MAX_CANDIDATES:
        raise DetectorInputError("invalid assessment requests")
    return data


@dataclass(frozen=True, slots=True)
class PreparedAssessment:
    manifest: dict
    sources: dict
    requests: tuple[tuple[str, ReviewRequest], ...]
    source_contexts: dict


def load_prepared_assessment(directory: Path, key: bytes) -> PreparedAssessment:
    """Verify the entire inventory before any reviewer receives a request."""
    manifest = _load_manifest(directory, key)
    for name in ("sources", "advisories", "requests", "verdicts"):
        _directory(directory / name)
    for role in ParticipantRole:
        _directory(directory / "verdicts" / role.value)

    # Verify the sealed inventory before collecting any verdict. No editable
    # normalized scanner report or decision JSON may confer a verdict.
    sources, source_contexts, source_candidates = {}, {}, {}
    for entry in manifest["sources"]:
        ident = _source_file_label(entry.get("source_id"))
        if ident in sources:
            raise DetectorInputError("duplicate sealed source ID")
        sources[ident] = entry
        if "report_sha256" in entry:
            raw = _verify_digest(directory / "sources" / f"{ident}.json", entry["report_sha256"], MAX_ARTIFACT)
            context, candidate_ids = _source_context(raw, entry, key)
            source_contexts[ident] = context
            source_candidates[ident] = candidate_ids
        if "advisory_sha256" in entry:
            _verify_digest(directory / "advisories" / f"{ident}.json", entry["advisory_sha256"], MAX_ARTIFACT)
    prepared = []
    seen = set()
    source_counts: Counter = Counter()
    request_ids: dict[str, set[str]] = {}
    for entry in manifest["requests"]:
        ident = _candidate_id(entry.get("candidate_id"))
        source_id = safe_label(entry.get("source_id"))
        raw = _verify_digest(directory / "requests" / f"{ident}.json", entry.get("request_sha256"), MAX_INPUT_BYTES)
        request = parse_request(raw)
        if (ident in seen or source_id not in sources or request.candidate.candidate_id != ident
                or request.round_id != manifest["round_id"] or request.candidate.scope_id != entry.get("scope_id")
                or request.candidate.scope_id != sources[source_id].get("scope_id")):
            raise DetectorInputError("assessment request identity mismatch")
        seen.add(ident)
        source_counts[source_id] += 1
        request_ids.setdefault(source_id, set()).add(ident)
        prepared.append((source_id, request))
    if any(source_counts[ident] != entry["candidate_count"] for ident, entry in sources.items()):
        raise DetectorInputError("assessment request count mismatch")

    if any(request_ids.get(ident, set()) != candidate_ids for ident, candidate_ids in source_candidates.items()):
        raise DetectorInputError("assessment source candidate inventory mismatch")
    return PreparedAssessment(manifest, sources, tuple(prepared), source_contexts)


def _source_context(raw: bytes, entry: dict, key: bytes) -> tuple[dict, set[str]]:
    """Extract minimal comparison metadata from the already digest-checked report."""
    data = _decode_json(raw)
    if (not isinstance(data, dict) or data.get("schema_version") != DETECTOR_REPORT_SCHEMA
            or data.get("detector") != entry.get("tool") or data.get("scope_id") != entry.get("scope_id")
            or data.get("authorization_ref") != entry.get("authorization_ref")
            or not isinstance(data.get("candidates"), list) or len(data["candidates"]) > MAX_CANDIDATES
            or any(not isinstance(c, dict) for c in data["candidates"])):
        raise DetectorInputError("invalid sealed detector report context")
    ids = {_candidate_id(c.get("candidate_id")) for c in data["candidates"]}
    if len(ids) != len(data["candidates"]) or len(ids) != entry.get("candidate_count"):
        raise DetectorInputError("invalid sealed detector candidate inventory")
    scope_digest = data.get("scope_sha256")
    root_digest = data.get("source_root_hmac_sha256")
    source_digest = data.get("source_hmac_sha256") or data.get("source_sha256")
    if (not isinstance(scope_digest, str) or not HEX_DIGEST.fullmatch(scope_digest)
            or not isinstance(source_digest, str) or not HEX_DIGEST.fullmatch(source_digest)
            or (root_digest is not None and (not isinstance(root_digest, str) or not HEX_DIGEST.fullmatch(root_digest)))):
        raise DetectorInputError("invalid sealed detector comparison digest")
    snapshot_digest = data.get("source_snapshot_hmac_sha256")
    selection_digest = data.get("source_selection_hmac_sha256")
    anchored = data.get("source_format_version") == "magi-source-candidates-1-anchored"
    if ((snapshot_digest is None) != (selection_digest is None)
            or anchored != (snapshot_digest is not None)
            or (snapshot_digest is not None and (
                entry.get("tool") != "source-review"
                or not isinstance(snapshot_digest, str) or not HEX_DIGEST.fullmatch(snapshot_digest)
                or not isinstance(selection_digest, str) or not HEX_DIGEST.fullmatch(selection_digest)
            ))):
        raise DetectorInputError("invalid sealed source snapshot context")
    return {
        **({"source_snapshot_hmac_sha256": snapshot_digest,
            "source_selection_hmac_sha256": selection_digest} if snapshot_digest is not None else {}),
        "scope_hmac_sha256": fingerprint(key, "assessment-retest-scope/1", scope_digest),
        "source_root_hmac_sha256": root_digest,
        "engine_version": safe_label(data.get("engine_version_declared")),
        "rules_version": safe_label(data.get("rules_version_declared")),
        "format_version": safe_label(data.get("source_format_version")),
        "observed_at": data.get("observed_at_declared"),
        # Double-key the original input digest to avoid exposing even the raw
        # report digest in the historical aggregate comparison metadata.
        "input_hmac_sha256": fingerprint(key, "assessment-retest-input/1", source_digest),
    }, ids


def seal_assessment_report(report: dict, key: bytes) -> dict:
    """Bind the complete final aggregate, including hosted execution when present."""
    body = dict(report)
    body.pop("report_hmac_sha256", None)
    body["report_hmac_sha256"] = keyed_digest(key, b"assessment-report/1", canonical_json(body))
    return body


def collect_assessment(directory: Path, key: bytes) -> dict:
    """Verify prepared artifacts, then collect independent local verdict files."""
    prepared = load_prepared_assessment(directory, key)
    response_budget = _InputBudget()

    def review(request: ReviewRequest) -> tuple[ConsensusDecision, dict, dict]:
        ident = request.candidate.candidate_id
        responses, response_digests = {}, {}
        for role in ParticipantRole:
            path = directory / "verdicts" / role.value / f"{ident}.json"
            try:
                raw = response_budget.read(path, MAX_INPUT_BYTES)
            except AssessmentLimitError:
                raise
            except FileNotFoundError:
                responses[role] = AssessmentState.UNAVAILABLE
            except (ReviewInputError, DetectorInputError):
                responses[role] = AssessmentState.INVALID
            except OSError:
                responses[role] = AssessmentState.FAILED
            else:
                responses[role] = raw
                response_digests[role] = keyed_digest(key, b"assessment-verdict/1", raw)
        return collect_review(request, responses), response_digests, {}

    return seal_assessment_report(build_assessment_report(prepared, key, review), key)


def build_assessment_report(
    prepared: PreparedAssessment, key: bytes,
    review: Callable[[ReviewRequest], tuple[ConsensusDecision, dict, dict]],
) -> dict:
    """Share the same sanitized aggregate format for local and hosted reviews."""
    manifest, sources = prepared.manifest, prepared.sources
    findings, states, statuses = [], Counter(), Counter()
    for source_id, request in prepared.requests:
        ident = request.candidate.candidate_id
        decision, response_digests, execution = review(request)
        statuses[decision.status.value] += 1
        participants = []
        for assessment in decision.assessments:
            states[assessment.state.value] += 1
            participants.append({
                "role": assessment.role.value, "state": assessment.state.value,
                "verdict": assessment.verdict.value if assessment.verdict is not None else None,
                "run_id_hmac_sha256": fingerprint(key, "assessment-run/1", ident, assessment.run_id),
                "response_hmac_sha256": response_digests.get(assessment.role),
                "evidence_ids": assessment.evidence_ids,
            })
        # Preserve vote direction, state and references, but not free text,
        # claimed providers/models, or raw run IDs from untrusted verdicts.
        findings.append({
            "candidate_id": ident, "scope_id": request.candidate.scope_id, "source_id": source_id,
            "asset": request.candidate.asset, "weakness": request.candidate.weakness,
            "status": decision.status.value, "reason": decision.reason.value, "votes": asdict(decision.votes),
            "participants": participants, "coverage_complete": decision.coverage.complete,
            "evidence_ids": [item.evidence_id for item in request.observations],
            "evidence_validation": "UNVALIDATED",
            **({"execution": execution} if execution else {}),
        })
    incomplete = states[AssessmentState.COMPLETED.value] != len(prepared.requests) * len(ParticipantRole)
    return {
        "schema_version": REPORT_SCHEMA, "assessment_id": manifest["assessment_id"],
        "round_id": manifest["round_id"], "manifest_hmac_sha256": manifest["manifest_hmac_sha256"],
        "policy_version": POLICY_VERSION, "session_isolation": "not_attested",
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        "has_warnings": manifest["has_warnings"] or incomplete,
        "counts": {
            "sources": len(sources), "sources_failed": sum(e["state"] == "FAILED" for e in sources.values()),
            "sources_with_warnings": sum(e["state"] == "IMPORTED_WITH_WARNINGS" for e in sources.values()),
            "candidates": len(prepared.requests), "expected_participant_results": len(prepared.requests) * len(ParticipantRole),
            "finding_statuses": {status.value: statuses[status.value] for status in FindingStatus},
            "participant_states": {state.value: states[state.value] for state in AssessmentState},
        },
        "sources": manifest["sources"], "source_contexts": prepared.source_contexts, "findings": findings,
    }


def render_assessment_markdown(report: dict) -> str:
    """Operator-facing summary built from enums and generated IDs, not prose."""
    counts = report["counts"]
    lines = [
        f"# MAGI assessment: `{report['assessment_id']}`",
        "", f"Round: `{report['round_id']}` · Policy: `{report['policy_version']}`",
        "", "**Coverage NOT_ATTESTED. Scanner and participant inputs are unvalidated; no safety verdict.**",
        "", f"Sources: {counts['sources']} · Failed: {counts['sources_failed']} · With warnings: {counts['sources_with_warnings']}",
        f"Candidates: {counts['candidates']} · Expected participant results: {counts['expected_participant_results']}",
        "", "## Finding counts", "", "| Status | Count |", "| --- | ---: |",
    ]
    if "execution" in report:
        execution = report["execution"]
        lines[6:6] = [
            f"Hosted batch: {execution['selected_candidates']} selected · "
            f"{execution['dispatched_sessions']}/{execution['planned_sessions']} sessions dispatched · "
            f"Stop: {execution['stop_reason']}",
            "",
        ]
    if "prompt_workload" in report.get("execution", {}):
        workload = execution["prompt_workload"]
        lines[6:6] = [
            f"Application prompt bytes: {workload['planned']['application_prompt_bytes']} planned · "
            f"{workload['dispatched_attempts']['application_prompt_bytes']} for dispatched role attempts "
            "(not measured provider tokens, requests or charges).",
            *([f"Resume eligible prompt bytes: {workload['resume_eligible']['application_prompt_bytes']} · "
               f"{workload['excluded_from_resume']['application_prompt_bytes']} excluded"]
              if "resume_eligible" in workload else []),
            "",
        ]
    if "checkpoint" in report.get("execution", {}):
        checkpoint = execution["checkpoint"]
        lines[6:6] = [
            f"Checkpoint: {checkpoint['completed_roles']} completed · {checkpoint['reused_roles']} reused · "
            f"{checkpoint['retryable_roles']} retryable · {checkpoint['exhausted_roles']} exhausted · "
            f"{checkpoint['in_flight_roles']} in-flight · {checkpoint['total_attempts']} total attempts",
            f"Checkpoint seal: `{checkpoint['checkpoint_hmac_sha256']}`", "",
        ]
    if "review_profile" in report.get("execution", {}):
        lines[6:6] = [
            f"Review profile: {execution['review_profile']} · {execution['selection_strategy']} · "
            f"{execution['selected_candidates']}/{execution['total_candidates']} candidates selected · "
            f"{execution['unselected_candidates']} not selected",
            "",
        ]
    if "custom_profile" in report.get("execution", {}):
        lines[6:6] = [f"Custom profile: {execution['custom_profile']['profile_id']}", ""]
    review = report.get("execution", {}).get("source_review") or report.get("execution", {}).get("source_review_plan")
    if review is not None and "framework_guidance" in review:
        guidance = review["framework_guidance"]
        lines[6:6] = [f"Framework guidance: {guidance['framework']} · {guidance['version']}", ""]
    if "source_review" in report.get("execution", {}):
        source = report["execution"]["source_review"]
        lines[6:6] = [
            f"Approved source selection: {source['selected_bytes']} bytes / {source['selected_lines']} lines · "
            f"Planned prompt bytes across roles: {source['planned_prompt_bytes']}",
            f"Source context seal: `{source['context_hmac_sha256']}` (coverage NOT_ATTESTED)", "",
        ]
    if "source_review_plan" in report.get("execution", {}):
        plan = report["execution"]["source_review_plan"]
        lines[6:6] = [
            f"Approved source plan: {plan['candidate_count']} candidates · "
            f"{plan['total_selected_bytes']} selected source bytes · {plan['planned_prompt_bytes']} planned prompt bytes",
            f"Source review plan seal: `{plan['plan_hmac_sha256']}` (coverage NOT_ATTESTED)", "",
        ]
        if plan.get("relation_warnings") is True:
            lines[6:6] = ["Related source context has selection warnings; inspect omitted ranges.", ""]
    lines.extend(f"| {status} | {count} |" for status, count in counts["finding_statuses"].items())
    lines.extend(["", "## Participant results", "", "| State | Count |", "| --- | ---: |"])
    lines.extend(f"| {state} | {count} |" for state, count in counts["participant_states"].items())
    lines.extend(["", "## Sources", "", "| Source | Detector | Import | Advisory | Candidates |", "| --- | --- | --- | --- | ---: |"])
    lines.extend(f"| `{s['source_id']}` | {s['tool']} | {s['state']} | {s['advisory_state']} | {s['candidate_count']} |" for s in report["sources"])
    lines.extend(["", "## Findings", "", "| Candidate | Source | Status | Reason |", "| --- | --- | --- | --- |"])
    lines.extend(f"| `{f['candidate_id']}` | `{f['source_id']}` | {f['status']} | {f['reason']} |" for f in report["findings"])
    if not report["findings"]:
        lines.append("| (none) | — | — | No candidate coverage attested |")
    if "execution" in report:
        lines.extend(["", "## Hosted review sessions", "",
                      "| Candidate | Role | Client | State | Dispatched |",
                      "| --- | --- | --- | --- | --- |"])
        for finding in report["findings"]:
            if not finding["execution"]["selected"]:
                lines.append(f"| `{finding['candidate_id']}` | — | — | NOT_SELECTED | No |")
                continue
            for session in finding["execution"]["sessions"]:
                dispatched = "Yes" if session["dispatched"] else "No"
                lines.append(
                    f"| `{finding['candidate_id']}` | {session['role']} | {session['client']} | "
                    f"{session['state']} | {dispatched} |"
                )
    return "\n".join(lines) + "\n"
