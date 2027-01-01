"""Offline per-candidate source selection, sealed batch plans and transfer budgets."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
import hashlib
import hmac
from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.detector_report import render_detector_report
from magi_sec.application.framework_guidance import FrameworkGuidance, load_guidance_reference
from magi_sec.application.review import MAX_INPUT_BYTES, decode_object
from magi_sec.domain.models import ParticipantRole

from .artifact_scope import ArtifactScope, relative_path
from .assessment_workspace import PreparedAssessment
from .artifact_codec import HEX_DIGEST, canonical_json, keyed_digest
from .document_io import open_regular_document
from .scanner_import import _decode_json
from .source_context import (
    DEFAULT_SOURCE_BYTES, MAX_FILE_BYTES, MAX_SOURCE_BYTES, LineRange, SourceContext,
    _context_from_verified_files, encode_context,
)
from .source_review_context import SourceReviewBinding, bind_candidate_source
from .source_review_import import import_source_review
from .source_snapshot import _parse_snapshot, verify_source_snapshot
from .source_relations import (
    DEFAULT_RELATED_RANGES, DEFAULT_RELATION_DEPTH, expand_relation_context,
    parse_relation_hints, validate_relation_limits,
)
from .source_review_plan_relations import relation_metadata, validate_relation_metadata

PLAN_SCHEMA = "magi-source-review-plan/1"
RELATION_PLAN_SCHEMA = "magi-source-review-plan/2"
GUIDED_PLAN_SCHEMA = "magi-source-review-plan/3"
MAX_PLAN_CANDIDATES = 32
MAX_PLAN_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_PROMPT_BYTES = 512 * 1024
MAX_PROMPT_BYTES = 4 * 1024 * 1024
DEFAULT_SURROUNDING_LINES = 8
MAX_SURROUNDING_LINES = 50


@dataclass(frozen=True, slots=True)
class SourceReviewPlan:
    manifest_hmac_sha256: str
    source_id: str
    max_prompt_bytes: int
    bindings: tuple[SourceReviewBinding, ...]
    plan_hmac_sha256: str
    relations: dict | None = None
    guidance: FrameworkGuidance | None = None

    @property
    def schema_version(self) -> str:
        if self.guidance is not None:
            return GUIDED_PLAN_SCHEMA
        return RELATION_PLAN_SCHEMA if self.relations is not None else PLAN_SCHEMA

    @property
    def relation_warnings(self) -> bool:
        return self.relations is not None and self.relations["has_warnings"]

    @property
    def candidate_ids(self) -> tuple[str, ...]:
        return tuple(item.request.candidate.candidate_id for item in self.bindings)

    def body(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "manifest_hmac_sha256": self.manifest_hmac_sha256,
            "source_id": self.source_id,
            "max_prompt_bytes": self.max_prompt_bytes,
            "entries": [{"candidate_id": item.request.candidate.candidate_id,
                         "target": asdict(item.target), "context": item.context.document()}
                        for item in self.bindings],
            **({"relations": self.relations} if self.relations is not None else {}),
            **({"framework_guidance": self.guidance.summary()} if self.guidance is not None else {}),
        }

    def summary(self) -> dict:
        summaries = [item.summary() for item in self.bindings]
        return {
            "schema_version": self.schema_version,
            "manifest_hmac_sha256": self.manifest_hmac_sha256,
            "source_id": self.source_id,
            "plan_hmac_sha256": self.plan_hmac_sha256,
            "candidate_ids": list(self.candidate_ids),
            "candidate_count": len(summaries),
            "planned_sessions": len(summaries) * len(ParticipantRole),
            "total_selected_bytes": sum(item["selected_bytes"] for item in summaries),
            "planned_prompt_bytes": sum(item["planned_prompt_bytes"] for item in summaries),
            "max_prompt_bytes": self.max_prompt_bytes,
            "coverage": "NOT_ATTESTED",
            "candidates": summaries,
            **({"framework_guidance": self.guidance.summary()} if self.guidance is not None else {}),
            **({"relations": self.relations, "relation_warnings": self.relation_warnings}
               if self.relations is not None else {}),
        }


def _seal(body: dict, key: bytes) -> str:
    domain = {
        PLAN_SCHEMA: b"source-review-plan/1", RELATION_PLAN_SCHEMA: b"source-review-plan/2",
        GUIDED_PLAN_SCHEMA: b"source-review-plan/3",
    }[body["schema_version"]]
    return keyed_digest(key, domain, canonical_json(body))


def encode_source_review_plan(plan: SourceReviewPlan) -> bytes:
    return canonical_json({**plan.body(), "plan_hmac_sha256": plan.plan_hmac_sha256}) + b"\n"


def read_source_review_plan(path: Path) -> bytes:
    with open_regular_document(path) as stream:
        raw = stream.read(MAX_PLAN_BYTES + 1)
    if len(raw) > MAX_PLAN_BYTES:
        raise DetectorInputError("source review plan document exceeds size limit")
    return raw


def _available(prepared: PreparedAssessment, source_id: str) -> tuple[str, ...]:
    source_id = safe_label(source_id)
    entry = prepared.sources.get(source_id, {})
    context = prepared.source_contexts.get(source_id, {})
    if entry.get("tool") != "source-review" or "source_snapshot_hmac_sha256" not in context:
        raise DetectorInputError("source review plan requires an anchored source-review source")
    return tuple(request.candidate.candidate_id for sid, request in prepared.requests if sid == source_id)


def _selection(available: tuple[str, ...], candidate_ids: Sequence[str] | None,
               all_candidates: bool) -> tuple[str, ...]:
    if all_candidates == bool(candidate_ids):
        raise DetectorInputError("select all source candidates or exact candidate IDs")
    chosen = set(available if all_candidates else candidate_ids or ())
    if (not all_candidates and len(chosen) != len(candidate_ids or ())) or not chosen <= set(available):
        raise DetectorInputError("invalid or duplicate source review plan candidate")
    if not 1 <= len(chosen) <= MAX_PLAN_CANDIDATES:
        raise DetectorInputError("source review plan requires 1-32 candidates")
    return tuple(ident for ident in available if ident in chosen)


def _check_budget(plan: SourceReviewPlan) -> None:
    if any(binding.guidance != plan.guidance for binding in plan.bindings):
        raise DetectorInputError("source review plan framework guidance mismatch")
    if (type(plan.max_prompt_bytes) is not int or not 1 <= plan.max_prompt_bytes <= MAX_PROMPT_BYTES
            or sum(binding.planned_prompt_bytes for binding in plan.bindings) > plan.max_prompt_bytes):
        raise DetectorInputError("source review plan prompt byte budget exceeded or invalid")
    if plan.relations is not None:
        validate_relation_metadata(plan.relations, plan.bindings, plan.max_prompt_bytes)
    if len(encode_source_review_plan(plan)) > MAX_PLAN_BYTES:
        raise DetectorInputError("source review plan document exceeds size limit")


def prepare_source_review_plan(
    prepared: PreparedAssessment, source_id: str, key: bytes, *,
    raw_snapshot: bytes, root: Path, scope: ArtifactScope, raw_proposals: bytes,
    candidate_ids: Sequence[str] | None, all_candidates: bool,
    surrounding_lines: int = DEFAULT_SURROUNDING_LINES, max_bytes: int = DEFAULT_SOURCE_BYTES,
    max_prompt_bytes: int = DEFAULT_MAX_PROMPT_BYTES,
    raw_relations: bytes | None = None, relation_depth: int = DEFAULT_RELATION_DEPTH,
    max_related_ranges: int = DEFAULT_RELATED_RANGES,
    guidance: FrameworkGuidance | None = None,
) -> SourceReviewPlan:
    """Reproduce the sealed proposal inventory; verify source bytes once, then slice."""
    selected = _selection(_available(prepared, source_id), candidate_ids, all_candidates)
    if (type(surrounding_lines) is not int or not 0 <= surrounding_lines <= MAX_SURROUNDING_LINES
            or type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SOURCE_BYTES
            or type(max_prompt_bytes) is not int or not 1 <= max_prompt_bytes <= MAX_PROMPT_BYTES):
        raise DetectorInputError("invalid source review plan budget")
    anchor = prepared.source_contexts[source_id]
    snapshot = _parse_snapshot(raw_snapshot, scope, key)
    if snapshot.snapshot_hmac_sha256 != anchor["source_snapshot_hmac_sha256"]:
        raise DetectorInputError("source review plan snapshot does not match assessment")
    hints = None
    if raw_relations is not None:
        validate_relation_limits(relation_depth, max_related_ranges)
        hints = parse_relation_hints(raw_relations, snapshot, key)
    captured: dict[str, bytes] = {}
    verify_source_snapshot(raw_snapshot, root, scope, key,
        on_verified_file=lambda file, raw: captured.__setitem__(file.path, raw))
    report = import_source_review(raw_proposals, scope, key, snapshot=snapshot,
        engine_version=anchor["engine_version"], rules_version=anchor["rules_version"],
        observed_at=anchor["observed_at"])
    # Proposals, scope, locations, classification, diagnostics and observation
    # time must reproduce exactly the report that the assessment sealed.
    if hashlib.sha256(render_detector_report(report).encode("ascii")).hexdigest() != prepared.sources[source_id]["report_sha256"]:
        raise DetectorInputError("source review plan proposals do not reproduce sealed report")
    rows = decode_object(raw_proposals)["candidates"]
    candidates = {item.candidate_id: item for item in report.candidates}
    files = {item.path: item for item in snapshot.files}
    bindings = []
    for ident in selected:
        item = candidates[ident]
        # source_refs are generated by the importer, never arbitrary paths.
        row = rows[int(item.source_refs[0].split("/")[-1])]
        target = LineRange(relative_path(row["path"]), row["start_line"], row["end_line"])
        window = LineRange(target.path, max(1, target.start_line - surrounding_lines),
                           min(files[target.path].line_count, target.end_line + surrounding_lines))
        context = _context_from_verified_files(snapshot, captured, key, (window,), max_bytes=max_bytes,
                                               allow_complete_selection=hints is None)
        bindings.append(bind_candidate_source(prepared, ident, key, encode_context(context), target, guidance))
    relations = None
    if hints is not None:
        # Reserve the exact mandatory three-role prompt size of every selected
        # candidate first. Optional relation ranges can consume only the
        # remaining aggregate budget, in deterministic sealed candidate order.
        base_sizes = [binding.planned_prompt_bytes for binding in bindings]
        remaining = max_prompt_bytes - sum(base_sizes)
        if remaining < 0:
            raise DetectorInputError("source review plan base prompt byte budget exceeded")
        expanded = []
        for base, base_size in zip(bindings, base_sizes, strict=True):
            allowance = base_size + remaining

            def within_budget(context: SourceContext) -> bool:
                return replace(base, context=context).planned_prompt_bytes <= allowance

            context, summary = expand_relation_context(
                snapshot, captured, key, base.context, hints, depth=relation_depth,
                max_related_ranges=max_related_ranges, max_bytes=max_bytes, accept_context=within_budget,
            )
            if context is None:
                raise DetectorInputError("source review plan lost required candidate context")
            final = bind_candidate_source(prepared, base.request.candidate.candidate_id, key,
                                          encode_context(context), base.target, guidance)
            remaining -= final.planned_prompt_bytes - base_size
            expanded.append((base, final, summary))
        bindings = [final for _, final, _ in expanded]
        relations = relation_metadata(expanded)
    plan = SourceReviewPlan(prepared.manifest["manifest_hmac_sha256"], source_id,
                            max_prompt_bytes, tuple(bindings), "", relations, guidance)
    plan = replace(plan, plan_hmac_sha256=_seal(plan.body(), key))
    _check_budget(plan)
    return plan


def load_source_review_plan(raw: bytes, prepared: PreparedAssessment, key: bytes) -> SourceReviewPlan:
    if len(raw) > MAX_PLAN_BYTES:
        raise DetectorInputError("source review plan document exceeds size limit")
    data = _decode_json(raw)
    fields = {"schema_version", "manifest_hmac_sha256", "source_id", "max_prompt_bytes",
              "entries", "plan_hmac_sha256"}
    schema = data.get("schema_version") if isinstance(data, dict) else None
    if schema == RELATION_PLAN_SCHEMA:
        fields.add("relations")
    elif schema == GUIDED_PLAN_SCHEMA:
        fields.add("framework_guidance")
        if "relations" in data:
            fields.add("relations")
    if (not isinstance(data, dict)
            or schema not in (PLAN_SCHEMA, RELATION_PLAN_SCHEMA, GUIDED_PLAN_SCHEMA)
            or set(data) != fields
            or data["manifest_hmac_sha256"] != prepared.manifest["manifest_hmac_sha256"]
            or not isinstance(data["entries"], list) or not 1 <= len(data["entries"]) <= MAX_PLAN_CANDIDATES
            or type(data["max_prompt_bytes"]) is not int or not 1 <= data["max_prompt_bytes"] <= MAX_PROMPT_BYTES
            or ("relations" in data and not isinstance(data["relations"], dict))):
        raise DetectorInputError("invalid source review plan or assessment binding")
    seal = data.pop("plan_hmac_sha256")
    if not isinstance(seal, str) or not HEX_DIGEST.fullmatch(seal) or not hmac.compare_digest(seal, _seal(data, key)):
        raise DetectorInputError("source review plan seal mismatch")
    guidance = load_guidance_reference(data["framework_guidance"]) if schema == GUIDED_PLAN_SCHEMA else None
    source_id = safe_label(data["source_id"])
    available = _available(prepared, source_id)
    bindings = []
    for entry in data["entries"]:
        if (not isinstance(entry, dict) or set(entry) != {"candidate_id", "target", "context"}
                or not isinstance(entry["candidate_id"], str) or not isinstance(entry["target"], dict)
                or set(entry["target"]) != {"path", "start_line", "end_line"}):
            raise DetectorInputError("invalid source review plan entry")
        target = entry["target"]
        path = relative_path(target["path"])
        start, end = target["start_line"], target["end_line"]
        if (path != target["path"] or type(start) is not int or type(end) is not int
                or not 1 <= start <= end <= MAX_FILE_BYTES):
            raise DetectorInputError("invalid source review plan target")
        context_bytes = canonical_json(entry["context"]) + b"\n"
        if len(context_bytes) > MAX_INPUT_BYTES:
            raise DetectorInputError("source review plan entry exceeds context limit")
        bindings.append(bind_candidate_source(prepared, entry["candidate_id"], key,
                                              context_bytes, LineRange(path, start, end), guidance))
    ids = tuple(item.request.candidate.candidate_id for item in bindings)
    if _selection(available, ids, False) != ids:
        raise DetectorInputError("source review plan candidate order or inventory mismatch")
    plan = SourceReviewPlan(data["manifest_hmac_sha256"], source_id,
                            data["max_prompt_bytes"], tuple(bindings), seal, data.get("relations"), guidance)
    _check_budget(plan)
    return plan
