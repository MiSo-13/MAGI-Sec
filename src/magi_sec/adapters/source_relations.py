"""Bounded graph hints for incremental review of already approved source.

No graph process, native graph response, inferred relation, or graph prose is
used as evidence. Endpoints are exact, snapshot-bound source coordinates.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError, decode_object

from .artifact_codec import keyed_digest
from .source_context import (
    ContextBudgetError, LineRange, MAX_RANGES, SourceContext, _context_from_verified_files, _range,
)
from .source_snapshot import SourceSnapshot

RELATION_SCHEMA = "magi-source-relations/1"
MAX_RELATION_EDGES = 256
MAX_RELATION_DEPTH = 3
MAX_RELATED_RANGES = 32
DEFAULT_RELATION_DEPTH = 1
DEFAULT_RELATED_RANGES = 8
DEEP_RELATION_DEPTH = 2
DEEP_RELATED_RANGES = 24
ORIGINS = ("codegraph", "ast-grep", "manual", "other")
RELATION_KINDS = ("CALL", "IMPORT", "REFERENCE")


@dataclass(frozen=True, order=True, slots=True)
class Relation:
    source: LineRange
    target: LineRange
    kind: str


@dataclass(frozen=True, slots=True)
class RelationHints:
    origin: str
    edges: tuple[Relation, ...]
    input_hmac_sha256: str


def validate_relation_limits(depth: int, max_related_ranges: int) -> None:
    if (type(depth) is not int or not 1 <= depth <= MAX_RELATION_DEPTH
            or type(max_related_ranges) is not int or not 1 <= max_related_ranges <= MAX_RELATED_RANGES):
        raise DetectorInputError("invalid source relation expansion budget")


def parse_relation_hints(raw: bytes, snapshot: SourceSnapshot, key: bytes) -> RelationHints:
    """Validate every endpoint, including disconnected edges, before source reads."""
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise DetectorInputError("invalid source relation hints") from exc
    if (set(data) != {"schema_version", "snapshot_hmac_sha256", "origin", "edges"}
            or data["schema_version"] != RELATION_SCHEMA
            or data["snapshot_hmac_sha256"] != snapshot.snapshot_hmac_sha256
            or not isinstance(data["origin"], str) or data["origin"] not in ORIGINS
            or not isinstance(data["edges"], list) or len(data["edges"]) > MAX_RELATION_EDGES):
        raise DetectorInputError("invalid or stale source relation hints")
    files = {item.path: item for item in snapshot.files}

    def endpoint(value: object) -> LineRange:
        if not isinstance(value, dict) or set(value) != {"path", "start_line", "end_line"}:
            raise DetectorInputError("invalid source relation endpoint")
        item = _range(value["path"], value["start_line"], value["end_line"])
        if item.path != value["path"] or item.path not in files or item.end_line > files[item.path].line_count:
            raise DetectorInputError("source relation endpoint outside snapshot")
        return item

    edges: set[Relation] = set()
    for row in data["edges"]:
        if (not isinstance(row, dict) or set(row) != {"source", "target", "kind"}
                or not isinstance(row["kind"], str) or row["kind"] not in RELATION_KINDS):
            raise DetectorInputError("invalid source relation edge")
        relation = Relation(endpoint(row["source"]), endpoint(row["target"]), row["kind"])
        if relation.source == relation.target or relation in edges:
            raise DetectorInputError("duplicate or self-referential source relation edge")
        edges.add(relation)
    return RelationHints(data["origin"], tuple(sorted(edges)), keyed_digest(key, RELATION_SCHEMA.encode(), raw))


def _ranges(context: SourceContext | None) -> tuple[LineRange, ...]:
    return tuple(LineRange(item.path, item.start_line, item.end_line) for item in context.slices) if context else ()


def _overlap(left: LineRange, right: LineRange) -> bool:
    return left.path == right.path and left.start_line <= right.end_line and right.start_line <= left.end_line


def _covered(item: LineRange, ranges: tuple[LineRange, ...]) -> bool:
    return any(row.path == item.path and row.start_line <= item.start_line and item.end_line <= row.end_line
               for row in ranges)


def expand_relation_context(
    snapshot: SourceSnapshot, captured: dict[str, bytes], key: bytes,
    base: SourceContext | None, hints: RelationHints, *, depth: int,
    max_related_ranges: int, max_bytes: int,
    accept_context: Callable[[SourceContext], bool] | None = None,
) -> tuple[SourceContext | None, dict]:
    """Preserve the diff context; admit nearby hint ranges in stable breadth-first order.

    Only admitted or already-covered endpoints can lead to another hop. A
    rejected endpoint is never used to transitively reach additional files.
    """
    validate_relation_limits(depth, max_related_ranges)
    adjacency: dict[LineRange, set[LineRange]] = defaultdict(set)
    for edge in hints.edges:
        adjacency[edge.source].add(edge.target)
        adjacency[edge.target].add(edge.source)

    context = base
    selected = _ranges(context)
    seeds = {node for node in adjacency if any(_overlap(node, item) for item in selected)}
    visited = set(seeds)
    frontier = seeds
    counts = Counter(edges=len(hints.edges), nodes=len(adjacency), seed_nodes=len(seeds),
                     related_ranges_added=0, already_covered_nodes=0,
                     skipped_range_limit_nodes=0, skipped_context_budget_nodes=0)

    if accept_context is not None:
        counts["skipped_batch_prompt_budget_nodes"] = 0

    def neighbours(nodes: set[LineRange]) -> set[LineRange]:
        return {target for node in nodes for target in adjacency[node]} - visited

    for _ in range(depth):
        candidates = neighbours(frontier)
        visited.update(candidates)
        frontier = set()
        for node in sorted(candidates):
            if _covered(node, selected):
                counts["already_covered_nodes"] += 1
            elif counts["related_ranges_added"] >= max_related_ranges:
                counts["skipped_range_limit_nodes"] += 1
                continue
            elif len(selected) >= MAX_RANGES:
                counts["skipped_context_budget_nodes"] += 1
                continue
            else:
                try:
                    expanded = _context_from_verified_files(
                        snapshot, captured, key, selected + (node,),
                        max_bytes=max_bytes, allow_complete_selection=False,
                    )
                except ContextBudgetError:
                    counts["skipped_context_budget_nodes"] += 1
                    continue
                if accept_context is not None and not accept_context(expanded):
                    counts["skipped_batch_prompt_budget_nodes"] += 1
                    continue
                context = expanded
                selected = _ranges(expanded)
                counts["related_ranges_added"] += 1
            frontier.add(node)
        if not frontier:
            break

    counts["depth_boundary_nodes"] = len(neighbours(frontier))
    counts["unreached_nodes"] = len(adjacency) - len(visited)
    warnings = (not seeds or bool(counts["skipped_range_limit_nodes"] or counts["skipped_context_budget_nodes"]
                                 or counts["depth_boundary_nodes"] or counts["skipped_batch_prompt_budget_nodes"]))
    by_kind = Counter(edge.kind for edge in hints.edges)
    base_bytes = base.selected_bytes if base is not None else 0
    selected_bytes = context.selected_bytes if context is not None else 0
    return context, {
        "relation_schema_version": RELATION_SCHEMA,
        "relation_input_hmac_sha256": hints.input_hmac_sha256,
        "declared_origin": hints.origin,
        "relation_provenance_verified": False,
        "relation_depth": depth, "max_related_ranges": max_related_ranges,
        "relation_counts": dict(counts),
        "relation_kinds": {kind: by_kind[kind] for kind in RELATION_KINDS},
        "max_source_bytes": max_bytes,
        "base_selected_bytes": base_bytes, "related_selected_bytes": selected_bytes - base_bytes,
        "relation_warnings": warnings,
    }
