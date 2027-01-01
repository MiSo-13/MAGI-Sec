"""Sealed, path-free selection and budget metadata for relation-aware review plans."""

from __future__ import annotations

from collections.abc import Sequence

from magi_sec.application.detector_identity import DetectorInputError

from .artifact_codec import HEX_DIGEST
from .source_context import MAX_SOURCE_BYTES
from .source_relations import (
    MAX_RELATION_EDGES, ORIGINS, RELATION_KINDS, RELATION_SCHEMA, validate_relation_limits,
)
from .source_review_context import SourceReviewBinding

COUNT_FIELDS = (
    "seed_nodes", "related_ranges_added", "already_covered_nodes", "skipped_range_limit_nodes",
    "skipped_context_budget_nodes", "skipped_batch_prompt_budget_nodes", "depth_boundary_nodes",
    "unreached_nodes",
)
SKIPPED_FIELDS = ("skipped_range_limit_nodes", "skipped_context_budget_nodes",
                  "skipped_batch_prompt_budget_nodes", "depth_boundary_nodes")


def relation_metadata(rows: Sequence[tuple[SourceReviewBinding, SourceReviewBinding, dict]]) -> dict:
    """Project the reusable expansion output into a versioned plan's sealed metadata."""
    first = rows[0][2]
    candidates = []
    for base, final, summary in rows:
        base_prompt = base.planned_prompt_bytes
        candidates.append({
            "candidate_id": final.request.candidate.candidate_id,
            "base_selected_bytes": base.context.selected_bytes,
            "related_selected_bytes": final.context.selected_bytes - base.context.selected_bytes,
            "base_planned_prompt_bytes": base_prompt,
            "related_planned_prompt_bytes": final.planned_prompt_bytes - base_prompt,
            "counts": {field: summary["relation_counts"][field] for field in COUNT_FIELDS},
            "relation_warnings": summary["relation_warnings"],
        })
    result = {
        "hint_schema_version": RELATION_SCHEMA,
        "relation_input_hmac_sha256": first["relation_input_hmac_sha256"],
        "declared_origin": first["declared_origin"],
        "relation_provenance_verified": False,
        "relation_depth": first["relation_depth"], "max_related_ranges": first["max_related_ranges"],
        "max_source_bytes": first["max_source_bytes"],
        "edge_count": first["relation_counts"]["edges"], "node_count": first["relation_counts"]["nodes"],
        "relation_kinds": first["relation_kinds"],
        "base_planned_prompt_bytes": sum(row["base_planned_prompt_bytes"] for row in candidates),
        "related_planned_prompt_bytes": sum(row["related_planned_prompt_bytes"] for row in candidates),
        "candidates": candidates,
        "has_warnings": any(row["relation_warnings"] for row in candidates),
    }
    return result


def _integer(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def validate_relation_metadata(value: object, bindings: Sequence[SourceReviewBinding],
                               max_prompt_bytes: int) -> dict:
    """Check sealed metadata against the exact ordered contexts and bounded vocabulary.

    The graph is a selection hint, not an attestation. The private input
    graph is not retained in a review plan; its digest and warning counts are.
    """
    expected = {"hint_schema_version", "relation_input_hmac_sha256", "declared_origin",
                "relation_provenance_verified", "relation_depth", "max_related_ranges", "max_source_bytes",
                "edge_count", "node_count", "relation_kinds", "base_planned_prompt_bytes",
                "related_planned_prompt_bytes", "candidates", "has_warnings"}
    if (not isinstance(value, dict) or set(value) != expected
            or value["hint_schema_version"] != RELATION_SCHEMA
            or not isinstance(value["relation_input_hmac_sha256"], str)
            or not HEX_DIGEST.fullmatch(value["relation_input_hmac_sha256"])
            or not isinstance(value["declared_origin"], str) or value["declared_origin"] not in ORIGINS
            or value["relation_provenance_verified"] is not False
            or not _integer(value["max_source_bytes"], 1, MAX_SOURCE_BYTES)
            or not _integer(value["edge_count"], 0, MAX_RELATION_EDGES)
            or not _integer(value["node_count"], 0, 2 * value["edge_count"])
            or (value["edge_count"] > 0 and value["node_count"] < 2)
            or not isinstance(value["relation_kinds"], dict) or set(value["relation_kinds"]) != set(RELATION_KINDS)
            or any(not _integer(count, 0, value["edge_count"]) for count in value["relation_kinds"].values())
            or sum(value["relation_kinds"].values()) != value["edge_count"]
            or not isinstance(value["candidates"], list) or len(value["candidates"]) != len(bindings)
            or type(value["has_warnings"]) is not bool):
        raise DetectorInputError("invalid sealed source relation plan metadata")
    validate_relation_limits(value["relation_depth"], value["max_related_ranges"])
    node_count = value["node_count"]
    base_total = related_total = 0
    warning = False
    for row, binding in zip(value["candidates"], bindings, strict=True):
        fields = {"candidate_id", "base_selected_bytes", "related_selected_bytes",
                  "base_planned_prompt_bytes", "related_planned_prompt_bytes", "counts", "relation_warnings"}
        selected_bytes = binding.context.selected_bytes
        prompt_bytes = binding.planned_prompt_bytes
        if (not isinstance(row, dict) or set(row) != fields
                or row["candidate_id"] != binding.request.candidate.candidate_id
                or binding.context.complete_selection or selected_bytes > value["max_source_bytes"]
                or not _integer(row["base_selected_bytes"], 1, selected_bytes)
                or not _integer(row["related_selected_bytes"], 0, selected_bytes)
                or row["base_selected_bytes"] + row["related_selected_bytes"] != selected_bytes
                or not _integer(row["base_planned_prompt_bytes"], 1, prompt_bytes)
                or not _integer(row["related_planned_prompt_bytes"], 0, prompt_bytes)
                or row["base_planned_prompt_bytes"] + row["related_planned_prompt_bytes"] != prompt_bytes
                or not isinstance(row["counts"], dict) or set(row["counts"]) != set(COUNT_FIELDS)
                or any(not _integer(count, 0, node_count) for count in row["counts"].values())
                or type(row["relation_warnings"]) is not bool):
            raise DetectorInputError("invalid sealed candidate relation plan metadata")
        counts = row["counts"]
        expected_warning = not counts["seed_nodes"] or any(counts[field] for field in SKIPPED_FIELDS)
        if (sum(counts[field] for field in COUNT_FIELDS if field != "depth_boundary_nodes") != node_count
                or counts["depth_boundary_nodes"] > counts["unreached_nodes"]
                or counts["related_ranges_added"] > value["max_related_ranges"]
                or bool(counts["related_ranges_added"]) != bool(row["related_selected_bytes"])
                or (not counts["related_ranges_added"] and row["related_planned_prompt_bytes"] != 0)
                or row["relation_warnings"] != expected_warning):
            raise DetectorInputError("inconsistent sealed candidate relation counts")
        base_total += row["base_planned_prompt_bytes"]
        related_total += row["related_planned_prompt_bytes"]
        warning |= row["relation_warnings"]
    if (not _integer(value["base_planned_prompt_bytes"], 1, max_prompt_bytes)
            or not _integer(value["related_planned_prompt_bytes"], 0, max_prompt_bytes)
            or value["base_planned_prompt_bytes"] != base_total
            or value["related_planned_prompt_bytes"] != related_total
            or base_total + related_total > max_prompt_bytes or value["has_warnings"] != warning):
        raise DetectorInputError("inconsistent sealed relation plan prompt budget or warnings")
    return value
