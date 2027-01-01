"""Compare two explicitly selected authenticated inventories, not security verdicts."""

from __future__ import annotations

from .artifact_codec import canonical_json, keyed_digest
from .artifact_scope import ArtifactScope
from .source_snapshot import _parse_snapshot

DELTA_SCHEMA = "magi-source-snapshot-delta/1"


def compare_source_snapshots(baseline_raw: bytes, current_raw: bytes, scope: ArtifactScope,
                             key: bytes) -> tuple[dict, dict]:
    """Return sanitized summary and a private path inventory. No source reads."""
    baseline = _parse_snapshot(baseline_raw, scope, key)
    current = _parse_snapshot(current_raw, scope, key)
    old = {file.path: file for file in baseline.files}
    new = {file.path: file for file in current.files}
    common = old.keys() & new.keys()
    groups = {
        "changed": sorted(path for path in common if old[path] != new[path]),
        "unchanged": sorted(path for path in common if old[path] == new[path]),
        "added_to_selection": sorted(new.keys() - old.keys()),
        "removed_from_selection": sorted(old.keys() - new.keys()),
    }
    summary = {
        "schema_version": DELTA_SCHEMA, "scope_id": scope.scope_id,
        "baseline_snapshot_hmac_sha256": baseline.snapshot_hmac_sha256,
        "current_snapshot_hmac_sha256": current.snapshot_hmac_sha256,
        "baseline_file_count": len(old), "current_file_count": len(new),
        "counts": {name: len(paths) for name, paths in groups.items()},
        "same_selection": old.keys() == new.keys(), "current_bytes_verified": False,
        "coverage": "NOT_ATTESTED", "previous_votes_reusable": False,
        "has_warnings": old.keys() != new.keys(),
    }
    detail = {**summary, "paths": groups}
    detail["delta_hmac_sha256"] = keyed_digest(key, DELTA_SCHEMA.encode(), canonical_json(detail))
    return {**summary, "delta_hmac_sha256": detail["delta_hmac_sha256"]}, detail
