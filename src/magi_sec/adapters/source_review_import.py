"""Import untrusted AI-proposed source weaknesses as unvalidated observations.

This adapter never opens a proposed source path, invokes a model or runs code.
Only an operator-approved scope and bounded candidate JSON are consumed.
"""
from __future__ import annotations

from dataclasses import replace
import re

from magi_sec.application.detector_identity import DetectorInputError, fingerprint, safe_label
from magi_sec.application.detector_report import DetectorCandidate, DetectorReport, SourceLocation
from magi_sec.application.review import MAX_INPUT_BYTES

from .artifact_scope import ArtifactScope
from .scanner_import import ScanLimitError, _Inventory, _decode, _list, _timestamp
from .source_snapshot import SourceSnapshot

SOURCE_REVIEW_SCHEMA = "magi-source-candidates/1"
MAX_DISCOVERY_BYTES = MAX_INPUT_BYTES
MAX_DISCOVERY_ROWS = 256
_CWE = re.compile(r"CWE-[1-9][0-9]{0,6}")
_SEVERITIES = ("unknown", "low", "medium", "high", "critical")


def import_source_review(
    raw: bytes, scope: ArtifactScope, key: bytes, *, engine_version: str,
    rules_version: str, observed_at: str, snapshot: SourceSnapshot | None = None,
) -> DetectorReport:
    """Convert proposals into stable, pseudonymized review request identities."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if scope.kind != "source":
        raise DetectorInputError("AI source proposals require source scope")
    if snapshot is not None and scope.path_style != "posix":
        raise DetectorInputError("anchored AI source proposals require POSIX paths")
    if len(raw) > MAX_DISCOVERY_BYTES:
        raise ScanLimitError("source discovery input size limit exceeded")
    engine_version, rules_version = safe_label(engine_version), safe_label(rules_version)
    observed_at = _timestamp(observed_at)
    data = _decode(raw)
    if (set(data) != {"schema_version", "state", "candidates"}
            or data["schema_version"] != SOURCE_REVIEW_SCHEMA
            or data["state"] not in ("COMPLETED", "PARTIAL", "FAILED")):
        raise DetectorInputError("invalid source discovery document")
    rows = _list(data["candidates"], maximum=MAX_DISCOVERY_ROWS)
    if data["state"] == "FAILED" and rows:
        raise DetectorInputError("failed source discovery cannot contain candidates")

    inventory = _Inventory()
    captured = {}
    if snapshot is not None:
        if (snapshot.scope_id != scope.scope_id or snapshot.authorization_ref != scope.authorization_ref
                or snapshot.scope_hmac_sha256 != fingerprint(key, "source-snapshot-scope/1", scope.manifest_sha256)):
            raise DetectorInputError("source snapshot scope mismatch")
        captured = {file.path: file for file in snapshot.files}
        inventory.counts.update({"source_not_in_snapshot": 0, "source_line_out_of_range": 0})
    if data["state"] == "PARTIAL":
        inventory.warn("scanner_skipped", "/state")
    elif data["state"] == "FAILED":
        inventory.warn("scanner_errors", "/state")
    for index, row in enumerate(rows):
        ref = f"/candidates/{index}"
        inventory.record()
        try:
            if not isinstance(row, dict) or set(row) != {
                "path", "start_line", "end_line", "cwe_id", "severity",
            }:
                raise DetectorInputError("invalid discovery candidate fields")
            path = scope.report_path(row["path"])
            start, end = row["start_line"], row["end_line"]
            if (type(start) is not int or type(end) is not int
                    or not 1 <= start <= end <= 10_000_000):
                raise DetectorInputError("invalid discovery source coordinates")
            cwe = row["cwe_id"]
            if not isinstance(cwe, str) or (cwe != "UNKNOWN" and not _CWE.fullmatch(cwe)):
                raise DetectorInputError("invalid discovery weakness classification")
            severity = row["severity"]
            if severity not in _SEVERITIES:
                raise DetectorInputError("invalid discovery severity")
            asset = scope.source_asset(path)
            if asset is None:
                inventory.warn("out_of_scope", ref)
                continue
            if snapshot is not None:
                file = captured.get(path)
                if file is None:
                    inventory.warn("source_not_in_snapshot", ref)
                    continue
                if end > file.line_count:
                    inventory.warn("source_line_out_of_range", ref)
                    continue
            location = fingerprint(key, "source-review-location/1", scope.scope_id, path, start, end)
            identity = fingerprint(key, "source-review-candidate/1", scope.scope_id, asset, location, cwe)
            candidate = DetectorCandidate(
                "source-review-" + identity, "source-review-observation-" + identity,
                asset, location, cwe, (severity,), (), () if cwe == "UNKNOWN" else (cwe,),
                observed_at, observed_at, 1, (ref,), SourceLocation(start, None, end, None),
            )
        except DetectorInputError:
            inventory.warn("malformed", ref)
            continue
        inventory.add(candidate, 0)
    report = inventory.finish(
        detector="source-review", category="AI_SOURCE_REVIEW", scope=scope, raw=raw,
        engine_version=engine_version, rules_version=rules_version,
        format_version=("magi-source-candidates-1-anchored" if snapshot is not None else "magi-source-candidates-1"),
        observed_at=observed_at,
        reported_engine=None, source_hmac_key=key,
    )
    if snapshot is None:
        return report
    return replace(
        report,
        has_warnings=(report.has_warnings or bool(inventory.counts["source_not_in_snapshot"])
                      or bool(inventory.counts["source_line_out_of_range"])),
        source_snapshot_hmac_sha256=snapshot.snapshot_hmac_sha256,
        source_selection_hmac_sha256=fingerprint(
            key, "source-snapshot-selection/1", snapshot.scope_hmac_sha256,
            [(file.path, file.asset_id) for file in snapshot.files],
        ),
    )
