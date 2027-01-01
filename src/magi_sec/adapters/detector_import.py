"""Shared offline detector normalization; callers retain input/approval budgets."""

from __future__ import annotations

from collections.abc import Callable
from typing import BinaryIO

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import DetectorReport

from .artifact_scope import ArtifactScope, parse_artifact_scope
from .iac_import import import_checkov, import_trivy_config
from .nuclei_import import MAX_FILE_BYTES, import_nuclei
from .nuclei_scope import parse_scope
from .scanner_import import MAX_JSON_BYTES, import_gitleaks, import_semgrep, import_trivy, normalize_nuclei
from .source_review_import import MAX_DISCOVERY_BYTES, import_source_review
from .source_snapshot import SourceSnapshot

TOOLS = ("nuclei", "semgrep", "trivy", "gitleaks", "trivy-config", "checkov", "source-review")


def detector_input_limit(tool: str) -> int:
    if tool not in TOOLS:
        raise DetectorInputError("unsupported detector")
    return {"nuclei": MAX_FILE_BYTES, "source-review": MAX_DISCOVERY_BYTES}.get(tool, MAX_JSON_BYTES)


def import_detector(
    tool: str, source: BinaryIO, scope_bytes: bytes, key: bytes, *,
    engine_version: str, rules_version: str, observed_at: str | None = None,
    gitleaks_mode: str | None = None, source_root: str | None = None,
    load_snapshot: Callable[[ArtifactScope], SourceSnapshot] | None = None,
) -> DetectorReport:
    """Normalize a bounded local report; never launch a scanner or client."""
    limit = detector_input_limit(tool)
    if tool == "nuclei":
        return normalize_nuclei(import_nuclei(
            source, parse_scope(scope_bytes), key, engine_version=engine_version,
            template_version=rules_version,
        ))
    raw = source.read(limit + 1)
    scope = parse_artifact_scope(scope_bytes, "artifact" if tool == "trivy" else "source")
    options = {"engine_version": engine_version, "rules_version": rules_version, "observed_at": observed_at}
    if tool == "source-review":
        snapshot = load_snapshot(scope) if load_snapshot is not None else None
        return import_source_review(raw, scope, key, snapshot=snapshot, **options)
    if tool == "gitleaks":
        return import_gitleaks(raw, scope, key, scan_mode=gitleaks_mode, **options)
    if tool in ("trivy-config", "checkov"):
        importer = import_trivy_config if tool == "trivy-config" else import_checkov
        return importer(raw, scope, key, source_root=source_root, **options)
    importer = import_semgrep if tool == "semgrep" else import_trivy
    return importer(raw, scope, key, **options)
