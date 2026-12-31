"""Provider-neutral detector inventory and review-request handoff."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re

from .detector_identity import DetectorInputError, safe_label
from .review import REQUEST_SCHEMA, parse_request

REPORT_SCHEMA = "magi-detector-report/1"


@dataclass(frozen=True, slots=True)
class SourceLocation:
    start_line: int
    start_column: int | None
    end_line: int
    end_column: int | None


@dataclass(frozen=True, slots=True)
class PackageDetails:
    name: str
    installed_version: str
    ecosystem: str
    reported_fixed_versions: tuple[str, ...] = ()
    reported_statuses: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DetectorCandidate:
    candidate_id: str
    evidence_id: str
    asset_id: str
    location_fingerprint: str
    rule_id: str
    reported_severities: tuple[str, ...]
    cve_ids: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    first_seen: str
    last_seen: str
    occurrences: int
    source_refs: tuple[str, ...]
    source_location: SourceLocation | None = None
    package: PackageDetails | None = None
    matcher_name: str | None = None
    status: str = "UNVERIFIED"
    evidence_validation: str = "UNVALIDATED"
    config_framework: str | None = None


@dataclass(frozen=True, slots=True)
class DetectorDiagnostic:
    source_ref: str
    reason: str


@dataclass(frozen=True, slots=True)
class AssetSummary:
    asset_id: str
    accepted_matches: int
    unique_candidates: int
    coverage: str = "NOT_ATTESTED"


@dataclass(frozen=True, slots=True)
class DetectorReport:
    schema_version: str
    detector: str
    category: str
    scope_id: str
    authorization_ref: str
    scope_sha256: str
    source_sha256: str | None
    source_bytes: int
    engine_version_declared: str
    rules_version_declared: str
    source_format_version: str
    observed_at_declared: str | None
    reported_engine_version: str | None
    counts: dict[str, int]
    diagnostics: tuple[DetectorDiagnostic, ...]
    asset_summary: tuple[AssetSummary, ...]
    candidates: tuple[DetectorCandidate, ...]
    has_warnings: bool
    provenance_verified: bool = False
    coverage: str = "NOT_ATTESTED"
    source_hmac_sha256: str | None = None
    source_root_hmac_sha256: str | None = None
    source_snapshot_hmac_sha256: str | None = None
    source_selection_hmac_sha256: str | None = None


def render_detector_report(report: DetectorReport) -> str:
    data = asdict(report)
    if report.source_hmac_sha256 is None:
        del data["source_hmac_sha256"]  # preserve existing detector report shape
    if report.source_root_hmac_sha256 is None:
        del data["source_root_hmac_sha256"]
    if report.source_snapshot_hmac_sha256 is None:
        del data["source_snapshot_hmac_sha256"]
        del data["source_selection_hmac_sha256"]
    for candidate in data["candidates"]:
        if candidate["config_framework"] is None:
            del candidate["config_framework"]  # preserve existing detector shape
    return json.dumps(data, ensure_ascii=True, indent=2) + "\n"


def _request(report: DetectorReport, candidate: DetectorCandidate, round_id: str) -> str:
    # Compose only constrained metadata. Raw source/paths/URLs, scanner prose,
    # suggested fixes, metavars, secrets and traffic are never forwarded.
    source_identity = (
        f"source HMAC-SHA-256={report.source_hmac_sha256}"
        if report.source_hmac_sha256 is not None
        else f"source SHA-256={report.source_sha256}"
    )
    reference = (
        f"Unvalidated {report.detector} {report.category} match; rule={candidate.rule_id}; "
        f"{source_identity}; ref={candidate.source_refs[0]}; "
        f"occurrences={candidate.occurrences}; declared provenance not verified."
    )
    extra = []
    if report.detector == "source-review":
        # An AI proposal is neither an independent verdict nor a detector-
        # validated finding. An anchor verifies file/line inventory, not
        # vulnerability truth or which bytes the reviewer actually saw.
        anchor = (
            f"source snapshot HMAC={report.source_snapshot_hmac_sha256}; "
            "file and lines matched captured inventory at preparation; claim unvalidated; "
            if report.source_snapshot_hmac_sha256 else "source path and lines not verified; "
        )
        reference = (
            f"Unvalidated AI source proposal; classification={candidate.rule_id}; "
            f"{source_identity}; ref={candidate.source_refs[0]}; "
            f"occurrences={candidate.occurrences}; {anchor}"
            "not a participant vote."
        )
        extra.append("Obtain authorized local context independently; abstain if insufficient.")
    if report.detector == "gitleaks":
        extra.append(f"Report mode={report.source_format_version}; credential validity not tested.")
    if candidate.config_framework:
        extra.append(f"Reported framework={candidate.config_framework}; configuration exposure not validated.")
        if report.source_root_hmac_sha256:
            extra.append(f"Declared source-root HMAC={report.source_root_hmac_sha256}.")
    if candidate.package:
        package = candidate.package
        extra.append(f"Package={package.name}; installed={package.installed_version}; ecosystem={package.ecosystem}.")
        if package.reported_fixed_versions:
            extra.append("Reported fixed versions=" + ",".join(package.reported_fixed_versions[:2]) + ".")
        if package.reported_statuses:
            extra.append("Reported status=" + ",".join(package.reported_statuses) + ".")
    if candidate.source_location:
        location = candidate.source_location
        extra.append(f"Reported lines={location.start_line}-{location.end_line}.")
    if candidate.matcher_name:
        extra.append(f"Matcher={candidate.matcher_name}.")
    extra.extend([
        "Reported severity=" + ",".join(candidate.reported_severities) + ".",
        "CVE references=" + (",".join(candidate.cve_ids[:5]) or "none") + ".",
        "CWE references=" + (",".join(candidate.cwe_ids[:5]) or "none") + ".",
    ])
    for item in extra:
        if len(reference) + 1 + len(item) <= 1024:
            reference += " " + item
    data = {
        "schema_version": REQUEST_SCHEMA, "scope_id": report.scope_id,
        "candidate_id": candidate.candidate_id, "round_id": round_id,
        "asset": candidate.asset_id, "weakness": f"{report.detector}:{candidate.rule_id}",
        "location": f"detector-hmac:{candidate.location_fingerprint}",
        "observations": [{
            "evidence_id": candidate.evidence_id,
            "source": f"{report.detector} offline import",
            "method": ("unvalidated AI source proposal" if report.detector == "source-review"
                       else "unvalidated detector observation"),
            "reference": reference, "observed_at": candidate.first_seen,
        }],
    }
    output = json.dumps(data, ensure_ascii=True, indent=2) + "\n"
    parse_request(output.encode("utf-8"))
    return output


def render_detector_request(report: DetectorReport, candidate_id: str, round_id: str) -> str:
    safe_label(round_id)
    candidate = next((item for item in report.candidates if item.candidate_id == candidate_id), None)
    if candidate is None:
        raise DetectorInputError("candidate was not found in this import")
    return _request(report, candidate, round_id)


def export_detector_requests(report: DetectorReport, directory: Path, round_id: str) -> int:
    safe_label(round_id)
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    for candidate in report.candidates:
        if not re.fullmatch(r"(?:nuclei|semgrep|trivy|gitleaks|trivy-config|checkov|source-review)-[0-9a-f]{64}", candidate.candidate_id):
            raise DetectorInputError("invalid generated candidate identity")
        with (directory / f"{candidate.candidate_id}.json").open("x", encoding="utf-8") as stream:
            stream.write(_request(report, candidate, round_id))
    return len(report.candidates)
