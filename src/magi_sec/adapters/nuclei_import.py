"""Offline Nuclei JSONL ingestion; scanner matches are unvalidated observations."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import hashlib
import json
import re
from pathlib import Path
from typing import BinaryIO

from magi_sec.application.review import REQUEST_SCHEMA, parse_request

from .nuclei_scope import (
    NucleiInputError, NucleiScope, OriginConflict, fingerprint, safe_label, target_identity,
)

IMPORT_SCHEMA = "magi-nuclei-import/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 512 * 1024
MAX_LINES = 100_000
MAX_CANDIDATES = 10_000
MAX_REFERENCES = 32
MAX_SAMPLE_LINES = 5
MAX_DIAGNOSTICS = 50
_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,6}")


def identifier(value: object) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise NucleiInputError("invalid metadata identifier")
    return value


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise NucleiInputError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise NucleiInputError("invalid JSON constant")


def _decode(raw: bytes) -> dict[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise NucleiInputError("malformed JSONL record") from exc
    if not isinstance(value, dict):
        raise NucleiInputError("malformed JSONL record")
    return value


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise NucleiInputError("invalid timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise NucleiInputError("timestamp has no timezone")
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise NucleiInputError("invalid timestamp") from exc


def _references(value: object, pattern: re.Pattern[str]) -> tuple[set[str], int]:
    if value is None or value == "":
        return set(), 0
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or len(values) > MAX_REFERENCES:
        raise NucleiInputError("invalid classification references")
    accepted = set()
    discarded = 0
    for item in values:
        if isinstance(item, str) and len(item) <= 32 and pattern.fullmatch(item.upper()):
            accepted.add(item.upper())
        else:
            discarded += 1
    return accepted, discarded


@dataclass(frozen=True, slots=True)
class NucleiCandidate:
    candidate_id: str
    evidence_id: str
    asset_id: str
    endpoint_fingerprint: str
    template_id: str
    matcher_name: str | None
    reported_severities: tuple[str, ...]
    cve_ids: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    first_seen: str
    last_seen: str
    occurrences: int
    first_line: int
    sample_lines: tuple[int, ...]
    status: str = "UNVERIFIED"
    evidence_validation: str = "UNVALIDATED"


@dataclass(slots=True)
class _Aggregate:
    asset_id: str
    endpoint: str
    template_id: str
    matcher: str | None
    first_seen: datetime
    last_seen: datetime
    first_line: int
    count: int = 0
    lines: list[int] = field(default_factory=list)
    severities: set[str] = field(default_factory=set)
    cves: set[str] = field(default_factory=set)
    cwes: set[str] = field(default_factory=set)

    def add(
        self, timestamp: datetime, line: int, severity: str, cves: set[str], cwes: set[str],
    ) -> None:
        if len(self.cves | cves) > MAX_REFERENCES or len(self.cwes | cwes) > MAX_REFERENCES:
            raise ImportLimitError("candidate classification limit exceeded")
        self.count += 1
        self.first_seen = min(self.first_seen, timestamp)
        self.last_seen = max(self.last_seen, timestamp)
        if len(self.lines) < MAX_SAMPLE_LINES:
            self.lines.append(line)
        self.severities.add(severity)
        self.cves.update(cves)
        self.cwes.update(cwes)

    def freeze(self, key: str) -> NucleiCandidate:
        return NucleiCandidate(
            f"nuclei-{key}", f"nuclei-observation-{key}", self.asset_id, self.endpoint,
            self.template_id, self.matcher, tuple(sorted(self.severities)),
            tuple(sorted(self.cves)), tuple(sorted(self.cwes)),
            self.first_seen.isoformat(), self.last_seen.isoformat(),
            self.count, self.first_line, tuple(self.lines),
        )


class ImportLimitError(NucleiInputError):
    """Resource bound exceeded; abort instead of emitting a partial inventory."""


@dataclass(frozen=True, slots=True)
class ImportDiagnostic:
    line: int
    reason: str


@dataclass(frozen=True, slots=True)
class AssetSummary:
    asset_id: str
    accepted_matches: int
    unique_candidates: int
    coverage: str = "NOT_ATTESTED"


@dataclass(frozen=True, slots=True)
class NucleiImportReport:
    schema_version: str
    scope_id: str
    authorization_ref: str
    scope_sha256: str
    source_sha256: str
    source_bytes: int
    engine_version_declared: str
    template_version_declared: str
    provenance_verified: bool
    counts: dict[str, int]
    diagnostics: tuple[ImportDiagnostic, ...]
    asset_summary: tuple[AssetSummary, ...]
    candidates: tuple[NucleiCandidate, ...]
    coverage: str = "NOT_ATTESTED"


def import_nuclei(
    source: BinaryIO,
    scope: NucleiScope,
    key: bytes,
    *,
    engine_version: str,
    template_version: str,
) -> NucleiImportReport:
    """Read bounded JSONL without network, execution or raw evidence retention.

    Invalid/unsupported/out-of-scope rows are counted explicitly. Resource limit
    violations abort the entire import. Scope and version declarations are not
    proof of authorization, scan completion or scanner integrity.
    """
    engine_version = identifier(engine_version)
    template_version = identifier(template_version)
    if not isinstance(key, bytes) or len(key) != 32:
        raise NucleiInputError("invalid fingerprint key")
    authorized = {asset.origin: asset.asset_id for asset in scope.assets}
    aggregates: dict[str, _Aggregate] = {}
    counts: Counter[str] = Counter({
        "lines": 0, "blank": 0, "malformed": 0, "unsupported_protocol": 0,
        "out_of_scope": 0, "origin_conflict": 0, "non_match": 0, "accepted_matches": 0,
        "duplicates": 0, "unique_candidates": 0, "discarded_classification_values": 0,
    })
    diagnostics: list[ImportDiagnostic] = []
    digest = hashlib.sha256()
    total_bytes = 0

    def reject(line: int, reason: str) -> None:
        counts[reason] += 1
        if len(diagnostics) < MAX_DIAGNOSTICS:
            diagnostics.append(ImportDiagnostic(line, reason))

    while raw := source.readline(MAX_LINE_BYTES + 1):
        total_bytes += len(raw)
        counts["lines"] += 1
        line = counts["lines"]
        if len(raw) > MAX_LINE_BYTES or total_bytes > MAX_FILE_BYTES or line > MAX_LINES:
            raise ImportLimitError("JSONL import size or line limit exceeded")
        digest.update(raw)
        if not raw.strip():
            counts["blank"] += 1
            continue
        try:
            row = _decode(raw)
            matcher_status = row.get("matcher-status", True)
            if type(matcher_status) is not bool:
                raise NucleiInputError("invalid matcher status")
            if not matcher_status:
                counts["non_match"] += 1
                continue
            protocol = row.get("type")
            if not isinstance(protocol, str) or not protocol:
                raise NucleiInputError("invalid protocol")
            if protocol != "http":
                reject(line, "unsupported_protocol")
                continue
            origin, path, parameters = target_identity(row)
            if origin not in authorized:
                reject(line, "out_of_scope")
                continue
            asset = authorized[origin]
            template = identifier(row.get("template-id"))
            matcher_value = row.get("matcher-name")
            matcher = None if matcher_value in (None, "") else identifier(matcher_value)
            timestamp = _timestamp(row.get("timestamp"))
            info = row.get("info")
            if not isinstance(info, dict):
                raise NucleiInputError("invalid scanner info")
            severity = info.get("severity", "unknown")
            severity = severity.lower() if isinstance(severity, str) else "unknown"
            if severity not in _SEVERITIES:
                severity = "unknown"
            classification = info.get("classification")
            if classification is None:
                classification = {}
            if not isinstance(classification, dict):
                raise NucleiInputError("invalid classification")
            cves, bad_cves = _references(classification.get("cve-id"), _CVE)
            cwes, bad_cwes = _references(classification.get("cwe-id"), _CWE)
            # Exact CVE-shaped template IDs are references, not verified applicability.
            if _CVE.fullmatch(template.upper()):
                cves.add(template.upper())
            endpoint = fingerprint(
                key, "endpoint/1", scope.scope_id, origin.scheme, origin.host, origin.port,
                path, parameters,
            )
            candidate_key = fingerprint(key, "candidate/1", scope.scope_id, asset,
                                        endpoint, template, matcher)
        except OriginConflict:
            reject(line, "origin_conflict")
            continue
        except NucleiInputError:
            reject(line, "malformed")
            continue

        aggregate = aggregates.get(candidate_key)
        if aggregate is None:
            if len(aggregates) >= MAX_CANDIDATES:
                raise ImportLimitError("unique candidate limit exceeded")
            aggregate = _Aggregate(asset, endpoint, template, matcher, timestamp, timestamp, line)
            aggregates[candidate_key] = aggregate
        else:
            counts["duplicates"] += 1
        aggregate.add(timestamp, line, severity, cves, cwes)
        counts["accepted_matches"] += 1
        counts["discarded_classification_values"] += bad_cves + bad_cwes

    counts["unique_candidates"] = len(aggregates)
    matches_by_asset: Counter[str] = Counter()
    candidates_by_asset: Counter[str] = Counter()
    for aggregate in aggregates.values():
        matches_by_asset[aggregate.asset_id] += aggregate.count
        candidates_by_asset[aggregate.asset_id] += 1
    summary = tuple(
        AssetSummary(asset.asset_id, matches_by_asset[asset.asset_id], candidates_by_asset[asset.asset_id])
        for asset in sorted(scope.assets, key=lambda item: item.asset_id)
    )
    return NucleiImportReport(
        IMPORT_SCHEMA, scope.scope_id, scope.authorization_ref, scope.manifest_sha256,
        digest.hexdigest(), total_bytes, engine_version, template_version, False,
        dict(counts), tuple(diagnostics), summary,
        tuple(aggregates[key].freeze(key) for key in sorted(aggregates)),
    )


def render_import_json(report: NucleiImportReport) -> str:
    return json.dumps(asdict(report), ensure_ascii=True, indent=2) + "\n"


def render_review_request(
    report: NucleiImportReport, candidate_id: str, round_id: str,
) -> str:
    """Emit a standard review request, with no validated scanner evidence."""
    safe_label(round_id)
    candidate = next((item for item in report.candidates if item.candidate_id == candidate_id), None)
    if candidate is None:
        raise NucleiInputError("candidate was not found in this import")
    return _review_request(report, candidate, round_id)


def _review_request(
    report: NucleiImportReport, candidate: NucleiCandidate, round_id: str,
) -> str:
    reference = (
        f"Unvalidated Nuclei match; template={candidate.template_id}; "
        f"matcher={candidate.matcher_name or 'unnamed'}; "
        f"reported severity={','.join(candidate.reported_severities)}; "
        f"CVE references={','.join(candidate.cve_ids[:5]) or 'none'}; "
        f"CWE references={','.join(candidate.cwe_ids[:5]) or 'none'}; "
        f"engine={report.engine_version_declared}; catalog={report.template_version_declared}; "
        f"source SHA-256={report.source_sha256}; first line={candidate.first_line}; "
        f"matches={candidate.occurrences}; declaration not verified"
    )
    # The base review contract bounds each string. Keep the same deterministic
    # provenance by limiting metadata identifier lengths when needed, not raw data.
    if len(reference) > 1024:
        reference = (
            f"Unvalidated Nuclei match; template={candidate.template_id}; "
            f"source SHA-256={report.source_sha256}; first line={candidate.first_line}; "
            f"matches={candidate.occurrences}; see local import report for declared metadata"
        )
    data = {
        "schema_version": REQUEST_SCHEMA, "scope_id": report.scope_id,
        "candidate_id": candidate.candidate_id, "round_id": round_id,
        "asset": candidate.asset_id, "weakness": f"nuclei:{candidate.template_id}",
        "location": f"endpoint-hmac:{candidate.endpoint_fingerprint}",
        "observations": [{
            "evidence_id": candidate.evidence_id, "source": "Nuclei JSONL import",
            "method": "unvalidated scanner match", "reference": reference,
            "observed_at": candidate.first_seen,
        }],
    }
    output = json.dumps(data, ensure_ascii=True, indent=2) + "\n"
    parse_request(output.encode("utf-8"))
    return output


def export_review_requests(
    report: NucleiImportReport, directory: Path, round_id: str,
) -> int:
    """Write one request per candidate to a new, private directory.

    No overwrite or automatic provider execution. A disk failure may leave a
    partial directory; the caller must inspect it before retrying elsewhere.
    """
    safe_label(round_id)
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    for candidate in report.candidates:
        # Generated HMAC IDs, not scanner-supplied file names.
        if not re.fullmatch(r"nuclei-[0-9a-f]{64}", candidate.candidate_id):
            raise NucleiInputError("invalid generated candidate identity")
        path = directory / f"{candidate.candidate_id}.json"
        with path.open("x", encoding="utf-8") as stream:
            stream.write(_review_request(report, candidate, round_id))
    return len(report.candidates)


def has_import_warnings(report: NucleiImportReport) -> bool:
    return any(report.counts[name] for name in (
        "malformed", "unsupported_protocol", "out_of_scope", "origin_conflict",
        "discarded_classification_values",
    ))
