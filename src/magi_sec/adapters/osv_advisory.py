"""Offline OSV record comparison; never validates exploitability or scan coverage."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
import hashlib
import json
import re

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from magi_sec.application.detector_identity import DetectorInputError, fingerprint
from magi_sec.application.detector_report import DetectorReport, render_detector_request
from magi_sec.application.review import parse_request

MAX_ADVISORY_BYTES = 32 * 1024 * 1024
MAX_RECORDS = 4096
MAX_MATCHES = 32
MAX_COMPARISON_WORK = 2_000_000
SCHEMA = "magi-advisory-report/1"
MATCH = "VERSION_MATCH"
NO_MATCH = "NO_VERSION_MATCH"
UNKNOWN = "INCONCLUSIVE"
UNVERIFIED = "UNVERIFIED"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?")
_MAVEN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,127}:[A-Za-z0-9_.-]{1,127}")
_TYPES = {
    "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "uv": "PyPI",
    "python-pkg": "PyPI", "jar": "Maven", "pom": "Maven", "maven": "Maven",
}


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DetectorInputError("duplicate OSV JSON key")
        result[key] = value
    return result


def _constant(_):
    raise DetectorInputError("invalid OSV JSON constant")


def _object(value):
    if not isinstance(value, dict):
        raise DetectorInputError("invalid OSV object")
    return value


def _array(parent, key, maximum):
    value = parent.get(key, [])
    if not isinstance(value, list) or len(value) > maximum:
        raise DetectorInputError("invalid or oversized OSV array")
    return value


def _id(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise DetectorInputError("invalid OSV identifier")
    return value


def _time(value):
    if not isinstance(value, str) or len(value) > 64:
        raise DetectorInputError("invalid advisory timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise DetectorInputError("invalid advisory timestamp") from exc


def _version_text(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isascii():
        raise DetectorInputError("invalid OSV version field")
    return value


def _package_key(ecosystem, name):
    if not isinstance(name, str):
        return None
    if ecosystem == "PyPI" and _PYPI_NAME.fullmatch(name):
        return ecosystem, canonicalize_name(name)
    if ecosystem == "Maven" and _MAVEN_NAME.fullmatch(name):
        return ecosystem, name
    return None


def _load(raw, retrieved):
    if len(raw) > MAX_ADVISORY_BYTES:
        raise DetectorInputError("OSV input size limit exceeded")
    try:
        root = _object(json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant))
    except (ValueError, RecursionError) as exc:
        raise DetectorInputError("malformed OSV JSON") from exc
    if "id" in root:
        if "vulns" in root or "next_page_token" in root:
            raise DetectorInputError("ambiguous OSV document")
        records, partial = [root], False
    else:
        if "vulns" not in root and root:
            # OSV query may return an empty object for no results.
            if set(root) != {"next_page_token"}:
                raise DetectorInputError("unsupported OSV response envelope")
        records = _array(root, "vulns", MAX_RECORDS)
        token = root.get("next_page_token", "")
        if not isinstance(token, str) or len(token) > 4096:
            raise DetectorInputError("invalid OSV pagination marker")
        partial = bool(token)
    index = defaultdict(list)
    seen = set()
    for i, item in enumerate(records):
        item = _object(item)
        ident = _id(item.get("id"))
        if ident in seen:
            raise DetectorInputError("duplicate OSV record ID")
        seen.add(ident)
        aliases = {_id(x) for x in _array(item, "aliases", 128)}
        modified = _time(item.get("modified"))
        dates = [modified]
        for field in ("published", "withdrawn"):
            if field in item:
                dates.append(_time(item[field]))
        if any(date > retrieved for date in dates):
            raise DetectorInputError("OSV record timestamp is later than retrieval")
        affected = defaultdict(list)
        for entry in _array(item, "affected", 128):
            entry = _object(entry)
            package = _object(entry.get("package", {}))
            key = _package_key(package.get("ecosystem"), package.get("name"))
            versions = tuple(_version_text(v) for v in _array(entry, "versions", 10000))
            ranges = _array(entry, "ranges", 32)
            for interval in ranges:
                _array(_object(interval), "events", 256)
            if key is not None:
                affected[key].append((versions, ranges))
        record = (ident, modified.isoformat(), i, "withdrawn" in item, affected)
        for alias in aliases | {ident}:
            index[alias].append(record)
            if len(index[alias]) > 128:
                raise DetectorInputError("OSV alias fan-out limit exceeded")
    return index, len(records), partial


def _pypi_range(interval, installed):
    # Validate the entire event sequence before accepting any interval match.
    if interval.get("type") != "ECOSYSTEM":
        return UNKNOWN
    intervals = []
    start = None
    previous_end = None
    previous_inclusive = False
    opened = False
    closers = set()
    try:
        for event in interval.get("events", []):
            event = _object(event)
            if len(event) != 1:
                return UNKNOWN
            kind, value = next(iter(event.items()))
            if kind not in {"introduced", "fixed", "last_affected"}:
                return UNKNOWN  # limit and unsupported events cannot prove exclusion
            value = _version_text(value)
            if kind == "introduced":
                if opened or (value == "0" and intervals):
                    return UNKNOWN
                start = None if value == "0" else Version(value)
                if start is not None and start.local is not None:
                    return UNKNOWN
                if previous_end is not None and (
                    start is None or start < previous_end or
                    (previous_inclusive and start == previous_end)
                ):
                    return UNKNOWN
                opened = True
            else:
                if not opened:
                    return UNKNOWN
                end = Version(value)
                inclusive = kind == "last_affected"
                if end.local is not None or (start is not None and (
                    end < start or (end == start and not inclusive)
                )):
                    return UNKNOWN
                closers.add(kind)
                intervals.append((start, end, inclusive))
                previous_end, previous_inclusive = end, inclusive
                opened = False
        if opened:
            intervals.append((start, None, False))
    except (InvalidVersion, DetectorInputError):
        return UNKNOWN
    if not intervals or len(closers) > 1:
        return UNKNOWN
    return MATCH if any(
        (lo is None or installed >= lo) and
        (hi is None or installed < hi or (inclusive and installed == hi))
        for lo, hi, inclusive in intervals
    ) else NO_MATCH


def _entry(ecosystem, installed, versions, ranges):
    if ecosystem == "Maven":
        # No approximation of Maven ComparableVersion. Exact listed versions
        # are useful positive metadata; string inequality cannot prove exclusion.
        return MATCH if installed in versions else UNKNOWN
    try:
        current = Version(installed)
        if current.local is not None:
            return UNKNOWN  # downstream build/backport cannot be inferred
    except InvalidVersion:
        return UNKNOWN
    results = []
    if versions:
        try:
            parsed = [Version(v) for v in versions]
            if current in parsed:
                results.append(MATCH)
            elif any(v.local is not None for v in parsed):
                results.append(UNKNOWN)
            else:
                results.append(NO_MATCH)
        except InvalidVersion:
            results.append(UNKNOWN)
    results.extend(_pypi_range(interval, current) for interval in ranges)
    return _union(results)


def _union(results):
    if MATCH in results:
        return MATCH
    if results and all(result == NO_MATCH for result in results):
        return NO_MATCH
    return UNKNOWN


def compare_advisories(report: DetectorReport, raw: bytes, *, retrieved_at: str,
                       evaluated_at: str, max_age_days: int = 7) -> dict:
    """Compare supplied records to existing scanner candidates, not all packages."""
    if report.detector != "trivy" or report.observed_at_declared is None:
        raise DetectorInputError("advisory comparison requires a Trivy import")
    retrieved, evaluated = _time(retrieved_at), _time(evaluated_at)
    if retrieved > evaluated or _time(report.observed_at_declared) > evaluated:
        raise DetectorInputError("retrieval and scan must not be later than evaluation")
    if type(max_age_days) is not int or not 1 <= max_age_days <= 365:
        raise DetectorInputError("max advisory age must be between 1 and 365 days")
    index, count, partial = _load(raw, retrieved)
    stale = evaluated - retrieved > timedelta(days=max_age_days)
    candidates = []
    cache = {}
    work = 0
    for candidate in report.candidates:
        package = candidate.package
        ecosystem = _TYPES.get(package.ecosystem) if package else None
        key = _package_key(ecosystem, package.name) if package else None
        matches = []
        status, reason = UNVERIFIED, "unsupported_package"
        if key is not None:
            lookup = (candidate.rule_id, key, package.installed_version)
            if lookup not in cache:
                records = [record for record in index.get(candidate.rule_id, []) if key in record[4]]
                if len(records) > MAX_MATCHES:
                    raise DetectorInputError("OSV matching record limit exceeded")
                compared = []
                for ident, modified, pos, withdrawn, affected in records:
                    entries = affected[key]
                    work += sum(1 + len(versions) + sum(
                        1 + len(interval.get("events", [])) for interval in ranges
                    ) for versions, ranges in entries)
                    if work > MAX_COMPARISON_WORK:
                        raise DetectorInputError("OSV comparison work limit exceeded")
                    relation = UNVERIFIED if withdrawn else _union([
                        _entry(ecosystem, package.installed_version, versions, ranges)
                        for versions, ranges in entries
                    ])
                    compared.append({"id": ident, "modified": modified, "record_index": pos,
                                     "withdrawn": withdrawn, "relation": relation})
                cache[lookup] = sorted(compared, key=lambda x: x["id"])
            matches = cache[lookup]
            active = [record["relation"] for record in matches if not record["withdrawn"]]
            if not active:
                reason = "withdrawn_only" if matches else "no_matching_record"
            elif stale or partial:
                reason = "stale_snapshot" if stale else "partial_response"
            elif all(result == MATCH for result in active):
                status, reason = MATCH, "supplied_record_version_match"
            elif all(result == NO_MATCH for result in active):
                status, reason = NO_MATCH, "outside_supplied_record_versions"
            else:
                status, reason = UNKNOWN, "unsupported_or_conflicting_record"
        candidates.append({
            "candidate_id": candidate.candidate_id, "asset_id": candidate.asset_id,
            "rule_id": candidate.rule_id, "package": package.name if package else None,
            "installed_version": package.installed_version if package else None,
            "ecosystem": ecosystem, "relation": status, "reason": reason,
            "records": matches, "evidence_validation": "UNVALIDATED",
        })
    counts = Counter(item["relation"] for item in candidates)
    return {
        "schema_version": SCHEMA, "scope_id": report.scope_id,
        "authorization_ref": report.authorization_ref, "scope_sha256": report.scope_sha256,
        "scanner_source_sha256": report.source_sha256,
        "scanner_observed_at_declared": report.observed_at_declared,
        "scanner_has_warnings": report.has_warnings,
        "advisory_source_sha256": hashlib.sha256(raw).hexdigest(),
        "advisory_source_bytes": len(raw), "records_supplied": count,
        "retrieved_at_declared": retrieved.isoformat(), "evaluated_at_declared": evaluated.isoformat(),
        "max_age_days": max_age_days, "snapshot_stale": stale, "response_partial": partial,
        "provenance_verified": False, "coverage": "NOT_ATTESTED",
        "counts": {status: counts[status] for status in (MATCH, NO_MATCH, UNKNOWN, UNVERIFIED)},
        "candidates": candidates,
    }


def render_advisory_request(report: DetectorReport, comparison: dict, candidate_id: str,
                            round_id: str, key: bytes) -> str:
    data = json.loads(render_detector_request(report, candidate_id, round_id))
    item = next((row for row in comparison["candidates"] if row["candidate_id"] == candidate_id), None)
    if item is None:
        raise DetectorInputError("candidate was not compared")
    digest = comparison["advisory_source_sha256"]
    relation, reason = item["relation"], item["reason"]
    observed = comparison["retrieved_at_declared"]
    data["observations"].append({
        "evidence_id": "osv-observation-" + fingerprint(
            key, "osv-comparison/1", candidate_id, digest, relation, reason, observed,
            comparison["evaluated_at_declared"], comparison["max_age_days"],
        ),
        "source": "OSV offline supplied records",
        "method": "unvalidated version comparison",
        "reference": (
            f"Relation={relation}; reason={reason}; advisory SHA-256={digest}; "
            f"matched records={len(item['records'])}; provenance not verified; "
            "not an exploitability verdict, negative vote, or coverage statement."
        ),
        "observed_at": observed,
    })
    result = json.dumps(data, ensure_ascii=True, indent=2) + "\n"
    parse_request(result.encode())
    return result
