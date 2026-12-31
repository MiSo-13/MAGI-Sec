"""Bounded import adapters for Semgrep Code, Trivy and Gitleaks JSON."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime
import hashlib
import hmac
import json
import re

from magi_sec.application.detector_identity import DetectorInputError, fingerprint
from magi_sec.application.detector_report import (
    REPORT_SCHEMA, AssetSummary, DetectorCandidate, DetectorDiagnostic, DetectorReport,
    PackageDetails, SourceLocation,
)

from .artifact_scope import ArtifactScope, opaque_text, relative_path
from .nuclei_import import NucleiImportReport, has_import_warnings

MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_ROWS = 100_000
MAX_CANDIDATES = 10_000
MAX_REFERENCES = 32
MAX_DIAGNOSTICS = 50
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
_CWE = re.compile(r"(CWE-[1-9][0-9]{0,6})(?=$|[:\s])", re.IGNORECASE)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_PACKAGE = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._:/+~-]{0,255}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+~!^=-]{0,127}")
_SEMGREP_SEVERITY = {"error", "warning", "info", "low", "medium", "high", "critical", "inventory", "experiment"}
_TRIVY_SEVERITY = {"unknown", "low", "medium", "high", "critical"}
_TRIVY_STATUSES = {
    "unknown", "not_affected", "affected", "fixed", "under_investigation",
    "will_not_fix", "fix_deferred", "end_of_life",
}


class ScanLimitError(DetectorInputError):
    """Input exceeded an import budget; do not emit a partial inventory."""


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise DetectorInputError("invalid detector identifier")
    return value


def _pattern(value: object, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DetectorInputError("invalid structured package metadata")
    return value


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DetectorInputError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise DetectorInputError("invalid JSON constant")


def _decode_json(raw: bytes) -> object:
    if len(raw) > MAX_JSON_BYTES:
        raise ScanLimitError("scanner JSON size limit exceeded")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise DetectorInputError("malformed scanner JSON") from exc
    return result


def _decode(raw: bytes) -> dict[str, object]:
    result = _decode_json(raw)
    if not isinstance(result, dict):
        raise DetectorInputError("scanner document must be an object")
    return result


def _timestamp(value: str) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise DetectorInputError("invalid observed-at timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise DetectorInputError("observed-at timestamp requires timezone")
        return parsed.astimezone(UTC).isoformat()
    except (ValueError, OverflowError) as exc:
        raise DetectorInputError("invalid observed-at timestamp") from exc


def _list(value: object, *, optional: bool = False, maximum: int = MAX_ROWS) -> list:
    if value is None and optional:
        return []
    if not isinstance(value, list):
        raise DetectorInputError("invalid scanner array")
    if len(value) > maximum:
        raise ScanLimitError("scanner array limit exceeded")
    return value


def _object(value: object, *, optional: bool = False) -> dict:
    if value is None and optional:
        return {}
    if not isinstance(value, dict):
        raise DetectorInputError("invalid scanner object")
    return value


def _severity(value: object, allowed: set[str]) -> str:
    label = value.lower() if isinstance(value, str) else ""
    return label if label in allowed else "unknown"


def _references(value: object, *, cve: bool) -> tuple[tuple[str, ...], int]:
    if value in (None, ""):
        return (), 0
    values = [value] if isinstance(value, str) else _list(value, maximum=MAX_REFERENCES)
    accepted = set()
    discarded = 0
    for item in values:
        match = (_CVE.fullmatch(item.upper()) if cve else _CWE.match(item)) if isinstance(item, str) and len(item) <= 512 else None
        if match:
            accepted.add((match.group(0) if cve else match.group(1)).upper())
        else:
            discarded += 1
    return tuple(sorted(accepted)), discarded


def _union(left: tuple, right: tuple, *, maximum: int = MAX_REFERENCES) -> tuple:
    combined = tuple(sorted(set(left) | set(right)))
    if len(combined) > maximum:
        raise ScanLimitError("merged candidate metadata limit exceeded")
    return combined


class _Inventory:
    def __init__(self) -> None:
        self.counts = Counter({
            "records": 0, "accepted_matches": 0, "duplicates": 0, "unique_candidates": 0,
            "malformed": 0, "out_of_scope": 0, "ignored": 0, "unsupported": 0,
            "scanner_errors": 0, "scanner_skipped": 0, "discarded_classification_values": 0,
            "version_mismatch": 0,
        })
        self.diagnostics: list[DetectorDiagnostic] = []
        self.candidates: dict[str, DetectorCandidate] = {}

    def record(self, count: int = 1) -> None:
        self.counts["records"] += count
        if self.counts["records"] > MAX_ROWS:
            raise ScanLimitError("scanner record limit exceeded")

    def warn(self, reason: str, source_ref: str, count: int = 1) -> None:
        self.counts[reason] += count
        if count and len(self.diagnostics) < MAX_DIAGNOSTICS:
            self.diagnostics.append(DetectorDiagnostic(source_ref, reason))

    def add(self, candidate: DetectorCandidate, discarded: int) -> None:
        key = candidate.candidate_id
        existing = self.candidates.get(key)
        if existing is None:
            if len(self.candidates) >= MAX_CANDIDATES:
                raise ScanLimitError("unique candidate limit exceeded")
            self.candidates[key] = candidate
        else:
            package = existing.package
            if package and candidate.package:
                package = replace(
                    package,
                    reported_fixed_versions=_union(package.reported_fixed_versions, candidate.package.reported_fixed_versions),
                    reported_statuses=_union(package.reported_statuses, candidate.package.reported_statuses),
                )
            self.candidates[key] = replace(
                existing, occurrences=existing.occurrences + 1,
                source_refs=(*existing.source_refs, *candidate.source_refs)[:5],
                reported_severities=_union(existing.reported_severities, candidate.reported_severities),
                cve_ids=_union(existing.cve_ids, candidate.cve_ids),
                cwe_ids=_union(existing.cwe_ids, candidate.cwe_ids), package=package,
            )
            self.counts["duplicates"] += 1
        self.counts["accepted_matches"] += 1
        self.counts["discarded_classification_values"] += discarded

    def finish(
        self, *, detector: str, category: str, scope: ArtifactScope, raw: bytes,
        engine_version: str, rules_version: str, format_version: str,
        observed_at: str, reported_engine: str | None,
        source_hmac_key: bytes | None = None,
    ) -> DetectorReport:
        self.counts["unique_candidates"] = len(self.candidates)
        by_asset = Counter()
        matches = Counter()
        for candidate in self.candidates.values():
            by_asset[candidate.asset_id] += 1
            matches[candidate.asset_id] += candidate.occurrences
        source_sha256, source_hmac_sha256 = None, None
        if source_hmac_key is None:
            source_sha256 = hashlib.sha256(raw).hexdigest()
        else:
            # Avoid a public hash of a report that may contain guessable credentials.
            digest = hmac.new(source_hmac_key, f"{detector}-report/1\0".encode("ascii"), hashlib.sha256)
            digest.update(scope.scope_id.encode("ascii") + b"\0")
            digest.update(raw)
            source_hmac_sha256 = digest.hexdigest()
        return DetectorReport(
            REPORT_SCHEMA, detector, category, scope.scope_id, scope.authorization_ref,
            scope.manifest_sha256, source_sha256, len(raw),
            engine_version, rules_version, format_version, observed_at, reported_engine,
            dict(self.counts), tuple(self.diagnostics),
            tuple(AssetSummary(asset.asset_id, matches[asset.asset_id], by_asset[asset.asset_id])
                  for asset in sorted(scope.assets, key=lambda a: a.asset_id)),
            tuple(self.candidates[key] for key in sorted(self.candidates)),
            any(self.counts[x] for x in (
                "malformed", "out_of_scope", "unsupported", "ignored", "scanner_errors",
                "scanner_skipped", "discarded_classification_values", "version_mismatch",
            )),
            source_hmac_sha256=source_hmac_sha256,
        )


def _reported_version(value: object, declared: str, inventory: _Inventory, ref: str) -> str | None:
    if value is None:
        return None
    try:
        version = _identifier(value)
    except DetectorInputError:
        inventory.warn("malformed", ref)
        return None
    if version.removeprefix("v") != declared.removeprefix("v"):
        inventory.warn("version_mismatch", ref)
    return version


def _position(value: object) -> tuple[int, int]:
    position = _object(value)
    line, column = position.get("line"), position.get("col")
    if any(type(x) is not int or not 1 <= x <= 10_000_000 for x in (line, column)):
        raise DetectorInputError("invalid source coordinates")
    return line, column


def import_semgrep(
    raw: bytes, scope: ArtifactScope, key: bytes, *, engine_version: str,
    rules_version: str, observed_at: str,
) -> DetectorReport:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if scope.kind != "source":
        raise DetectorInputError("Semgrep requires source scope")
    engine_version, rules_version = _identifier(engine_version), _identifier(rules_version)
    observed_at = _timestamp(observed_at)
    data = _decode(raw)
    results = _list(data.get("results"))
    inventory = _Inventory()
    reported = _reported_version(data.get("version"), engine_version, inventory, "/version")
    errors = _list(data.get("errors"), optional=True)
    skipped = _list(data.get("skipped_rules"), optional=True)
    paths = _object(data.get("paths"), optional=True)
    skipped_paths = _list(paths.get("skipped"), optional=True)
    inventory.warn("scanner_errors", "/errors", len(errors))
    inventory.warn("scanner_skipped", "/skipped_rules", len(skipped))
    inventory.warn("scanner_skipped", "/paths/skipped", len(skipped_paths))

    for index, row in enumerate(results):
        ref = f"/results/{index}"
        inventory.record()
        try:
            row = _object(row)
            extra = _object(row.get("extra"))
            metadata = _object(extra.get("metadata"), optional=True)
            # Modern CE Code JSON includes NO_VALIDATOR even for normal
            # SAST findings. Allow that exact OSS/security combination only;
            # other validation states and non-Code categories stay excluded.
            # The field never grants MAGI evidence validation.
            no_validator_code = (
                extra.get("validation_state") == "NO_VALIDATOR"
                and extra.get("engine_kind") == "OSS"
                and metadata.get("category") == "security"
            )
            if (("validation_state" in extra and not no_validator_code)
                    or metadata.get("category") not in (None, "security")):
                inventory.warn("unsupported", ref)
                continue
            ignored = extra.get("is_ignored", False)
            if type(ignored) is not bool:
                raise DetectorInputError("invalid Semgrep ignore state")
            if ignored:
                inventory.warn("ignored", ref)
                continue
            path = relative_path(row.get("path"))
            asset = scope.source_asset(path)
            if asset is None:
                inventory.warn("out_of_scope", ref)
                continue
            rule = _identifier(row.get("check_id"))
            start, end = _position(row.get("start")), _position(row.get("end"))
            if end < start:
                raise DetectorInputError("invalid source coordinate order")
            cwes, bad_cwes = _references(metadata.get("cwe"), cve=False)
            cves, bad_cves = _references(metadata.get("cve"), cve=True)
            location = fingerprint(key, "source-location/1", scope.scope_id, path, start, end)
            identity = fingerprint(key, "semgrep-candidate/1", scope.scope_id, asset, location, rule)
            candidate = DetectorCandidate(
                "semgrep-" + identity, "semgrep-observation-" + identity, asset, location, rule,
                (_severity(extra.get("severity"), _SEMGREP_SEVERITY),), cves, cwes,
                observed_at, observed_at, 1, (ref,), SourceLocation(*start, *end),
            )
        except ScanLimitError:
            raise
        except DetectorInputError:
            inventory.warn("malformed", ref)
            continue
        inventory.add(candidate, bad_cves + bad_cwes)
    return inventory.finish(
        detector="semgrep", category="SAST", scope=scope, raw=raw, engine_version=engine_version,
        rules_version=rules_version, format_version="semgrep-code-json", observed_at=observed_at,
        reported_engine=reported,
    )


# Only fixed, public rule labels can leave a secret-scanner report. Even a
# custom RuleID can contain a secret or internal identifier.
_PUBLIC_SECRET_RULES = frozenset({
    "generic-api-key", "private-key", "github-pat", "github-fine-grained-pat",
    "aws-access-token", "jwt",
})
_GIT_COMMIT = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")


def import_gitleaks(
    raw: bytes, scope: ArtifactScope, key: bytes, *, engine_version: str,
    rules_version: str, observed_at: str, scan_mode: str,
) -> DetectorReport:
    """Import only metadata from directory or Git-history Gitleaks v8 JSON."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if scope.kind != "source":
        raise DetectorInputError("Gitleaks requires source scope")
    if scan_mode not in ("dir", "git"):
        raise DetectorInputError("Gitleaks requires dir or git scan mode")
    engine_version, rules_version = _identifier(engine_version), _identifier(rules_version)
    observed_at = _timestamp(observed_at)
    rows = _list(_decode_json(raw))
    inventory = _Inventory()
    for index, row in enumerate(rows):
        ref = f"/{index}"
        inventory.record()
        try:
            row = _object(row)
            # Never access the Secret, Match, Description, Fingerprint, Author,
            # Email, Date, Message, Tags or Entropy fields.
            if row.get("SymlinkFile") not in (None, ""):
                inventory.warn("unsupported", ref)
                continue
            path = relative_path(row.get("File"))
            asset = scope.source_asset(path)
            if asset is None:
                inventory.warn("out_of_scope", ref)
                continue
            commit = row.get("Commit")
            if scan_mode == "git":
                if not isinstance(commit, str) or not _GIT_COMMIT.fullmatch(commit):
                    raise DetectorInputError("invalid Git history identity")
                commit = commit.lower()
            elif commit not in (None, ""):
                raise DetectorInputError("unexpected Git history identity")
            else:
                commit = ""
            raw_rule = opaque_text(row.get("RuleID"), maximum=256)
            rule = (
                raw_rule if raw_rule in _PUBLIC_SECRET_RULES else
                "opaque-rule-" + fingerprint(key, "gitleaks-rule/1", scope.scope_id, raw_rule)
            )
            start = _position({"line": row.get("StartLine"), "col": row.get("StartColumn")})
            end = _position({"line": row.get("EndLine"), "col": row.get("EndColumn")})
            if end < start:
                raise DetectorInputError("invalid source coordinate order")
            # No secret-derived value is used for individual candidate identity.
            # Git commits remain separate from each other and from dir results.
            location = fingerprint(
                key, "gitleaks-location/1", scope.scope_id, scan_mode, path, commit, start, end,
            )
            identity = fingerprint(key, "gitleaks-candidate/1", scope.scope_id, asset, location, rule)
            candidate = DetectorCandidate(
                "gitleaks-" + identity, "gitleaks-observation-" + identity, asset,
                location, rule, ("unknown",), (), (), observed_at, observed_at, 1,
                (ref,), SourceLocation(*start, *end),
            )
        except ScanLimitError:
            raise
        except DetectorInputError:
            inventory.warn("malformed", ref)
            continue
        inventory.add(candidate, 0)
    return inventory.finish(
        detector="gitleaks", category="SECRETS", scope=scope, raw=raw,
        engine_version=engine_version, rules_version=rules_version,
        format_version=f"gitleaks-json-{scan_mode}", observed_at=observed_at,
        reported_engine=None, source_hmac_key=key,
    )


def _fixed_versions(value: object) -> tuple[str, ...]:
    if value in (None, ""):
        return ()
    if not isinstance(value, str) or len(value) > 4096:
        raise DetectorInputError("invalid fixed version metadata")
    versions = value.split(",")
    if len(versions) > MAX_REFERENCES:
        raise ScanLimitError("fixed version limit exceeded")
    return tuple(sorted({_pattern(x.strip(), _VERSION) for x in versions}))


def _optional_identity(value: object) -> str:
    return "" if value in (None, "") else opaque_text(value)


def import_trivy(
    raw: bytes, scope: ArtifactScope, key: bytes, *, engine_version: str,
    rules_version: str, observed_at: str,
) -> DetectorReport:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if scope.kind != "artifact":
        raise DetectorInputError("Trivy requires artifact scope")
    engine_version, rules_version = _identifier(engine_version), _identifier(rules_version)
    observed_at = _timestamp(observed_at)
    data = _decode(raw)
    if type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2 or "Results" not in data:
        raise DetectorInputError("unsupported Trivy JSON schema")
    artifact_name = opaque_text(data.get("ArtifactName"))
    artifact_type = _identifier(data.get("ArtifactType"))
    asset = scope.artifact_asset(artifact_name, artifact_type)
    if asset is None:
        raise DetectorInputError("Trivy artifact is not in the approved scope")
    results = _list(data["Results"], optional=True)
    inventory = _Inventory()
    version_info = _object(data.get("Trivy"), optional=True)
    reported = _reported_version(version_info.get("Version"), engine_version, inventory, "/Trivy/Version")
    for i, result in enumerate(results):
        ref = f"/Results/{i}"
        try:
            result = _object(result)
            # Do not inspect or retain raw secret, misconfiguration or license fields.
            for section in ("Secrets", "Misconfigurations", "Licenses"):
                entries = _list(result.get(section), optional=True)
                inventory.warn("unsupported", f"{ref}/{section}", len(entries))
            vulnerabilities = _list(result.get("Vulnerabilities"), optional=True)
            inventory.record(len(vulnerabilities))
            if not vulnerabilities:
                continue
            target = opaque_text(result.get("Target"))
            result_class = _identifier(result.get("Class"))
            ecosystem = _identifier(result.get("Type"))
            if result_class not in ("os-pkgs", "lang-pkgs"):
                inventory.warn("unsupported", ref, len(vulnerabilities))
                continue
        except ScanLimitError:
            raise
        except DetectorInputError:
            inventory.warn("malformed", ref)
            continue
        for j, vulnerability in enumerate(vulnerabilities):
            row_ref = f"{ref}/Vulnerabilities/{j}"
            try:
                row = _object(vulnerability)
                rule = _identifier(row.get("VulnerabilityID"))
                name = _pattern(row.get("PkgName"), _PACKAGE)
                version = _pattern(row.get("InstalledVersion"), _VERSION)
                fixed = _fixed_versions(row.get("FixedVersion"))
                status_value = row.get("Status")
                if status_value in (None, ""):
                    statuses = ()
                else:
                    status = _identifier(status_value).lower()
                    statuses = (status if status in _TRIVY_STATUSES else "unknown",)
                cves = (rule.upper(),) if _CVE.fullmatch(rule.upper()) else ()
                cwes, discarded = _references(row.get("CweIDs"), cve=False)
                pkg_identifier = _object(row.get("PkgIdentifier"), optional=True)
                locator = fingerprint(
                    key, "package-location/1", scope.scope_id, artifact_name, artifact_type,
                    target, result_class, ecosystem, name, version,
                    _optional_identity(row.get("PkgID")), _optional_identity(row.get("PkgPath")),
                    _optional_identity(pkg_identifier.get("PURL")),
                )
                identity = fingerprint(key, "trivy-candidate/1", scope.scope_id, asset, locator, rule)
                candidate = DetectorCandidate(
                    "trivy-" + identity, "trivy-observation-" + identity, asset, locator, rule,
                    (_severity(row.get("Severity"), _TRIVY_SEVERITY),), cves, cwes,
                    observed_at, observed_at, 1, (row_ref,),
                    package=PackageDetails(name, version, ecosystem, fixed, statuses),
                )
            except ScanLimitError:
                raise
            except DetectorInputError:
                inventory.warn("malformed", row_ref)
                continue
            inventory.add(candidate, discarded)
    return inventory.finish(
        detector="trivy", category="SCA", scope=scope, raw=raw, engine_version=engine_version,
        rules_version=rules_version, format_version="2", observed_at=observed_at, reported_engine=reported,
    )


def normalize_nuclei(report: NucleiImportReport) -> DetectorReport:
    """Bridge the existing Nuclei format without changing candidate identities."""
    return DetectorReport(
        REPORT_SCHEMA, "nuclei", "DAST", report.scope_id, report.authorization_ref,
        report.scope_sha256, report.source_sha256, report.source_bytes,
        report.engine_version_declared, report.template_version_declared, "nuclei-jsonl",
        None, None, dict(report.counts),
        tuple(DetectorDiagnostic(f"line:{item.line}", item.reason) for item in report.diagnostics),
        tuple(AssetSummary(item.asset_id, item.accepted_matches, item.unique_candidates) for item in report.asset_summary),
        tuple(
            DetectorCandidate(
                item.candidate_id, item.evidence_id, item.asset_id, item.endpoint_fingerprint, item.template_id,
                item.reported_severities, item.cve_ids, item.cwe_ids, item.first_seen, item.last_seen,
                item.occurrences, tuple(f"line:{line}" for line in item.sample_lines), matcher_name=item.matcher_name,
            )
            for item in report.candidates
        ),
        has_import_warnings(report),
    )
