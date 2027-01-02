"""Read-only Trivy config / Checkov source-IaC report adapters.

No config values, paths, resource names, snippets or scanner prose leave
these adapters. The source scope checks reported paths, not actual scan IO.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import re

from magi_sec.application.detector_identity import DetectorInputError, fingerprint
from magi_sec.application.detector_report import DetectorCandidate, DetectorReport, SourceLocation

from .artifact_scope import ArtifactScope, opaque_text, relative_path
from .scanner_import import (
    MAX_ROWS, ScanLimitError, _Inventory, _decode, _decode_json, _identifier,
    _list, _object, _reported_version, _severity, _timestamp, _TRIVY_SEVERITY,
)

# Intentionally exclude rendered/plan formats, dependency, secret and
# non-IaC runners whose source location or finding semantics may differ.
_TRIVY_FRAMEWORKS = frozenset({
    "dockerfile", "kubernetes", "terraform", "cloudformation", "azure-arm", "ansible",
})
_CHECKOV_FRAMEWORKS = frozenset({
    "dockerfile", "kubernetes", "terraform", "cloudformation", "arm", "bicep", "ansible",
})
_TRIVY_RULE = re.compile(r"AVD-[A-Z]{2,12}-[0-9]{3,8}")
_CHECKOV_RULE = re.compile(r"CKV(?:2|3)?_[A-Z0-9]{2,24}_[0-9]{1,8}")
_MAX_FRAMEWORK_REPORTS = 128
_REPORTED_VERSION = re.compile(r"v?[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}(?:[-.]?(?:rc|alpha|beta|dev)[0-9]{0,6})?")


def _absolute(value: object) -> str:
    """Canonical non-root absolute POSIX path; no filesystem access."""
    path = opaque_text(value)
    if not path.startswith("/") or path.startswith("//"):
        raise DetectorInputError("source root or file path must be absolute POSIX")
    suffix = path[1:]
    if relative_path(suffix) != suffix:
        raise DetectorInputError("noncanonical absolute path")
    return path


def _under_root(value: object, root: str) -> str | None:
    path = _absolute(value)
    prefix = root + "/"
    return path[len(prefix):] if path.startswith(prefix) else None


def _line_range(start: object, end: object) -> SourceLocation | None:
    if all(n is None or (type(n) is int and n == 0) for n in (start, end)):
        return None
    if any(type(n) is not int or not 1 <= n <= 10_000_000 for n in (start, end)) or end < start:
        raise DetectorInputError("invalid IaC line range")
    return SourceLocation(start, None, end, None)


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise DetectorInputError("invalid reported check count")
    if value > MAX_ROWS:
        raise ScanLimitError("reported check count limit exceeded")
    return value


def _inventory(scope: ArtifactScope, key: bytes, source_root: str) -> tuple[_Inventory, str]:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if scope.kind != "source":
        raise DetectorInputError("IaC import requires source scope")
    if scope.path_style != "posix":
        raise DetectorInputError("IaC import requires POSIX paths")
    root = _absolute(source_root)
    inventory = _Inventory()
    inventory.counts.update({"reported_passes": 0, "reported_failures": 0})
    return inventory, root


def _reported_counts(inventory: _Inventory, *, passed: int, failed: int, skipped: int,
                     errors: int, ref: str) -> None:
    inventory.counts["reported_passes"] += passed
    inventory.counts["reported_failures"] += failed
    inventory.warn("scanner_skipped", ref, skipped)
    inventory.warn("scanner_errors", ref, errors)
    if sum(inventory.counts[k] for k in (
        "reported_passes", "reported_failures", "scanner_skipped", "scanner_errors",
    )) > MAX_ROWS:
        raise ScanLimitError("reported check count limit exceeded")


def _candidate(
    *, detector: str, scope: ArtifactScope, key: bytes, asset: str, path: str,
    framework: str, native_rule: str, alternate_rule: str, resource: str,
    location: SourceLocation | None, severity: str, observed_at: str, ref: str,
) -> DetectorCandidate:
    # Retain public ID-shaped labels only; custom names may be sensitive.
    pattern = _TRIVY_RULE if detector == "trivy-config" else _CHECKOV_RULE
    preferred = alternate_rule if pattern.fullmatch(alternate_rule) else native_rule
    rule = preferred if pattern.fullmatch(preferred) else "opaque-rule-" + fingerprint(
        key, f"{detector}-rule/1", scope.scope_id, native_rule, alternate_rule,
    )
    coordinates = (location.start_line, location.end_line) if location else ()
    locator = fingerprint(
        key, f"{detector}-location/1", scope.scope_id, path, framework, resource, coordinates,
    )
    identity = fingerprint(
        key, f"{detector}-candidate/1", scope.scope_id, asset, locator, native_rule, alternate_rule,
    )
    return DetectorCandidate(
        f"{detector}-" + identity, f"{detector}-observation-" + identity, asset,
        locator, rule, (severity,), (), (), observed_at, observed_at, 1, (ref,),
        source_location=location, config_framework=framework,
    )


def _iac_version(value: object, declared: str, inventory: _Inventory, ref: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _REPORTED_VERSION.fullmatch(value):
        inventory.warn("malformed", ref)
        return None
    return _reported_version(value, declared, inventory, ref)


def _optional_text(value: object) -> str:
    return "" if value in (None, "") else opaque_text(value)


def import_trivy_config(
    raw: bytes, scope: ArtifactScope, key: bytes, *, source_root: str,
    engine_version: str, rules_version: str, observed_at: str,
) -> DetectorReport:
    """Import filesystem config results, separately from the SCA adapter."""
    inventory, root = _inventory(scope, key, source_root)
    engine_version, rules_version = _identifier(engine_version), _identifier(rules_version)
    observed_at = _timestamp(observed_at)
    data = _decode(raw)
    if type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2:
        raise DetectorInputError("unsupported Trivy JSON schema")
    if data.get("ArtifactType") != "filesystem" or data.get("ArtifactName") not in (".", root):
        raise DetectorInputError("Trivy config requires the declared filesystem root")
    reported = _iac_version(_object(data.get("Trivy"), optional=True).get("Version"),
                                 engine_version, inventory, "/Trivy/Version")
    results = _list(data.get("Results"), optional=True)
    if "Results" not in data or data["Results"] is None:
        inventory.warn("scanner_skipped", "/Results")
    for i, result in enumerate(results):
        ref = f"/Results/{i}"
        try:
            result = _object(result)
            # Other scanner families are not imported as IaC observations.
            for section in ("Vulnerabilities", "Secrets", "Licenses", "CryptoFindings",
                            "ExperimentalModifiedFindings"):
                count = len(_list(result.get(section), optional=True))
                inventory.record(count)
                inventory.warn("unsupported", f"{ref}/{section}", count)
            rows = _list(result.get("Misconfigurations"), optional=True)
            inventory.record(len(rows))
            if (result.get("Class") != "config" or not isinstance(result.get("Type"), str)
                    or result["Type"] not in _TRIVY_FRAMEWORKS):
                inventory.warn("unsupported", ref, max(1, len(rows)))
                continue
            framework = result["Type"]
            # PASS/EXCEPTION may be absent from the detailed array. Summaries
            # are scanner declarations, tracked separately from candidates.
            statuses = Counter(
                row.get("Status") for row in rows if isinstance(row, dict)
                and isinstance(row.get("Status"), str)
            )
            summary = result.get("MisconfSummary")
            if summary is not None:
                summary = _object(summary)
                passed = _count(summary.get("Successes", 0))
                failed = _count(summary.get("Failures", 0))
                skipped = _count(summary.get("Exceptions", statuses["EXCEPTION"]))
                if passed < statuses["PASS"] or failed != statuses["FAIL"] or skipped < statuses["EXCEPTION"]:
                    inventory.warn("malformed", f"{ref}/MisconfSummary")
                passed = max(passed, statuses["PASS"])
                failed = max(failed, statuses["FAIL"])
                skipped = max(skipped, statuses["EXCEPTION"])
            else:
                passed, failed, skipped = statuses["PASS"], statuses["FAIL"], statuses["EXCEPTION"]
            _reported_counts(inventory, passed=passed, failed=failed, skipped=skipped, errors=0, ref=ref)
            target = opaque_text(result.get("Target"))
            path = _under_root(target, root) if target.startswith("/") else relative_path(target)
            asset = scope.source_asset(path) if path is not None else None
            if asset is None:
                inventory.warn("out_of_scope", ref, max(1, len(rows)))
                continue
        except ScanLimitError:
            raise
        except DetectorInputError:
            inventory.warn("malformed", ref)
            continue

        for j, row in enumerate(rows):
            row_ref = f"{ref}/Misconfigurations/{j}"
            try:
                row = _object(row)
                status = row.get("Status")
                if status in ("PASS", "EXCEPTION"):
                    continue
                if status != "FAIL":
                    raise DetectorInputError("invalid Trivy misconfiguration status")
                cause = _object(row.get("CauseMetadata"), optional=True)
                # Multiple occurrences can refer to other files/rendered input.
                if _list(cause.get("Occurrences"), optional=True):
                    inventory.warn("unsupported", row_ref)
                    continue
                native_rule = _optional_text(row.get("ID"))
                alternate_rule = _optional_text(row.get("AVDID"))
                if not native_rule and not alternate_rule:
                    raise DetectorInputError("missing IaC rule ID")
                resource = _optional_text(cause.get("Resource"))
                location = _line_range(cause.get("StartLine"), cause.get("EndLine"))
                if not resource and location is None:
                    raise DetectorInputError("missing IaC location")
                candidate = _candidate(
                    detector="trivy-config", scope=scope, key=key, asset=asset, path=path,
                    framework=framework, native_rule=native_rule, alternate_rule=alternate_rule,
                    resource=resource, location=location,
                    severity=_severity(row.get("Severity"), _TRIVY_SEVERITY),
                    observed_at=observed_at, ref=row_ref,
                )
            except ScanLimitError:
                raise
            except DetectorInputError:
                inventory.warn("malformed", row_ref)
                continue
            inventory.add(candidate, 0)
    report = inventory.finish(
        detector="trivy-config", category="IAC", scope=scope, raw=raw,
        engine_version=engine_version, rules_version=rules_version, format_version="trivy-config-2",
        observed_at=observed_at, reported_engine=reported, source_hmac_key=key,
    )
    return replace(report, source_root_hmac_sha256=fingerprint(
        key, "iac-source-root/1", scope.scope_id, root,
    ))


def _checkov_path(row: dict, root: str) -> str | None:
    # Checkov file_path may use a slash-prefixed *relative* path. Never
    # blindly strip a slash: corroborate it with file_abs_path inside root.
    path = _under_root(row.get("file_abs_path"), root)
    if path is None:
        return None
    display_path = opaque_text(row.get("file_path"))
    if display_path not in (path, "./" + path, "/" + path, root + "/" + path):
        raise DetectorInputError("conflicting Checkov source location")
    return path


def import_checkov(
    raw: bytes, scope: ArtifactScope, key: bytes, *, source_root: str,
    engine_version: str, rules_version: str, observed_at: str,
) -> DetectorReport:
    """Import single or multiple Checkov framework reports (source format)."""
    inventory, root = _inventory(scope, key, source_root)
    engine_version, rules_version = _identifier(engine_version), _identifier(rules_version)
    observed_at = _timestamp(observed_at)
    data = _decode_json(raw)
    reports = [data] if isinstance(data, dict) else _list(data, maximum=_MAX_FRAMEWORK_REPORTS)
    if not reports:
        raise DetectorInputError("missing Checkov framework reports")
    versions: set[str] = set()
    for i, report in enumerate(reports):
        ref = "" if isinstance(data, dict) else f"/{i}"
        if not isinstance(report, dict) or not {"check_type", "results", "summary"} <= report.keys():
            raise DetectorInputError("unsupported Checkov JSON document")
        try:
            framework = report["check_type"]
            results, summary = _object(report["results"]), _object(report["summary"])
            failed_rows = _list(results.get("failed_checks"))
            # Quiet output omits other arrays but includes their summary counts.
            arrays = {"failed": failed_rows}
            for label, field in (("passed", "passed_checks"), ("skipped", "skipped_checks"),
                                 ("parsing_errors", "parsing_errors")):
                if field in results:
                    arrays[label] = _list(results[field])
            inventory.record(sum(len(rows) for rows in arrays.values()))
            if not isinstance(framework, str) or framework not in _CHECKOV_FRAMEWORKS:
                inventory.warn("unsupported", ref or "/", max(1, len(failed_rows)))
                continue
            counts = {label: _count(summary.get(label)) for label in
                      ("passed", "failed", "skipped", "parsing_errors")}
            for label, rows in arrays.items():
                if counts[label] != len(rows):
                    inventory.warn("malformed", ref + "/summary/" + label)
                    counts[label] = max(counts[label], len(rows))
            _reported_counts(inventory, passed=counts["passed"], failed=counts["failed"],
                             skipped=counts["skipped"], errors=counts["parsing_errors"],
                             ref=ref + "/summary")
            if summary.get("checkov_version") is not None:
                version = _iac_version(summary["checkov_version"], engine_version, inventory,
                                            ref + "/summary/checkov_version")
                if version is not None:
                    versions.add(version)
        except ScanLimitError:
            raise
        except DetectorInputError:
            inventory.warn("malformed", ref or "/")
            continue

        for j, row in enumerate(failed_rows):
            row_ref = f"{ref}/results/failed_checks/{j}"
            try:
                row = _object(row)
                if _object(row.get("check_result")).get("result") != "FAILED":
                    raise DetectorInputError("inconsistent Checkov failure result")
                if row.get("caller_file_path") not in (None, ""):
                    inventory.warn("unsupported", row_ref)
                    continue
                path = _checkov_path(row, root)
                asset = scope.source_asset(path) if path is not None else None
                if asset is None:
                    inventory.warn("out_of_scope", row_ref)
                    continue
                definition = row.get("definition_context_file_path")
                if definition not in (None, "", path, "/" + path, root + "/" + path):
                    inventory.warn("unsupported", row_ref)
                    continue
                native_rule = opaque_text(row.get("check_id"))
                resource = _optional_text(row.get("resource"))
                line_range = row.get("file_line_range")
                if line_range is None:
                    location = None
                else:
                    line_range = _list(line_range, maximum=2)
                    if len(line_range) != 2:
                        raise DetectorInputError("invalid Checkov line range")
                    location = _line_range(*line_range)
                if not resource and location is None:
                    raise DetectorInputError("missing IaC location")
                candidate = _candidate(
                    detector="checkov", scope=scope, key=key, asset=asset, path=path,
                    framework=framework, native_rule=native_rule, alternate_rule="",
                    resource=resource, location=location,
                    severity=_severity(row.get("severity"), _TRIVY_SEVERITY),
                    observed_at=observed_at, ref=row_ref,
                )
            except ScanLimitError:
                raise
            except DetectorInputError:
                inventory.warn("malformed", row_ref)
                continue
            inventory.add(candidate, 0)
    if len(versions) > 1:
        inventory.warn("version_mismatch", "/")
    report = inventory.finish(
        detector="checkov", category="IAC", scope=scope, raw=raw,
        engine_version=engine_version, rules_version=rules_version, format_version="checkov-json",
        observed_at=observed_at, reported_engine=next(iter(versions)) if len(versions) == 1 else None,
        source_hmac_key=key,
    )
    return replace(report, source_root_hmac_sha256=fingerprint(
        key, "iac-source-root/1", scope.scope_id, root,
    ))
