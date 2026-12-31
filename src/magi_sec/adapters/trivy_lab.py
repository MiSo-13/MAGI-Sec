"""Pinned Trivy SCA acceptance gate over built-in CycloneDX fixtures only."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.review import ReviewInputError

from .artifact_scope import parse_artifact_scope
from .assessment_workspace import PLAN_SCHEMA, prepare_assessment
from .document_io import open_regular_document, require_directory, write_new_document
from .process import bounded_process
from .sandbox import native_executable
from .scanner_import import _decode, import_trivy

LAB_VERSION = "magi-trivy-sbom-fixtures/1"
ENGINE_VERSION = "0.77.0"
ENGINE_SHA256 = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"
SCOPE_ID = "magi-synthetic-trivy"
ADVISORY = "CVE-2024-35195"
MAX_DB_BYTES = 4 * 1024**3
MAX_META_BYTES = 16 * 1024
MAX_AGE = timedelta(days=7)
MAX_MATCHES = 100


@dataclass(frozen=True, slots=True)
class Fixture:
    case_id: str
    version: str
    expected_match: bool

    @property
    def filename(self) -> str:
        return self.case_id + ".cdx.json"

    @property
    def purl(self) -> str:
        return f"pkg:pypi/requests@{self.version}"


FIXTURES = (Fixture("affected", "2.31.0", True), Fixture("patched", "2.32.4", False))


def _encode(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode("ascii")


def _sbom(fixture: Fixture) -> bytes:
    app = "magi-synthetic-" + fixture.case_id
    return _encode({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": app,
                                    "version": "1.0", "bom-ref": app}},
        "components": [{"type": "library", "name": "requests", "version": fixture.version,
                        "purl": fixture.purl, "bom-ref": fixture.purl}],
        "dependencies": [{"ref": app, "dependsOn": [fixture.purl]},
                         {"ref": fixture.purl, "dependsOn": []}],
    })


def _scope() -> bytes:
    return _encode({"schema_version": "magi-artifact-scope/1", "scope_id": SCOPE_ID,
                    "authorization_ref": "built-in-synthetic-lab", "kind": "artifact",
                    "assets": [{"asset_id": f.case_id, "artifact_name": f.filename,
                                "artifact_type": "cyclonedx"} for f in FIXTURES]})


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise DetectorInputError("invalid Trivy database update timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is not None:
            return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        pass
    raise DetectorInputError("invalid Trivy database update timestamp")


def _metadata(raw: bytes, now: datetime) -> dict:
    data = _decode(raw)
    if type(data.get("Version")) is not int or data["Version"] != 2:
        raise DetectorInputError("Trivy vulnerability database schema must be 2")
    updated = _timestamp(data.get("UpdatedAt"))
    next_update = _timestamp(data.get("NextUpdate"))
    if not now - MAX_AGE <= updated <= now + timedelta(minutes=5) or next_update <= updated:
        raise DetectorInputError("Trivy vulnerability database is stale or has invalid update times")
    return {"updated_at": updated.isoformat(), "next_update": next_update.isoformat(),
            "metadata_sha256": hashlib.sha256(raw).hexdigest(), "schema_version": 2}


def _copy_regular(source: Path, destination: Path, maximum: int) -> str:
    """Copy only a bounded, stable regular file; hash exactly the copied bytes."""
    digest = hashlib.sha256()
    with open_regular_document(source) as stream:
        before = os.fstat(stream.fileno())
        if not 1 <= before.st_size <= maximum:
            raise DetectorInputError("Trivy input file size outside lab bounds")
        size = 0
        with destination.open("xb") as output:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(block)
                if size > maximum:
                    raise DetectorInputError("Trivy input file size outside lab bounds")
                digest.update(block)
                output.write(block)
        after = os.fstat(stream.fileno())
        if (size != before.st_size or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
            raise DetectorInputError("Trivy input changed while being copied")
    return digest.hexdigest()


def _database(cache_dir: Path, private_cache: Path, now: datetime) -> dict:
    """The caller supplies a trusted snapshot; never download or update it."""
    try:
        require_directory(cache_dir)
        require_directory(cache_dir / "db")
        target = private_cache / "db"
        target.mkdir(mode=0o700, parents=True)
        metadata_path = cache_dir / "db" / "metadata.json"
        _copy_regular(metadata_path, target / "metadata.json", MAX_META_BYTES)
        metadata = _metadata((target / "metadata.json").read_bytes(), now)
        digest = _copy_regular(cache_dir / "db" / "trivy.db", target / "trivy.db", MAX_DB_BYTES)
        # Detect a concurrent refresh (operator must supply a quiescent cache).
        with open_regular_document(metadata_path) as stream:
            if hashlib.sha256(stream.read(MAX_META_BYTES + 1)).hexdigest() != metadata["metadata_sha256"]:
                raise DetectorInputError("Trivy database metadata changed during snapshot")
    except (OSError, ReviewInputError):
        raise DetectorInputError("Trivy database snapshot unavailable; provide a trusted local cache") from None
    return {**metadata, "sha256": digest, "publisher_verified": False}


def _binary(executable: str | None, root: Path) -> str:
    source = native_executable("trivy", executable)
    if source is None:
        raise DetectorInputError("Trivy executable unavailable; install the pinned official Linux amd64 binary")
    path = root / "trivy"
    if _copy_regular(source, path, 256 * 1024**2) != ENGINE_SHA256:
        raise DetectorInputError("unsupported Trivy binary; use the pinned official Linux amd64 release")
    path.chmod(0o500)
    return str(path)


def _verify_scan(raw: bytes, fixture: Fixture) -> list[str]:
    """Require explicit package coverage, correct artifact and advisory label."""
    data = _decode(raw)
    if (type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2
            or data.get("Trivy") != {"Version": ENGINE_VERSION}
            or data.get("ArtifactName") != fixture.filename or data.get("ArtifactType") != "cyclonedx"
            or not isinstance(data.get("Results"), list) or len(data["Results"]) != 1):
        raise DetectorInputError("Trivy fixture output schema, engine or artifact invalid")
    result = data["Results"][0]
    if (not isinstance(result, dict) or result.get("Target") != "Python"
            or result.get("Class") != "lang-pkgs" or result.get("Type") != "python-pkg"
            or not isinstance(result.get("Packages"), list) or len(result["Packages"]) != 1
            or any(result.get(k) not in (None, []) for k in ("Secrets", "Misconfigurations", "Licenses"))):
        raise DetectorInputError("Trivy fixture package coverage invalid")
    package = result["Packages"][0]
    if (not isinstance(package, dict) or package.get("Name") != "requests"
            or package.get("Version") != fixture.version or package.get("ID") != "requests@" + fixture.version
            or not isinstance(package.get("Identifier"), dict)
            or package["Identifier"].get("PURL") != fixture.purl):
        raise DetectorInputError("Trivy fixture package identity invalid")
    rows = result.get("Vulnerabilities")
    rows = [] if rows is None else rows
    if not isinstance(rows, list) or len(rows) > MAX_MATCHES:
        raise DetectorInputError("Trivy fixture vulnerability inventory invalid")
    ids = set()
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("VulnerabilityID"), str)
                or row["VulnerabilityID"] in ids or row.get("PkgName") != "requests"
                or row.get("InstalledVersion") != fixture.version or row.get("PkgID") != package["ID"]
                or not isinstance(row.get("PkgIdentifier"), dict)
                or row["PkgIdentifier"].get("PURL") != fixture.purl):
            raise DetectorInputError("Trivy fixture vulnerability identity invalid")
        ids.add(row["VulnerabilityID"])
    if (ADVISORY in ids) != fixture.expected_match:
        raise DetectorInputError("Trivy fixture advisory result differs from expected label")
    return sorted(ids)


def run_trivy_lab(destination: Path, key: bytes, round_id: str, *,
                  executable: str | None = None, cache_dir: Path | None = None) -> dict:
    safe_label(round_id)
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise DetectorInputError("Trivy fixture lab currently requires Linux amd64")
    if cache_dir is None:
        raise DetectorInputError("Trivy fixture lab requires --trivy-cache-dir")
    if os.path.lexists(destination):
        raise DetectorInputError("scanner lab destination already exists")
    require_directory(destination.parent)
    with tempfile.TemporaryDirectory(prefix="magi-trivy-") as directory:
        root = Path(directory)
        for name in ("home", "tmp"):
            (root / name).mkdir(mode=0o700)
        binary = _binary(executable, root)
        cache = root / "cache"
        snapshot = _database(cache_dir, cache, datetime.now(UTC))
        env = {"PATH": os.defpath, "HOME": str(root / "home"), "LANG": "C.UTF-8",
               "XDG_CONFIG_HOME": str(root / "home/config"), "XDG_CACHE_HOME": str(root / "home/cache"),
               "TMPDIR": str(root / "tmp")}
        scope = _scope()
        write_new_document(root / "scope.json", scope)
        observed_at = datetime.now(UTC).isoformat()
        cases, sources = [], []
        for fixture in FIXTURES:
            sbom = _sbom(fixture)
            write_new_document(root / fixture.filename, sbom)
            scan = bounded_process(
                [binary, "sbom", "--cache-dir", str(cache), "--skip-db-update", "--skip-java-db-update",
                 "--offline-scan", "--skip-version-check", "--disable-telemetry", "--skip-vex-repo-update",
                 "--scanners", "vuln", "--list-all-pkgs", "--format", "json", "--quiet", "--timeout", "30s",
                 "--exit-code", "0", "--", fixture.filename],
                stdin=b"", env=env, cwd=root, timeout=40,
            )
            if scan.error or scan.returncode != 0:
                raise DetectorInputError("Trivy fixture execution failed, timed out or exceeded output limit")
            ids = _verify_scan(scan.stdout, fixture)
            report = import_trivy(scan.stdout, parse_artifact_scope(scope, "artifact"), key,
                                  engine_version=ENGINE_VERSION, rules_version=snapshot["sha256"],
                                  observed_at=observed_at)
            if (report.has_warnings or len(report.candidates) != len(ids)
                    or report.counts["accepted_matches"] != len(ids)
                    or sorted(c.rule_id for c in report.candidates) != ids):
                raise DetectorInputError("Trivy fixture report normalization failed")
            raw_name = fixture.case_id + ".raw.json"
            write_new_document(root / raw_name, scan.stdout)
            sources.append({"source_id": fixture.case_id, "tool": "trivy", "input": raw_name,
                            "scope": "scope.json", "engine_version": ENGINE_VERSION,
                            "rules_version": snapshot["sha256"], "observed_at": observed_at})
            cases.append({"case_id": fixture.case_id, "package": "requests", "version": fixture.version,
                          "sbom_sha256": hashlib.sha256(sbom).hexdigest(), "expected_match": fixture.expected_match,
                          "observed_match": ADVISORY in ids, "candidate_count": len(ids)})
        write_new_document(root / "plan.json", _encode({
            "schema_version": PLAN_SCHEMA, "assessment_id": "trivy-lab", "round_id": round_id,
            "max_candidates": sum(c["candidate_count"] for c in cases), "sources": sources,
        }))
        manifest = prepare_assessment(root / "plan.json", destination, key)
    return {"schema_version": "magi-scanner-lab-report/1", "corpus_version": LAB_VERSION,
            "tool": "trivy", "engine_version": ENGINE_VERSION, "engine_sha256": ENGINE_SHA256,
            "database": snapshot, "scope_id": SCOPE_ID, "observed_at": observed_at,
            "advisory": ADVISORY, "acceptance_scope": "fixed_synthetic_sbom_only",
            "network_isolation": "not_attested", "production_coverage": "NOT_ATTESTED",
            "fixture_counts": {"tested": len(cases), "matched": 1, "nonmatched": 1},
            "cases": cases, "assessment_manifest": manifest}
