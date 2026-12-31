"""Actual Semgrep CE acceptance check on a fixed, synthetic source corpus.

This adapter is intentionally not an arbitrary source scanner. Only the installed
fixture definitions are written into a temporary private workspace. The trusted
Semgrep CLI is never given a user source path, URL, rule or extra flag.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from magi_sec.application.detector_identity import DetectorInputError, safe_label

from .artifact_scope import parse_artifact_scope
from .assessment_workspace import PLAN_SCHEMA, prepare_assessment
from .document_io import require_directory, write_new_document
from .process import bounded_process
from .scanner_import import _decode, import_semgrep

LAB_VERSION = "magi-semgrep-fixtures/1"
ENGINE_VERSION = "1.190.0"
SCOPE_ID = "magi-synthetic-semgrep"
SCAN_TIMEOUT = 30
VERSION_TIMEOUT = 10


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    language: str
    pattern: str
    cwe: str
    message: str


RULES = (
    Rule("magi-shell-enabled", "python", "subprocess.run(..., shell=True, ...)",
         "CWE-78", "Review shell-enabled subprocess use and input provenance."),
    Rule("magi-unsafe-yaml-loader", "python", "yaml.load(..., Loader=yaml.UnsafeLoader, ...)",
         "CWE-502", "Review explicit unsafe YAML deserialization."),
    Rule("magi-java-md5-digest", "java", 'MessageDigest.getInstance("MD5")',
         "CWE-328", "Review MD5 use in a security-sensitive context."),
)


@dataclass(frozen=True, slots=True)
class Fixture:
    case_id: str
    path: str
    rule_id: str
    content: bytes
    expected_match: bool


# These snippets are parsed, never imported, compiled or executed. A match
# indicates the selected syntax is present, not that a real vulnerability exists.
FIXTURES = (
    Fixture("sg-01", "fixtures/shell_enabled.py", RULES[0].rule_id,
            b'import subprocess\nsubprocess.run("echo synthetic", shell=True)\n', True),
    Fixture("sg-02", "fixtures/shell_disabled.py", RULES[0].rule_id,
            b'import subprocess\nsubprocess.run(["echo", "synthetic"], shell=False)\n', False),
    Fixture("sg-03", "fixtures/yaml_unsafe.py", RULES[1].rule_id,
            b'import yaml\nvalue = yaml.load("synthetic: true", Loader=yaml.UnsafeLoader)\n', True),
    Fixture("sg-04", "fixtures/yaml_safe.py", RULES[1].rule_id,
            b'import yaml\nvalue = yaml.safe_load("synthetic: true")\n', False),
    Fixture("sg-05", "fixtures/WeakDigest.java", RULES[2].rule_id,
            b'import java.security.MessageDigest;\nclass WeakDigest {\n'
            b'  void example() throws Exception { MessageDigest.getInstance("MD5"); }\n}\n', True),
    Fixture("sg-06", "fixtures/StrongDigest.java", RULES[2].rule_id,
            b'import java.security.MessageDigest;\nclass StrongDigest {\n'
            b'  void example() throws Exception { MessageDigest.getInstance("SHA-256"); }\n}\n', False),
)


def _encode(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rules_bytes() -> bytes:
    return _encode({"rules": [{
        "id": rule.rule_id, "languages": [rule.language], "severity": "WARNING",
        "message": rule.message, "pattern": rule.pattern,
        "metadata": {"category": "security", "cwe": [rule.cwe]},
    } for rule in RULES]})


def _scope_bytes() -> bytes:
    return _encode({
        "schema_version": "magi-artifact-scope/1", "scope_id": SCOPE_ID,
        "authorization_ref": "built-in-synthetic-lab", "kind": "source",
        "assets": [{"asset_id": "synthetic-fixtures", "path_prefix": "fixtures"}],
    })


def _trusted_executable(executable: str | None) -> str:
    # A trusted operator-installed executable is a prerequisite. Resolving
    # it does not establish publisher authenticity or an OS sandbox.
    selected = executable if executable is not None else shutil.which("semgrep")
    if not selected:
        raise DetectorInputError("Semgrep executable unavailable; install the documented optional CLI")
    try:
        path = Path(selected).resolve()
    except (OSError, RuntimeError):
        raise DetectorInputError("Semgrep executable path unavailable") from None
    if not path.is_file() or not os.access(path, os.X_OK):
        raise DetectorInputError("Semgrep executable unavailable or not executable")
    return str(path)


def _private_env(root: Path) -> dict[str, str]:
    return {
        "PATH": os.defpath, "HOME": str(root / "home"), "LANG": "C.UTF-8",
        "XDG_CONFIG_HOME": str(root / "home" / "config"),
        "XDG_CACHE_HOME": str(root / "home" / "cache"),
        "TMPDIR": str(root / "tmp"), "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def _verify_scan(raw: bytes) -> list[dict]:
    """Reject absent coverage, duplicates, wrong versions, and unexpected hits.

    Negative cases count only if the engine explicitly lists their files as
    scanned. An empty/missing result is not automatically a successful test.
    """
    data = _decode(raw)
    paths = data.get("paths")
    known_paths = {fixture.path for fixture in FIXTURES}
    if (
        data.get("version") != ENGINE_VERSION or data.get("errors") != []
        or data.get("skipped_rules", []) != []
        or not isinstance(paths, dict) or paths.get("skipped", []) != []
        or not isinstance(paths.get("scanned"), list)
        or any(not isinstance(p, str) for p in paths["scanned"])
        or len(paths["scanned"]) != len(known_paths) or set(paths["scanned"]) != known_paths
        or not isinstance(data.get("results"), list)
    ):
        raise DetectorInputError("Semgrep fixture coverage, version or scan diagnostics invalid")
    expected = Counter((f.path, f.rule_id) for f in FIXTURES if f.expected_match)
    observed: Counter[tuple[str, str]] = Counter()
    for result in data["results"]:
        if not isinstance(result, dict) or not isinstance(result.get("path"), str) or not isinstance(result.get("check_id"), str):
            raise DetectorInputError("invalid Semgrep fixture match record")
        observed[(result["path"], result["check_id"])] += 1
    if observed != expected:
        raise DetectorInputError("Semgrep fixture match inventory differs from expected labels")
    return [{
        "case_id": f.case_id, "rule_id": f.rule_id, "source_sha256": _sha(f.content),
        "expected_match": f.expected_match, "observed_match": bool(observed[(f.path, f.rule_id)]),
    } for f in FIXTURES]


def run_semgrep_lab(destination: Path, key: bytes, round_id: str, *, executable: str | None = None) -> dict:
    """Exercise the fixed scanner acceptance gate and prepare a normal MAGI bundle."""
    safe_label(round_id)
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if sys.platform != "linux":
        raise DetectorInputError("Semgrep fixture lab currently requires Linux")
    if os.path.lexists(destination):
        raise DetectorInputError("scanner lab destination already exists")
    require_directory(destination.parent)
    binary = _trusted_executable(executable)
    with tempfile.TemporaryDirectory(prefix="magi-semgrep-") as directory:
        root = Path(directory)
        for name in ("home", "tmp", "fixtures"):
            (root / name).mkdir(mode=0o700)
        env = _private_env(root)
        rules = _rules_bytes()
        scope = _scope_bytes()
        rules_digest = _sha(rules)
        write_new_document(root / "rules.json", rules)
        write_new_document(root / "scope.json", scope)
        for fixture in FIXTURES:
            write_new_document(root / fixture.path, fixture.content)

        version = bounded_process(
            [binary, "--version", "--disable-version-check"], stdin=b"", env=env,
            cwd=root, timeout=VERSION_TIMEOUT,
        )
        if version.error or version.returncode != 0 or version.stdout.strip() != ENGINE_VERSION.encode("ascii"):
            raise DetectorInputError("Semgrep version probe failed or unsupported; use the pinned CLI version")
        scan = bounded_process(
            [binary, "scan", "--config", "rules.json", "--json", "--quiet", "--strict",
             "--oss-only", "--metrics", "off", "--disable-version-check", "--no-git-ignore",
             "--disable-nosem", "--no-rewrite-rule-ids", "--jobs", "1",
             "--timeout", "5", "--max-target-bytes", "16384", "--",
             *(fixture.path for fixture in FIXTURES)],
            stdin=b"", env=env, cwd=root, timeout=SCAN_TIMEOUT,
        )
        if scan.error or scan.returncode != 0:
            raise DetectorInputError("Semgrep fixture execution failed, timed out or exceeded output limit")
        cases = _verify_scan(scan.stdout)
        observed_at = datetime.now(UTC).isoformat()
        report = import_semgrep(
            scan.stdout, parse_artifact_scope(scope, "source"), key,
            engine_version=ENGINE_VERSION, rules_version=rules_digest, observed_at=observed_at,
        )
        hits = sum(f.expected_match for f in FIXTURES)
        if report.has_warnings or len(report.candidates) != hits or report.counts["accepted_matches"] != hits:
            raise DetectorInputError("Semgrep fixture report normalization failed")

        # Reuse the regular sealed workflow rather than granting new evidence
        # authority. Temporary raw synthetic output is discarded after preparation.
        write_new_document(root / "scan.json", scan.stdout)
        write_new_document(root / "plan.json", _encode({
            "schema_version": PLAN_SCHEMA, "assessment_id": "semgrep-lab", "round_id": round_id,
            "max_candidates": hits, "sources": [{
                "source_id": "semgrep-fixtures", "tool": "semgrep", "input": "scan.json", "scope": "scope.json",
                "engine_version": ENGINE_VERSION, "rules_version": rules_digest, "observed_at": observed_at,
            }],
        }))
        manifest = prepare_assessment(root / "plan.json", destination, key)
    return {
        "schema_version": "magi-scanner-lab-report/1", "corpus_version": LAB_VERSION,
        "tool": "semgrep", "engine_version": ENGINE_VERSION, "rules_sha256": rules_digest,
        "scope_id": SCOPE_ID, "observed_at": observed_at,
        "acceptance_scope": "fixed_synthetic_source_only",
        "network_isolation": "not_attested", "production_coverage": "NOT_ATTESTED",
        "fixture_counts": {"tested": len(cases), "matched": hits, "nonmatched": len(cases) - hits},
        "cases": cases, "assessment_manifest": manifest,
    }
