"""Constrained, opt-in Nuclei acceptance lab for two synthetic loopback endpoints."""

from __future__ import annotations

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile

from magi_sec.application.detector_identity import DetectorInputError, safe_label

from .assessment_workspace import PLAN_SCHEMA, prepare_assessment
from .document_io import require_directory, write_new_document
from .nuclei_fixture_worker import (
    ENGINE_SHA256, ENGINE_VERSION, FIXTURE_PATH, FIXTURES, PROBE_TIMEOUT,
    TEMPLATE_ID, TEMPLATE_SHA256, WORKER_SCHEMA, WORKER_TIMEOUT,
)
from .nuclei_import import _decode, has_import_warnings, import_nuclei
from .nuclei_scope import Origin, parse_scope, target_identity
from .process import bounded_process
from .sandbox import native_executable

LAB_VERSION = "magi-nuclei-http-fixtures/1"
SCOPE_ID = "magi-synthetic-nuclei"


def _encode(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")


def _scope_bytes() -> bytes:
    return _encode({
        "schema_version": "magi-nuclei-scope/1", "scope_id": SCOPE_ID,
        "authorization_ref": "built-in-synthetic-lab",
        "assets": [{"asset_id": ident, "origin": f"http://127.0.0.1:{port}"} for ident, port, _ in FIXTURES],
    })


def _sandbox_argv(launcher: Path, binary: Path, python: Path, action: str, host_namespace: str) -> list[str]:
    if action not in ("probe", "scan"):
        raise DetectorInputError("unsupported Nuclei fixture action")
    here = Path(__file__).resolve().parent
    args = [
        str(launcher), "--unshare-user", "--disable-userns", "--unshare-pid",
        "--unshare-ipc", "--unshare-uts", "--unshare-net", "--die-with-parent",
        "--new-session", "--cap-drop", "ALL", "--clearenv", "--hostname", "magi-nuclei",
        "--proc", "/proc", "--dev", "/dev",
    ]
    # System Python and libraries only, no checkout, real home, resolver
    # configuration, host network, user Python packages or sockets.
    for path in ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ld.so.cache"):
        args.extend(["--ro-bind-try", path, path])
    args.extend([
        "--size", "33554432", "--tmpfs", "/tmp", "--size", "33554432", "--tmpfs", "/work",
        "--size", "33554432", "--tmpfs", "/home", "--dir", "/home/magi",
        "--dir", "/magi", "--dir", "/usr/bin",
        "--ro-bind", str(python), str(python),
        "--ro-bind", str(binary), "/magi/nuclei",
        "--ro-bind", str(here / "nuclei_fixture_worker.py"), "/magi/nuclei_fixture_worker.py",
        "--ro-bind", str(here / "process.py"), "/magi/process.py",
        "--setenv", "HOME", "/home/magi", "--setenv", "PATH", "/magi",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
        "--setenv", "XDG_CONFIG_HOME", "/home/magi/.config",
        "--setenv", "XDG_CACHE_HOME", "/home/magi/.cache",
        "--chdir", "/work", "--", str(python), "-I", "-B", "-S",
        "/magi/nuclei_fixture_worker.py", action, host_namespace,
    ])
    return args


def _check_binary(path: Path) -> None:
    # Restrict the compatibility gate to the exact reviewed official binary,
    # and bound the file size before hashing it. The worker rechecks the hash.
    if not 1 <= path.stat().st_size <= 256 * 1024 * 1024:
        raise DetectorInputError("unsupported Nuclei binary size")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ENGINE_SHA256:
            raise DetectorInputError("unsupported Nuclei binary; use the pinned official Linux amd64 release")


def _validate_worker(raw: bytes, key: bytes) -> tuple[bytes, list[dict]]:
    data = _decode(raw)
    served = [{"case_id": ident, "requests": 1} for ident, _, _ in FIXTURES]
    if (set(data) != {"schema_version", "network_isolated", "engine_version", "engine_sha256",
                      "template_sha256", "served", "jsonl"}
            or data["schema_version"] != WORKER_SCHEMA or data["network_isolated"] is not True
            or data["engine_version"] != ENGINE_VERSION or data["engine_sha256"] != ENGINE_SHA256
            or data["template_sha256"] != TEMPLATE_SHA256 or data["served"] != served
            or any(type(item["requests"]) is not int for item in data["served"])
            or not isinstance(data["jsonl"], str)):
        raise DetectorInputError("invalid Nuclei fixture worker result")
    try:
        jsonl = data["jsonl"].encode("utf-8")
    except UnicodeError:
        raise DetectorInputError("invalid Nuclei fixture output encoding") from None
    lines = jsonl.splitlines()
    if len(jsonl) > 64 * 1024 or len(lines) != 1:
        raise DetectorInputError("Nuclei fixture match inventory differs from expected label")
    row = _decode(lines[0])
    positive = next(port for _, port, expected in FIXTURES if expected)
    # Do not let the scanner supply a site, template, marker/weakness or
    # fabricated CVE to this fixed test. Existing importer checks identity too.
    if (row.get("type") != "http" or row.get("template-id") != TEMPLATE_ID
            or row.get("matcher-status", True) is not True
            or row.get("matcher-name") not in (None, "", "fixture-marker")
            or row.get("matched-at") != f"http://127.0.0.1:{positive}{FIXTURE_PATH}"
            or target_identity(row) != (Origin("http", "127.0.0.1", positive), FIXTURE_PATH, ())):
        raise DetectorInputError("unexpected Nuclei fixture match identity")
    report = import_nuclei(
        BytesIO(jsonl), parse_scope(_scope_bytes()), key,
        engine_version=ENGINE_VERSION, template_version=TEMPLATE_SHA256,
    )
    if (has_import_warnings(report) or len(report.candidates) != 1
            or report.counts["accepted_matches"] != 1):
        raise DetectorInputError("Nuclei fixture report normalization failed")
    hit = report.candidates[0]
    if (hit.asset_id != "positive" or hit.cve_ids or hit.cwe_ids
            or hit.reported_severities != ("info",)):
        raise DetectorInputError("unexpected Nuclei fixture classification")
    cases = [{"case_id": ident, "requests_served": 1, "expected_match": expected,
              "observed_match": ident == hit.asset_id} for ident, _, expected in FIXTURES]
    return jsonl, cases


def run_nuclei_lab(
    destination: Path, key: bytes, round_id: str, *,
    executable: str | None = None, allow_local_http: bool = False,
) -> dict:
    safe_label(round_id)
    if allow_local_http is not True:
        raise DetectorInputError("Nuclei fixture lab requires --allow-local-http")
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise DetectorInputError("Nuclei fixture lab currently requires Linux amd64")
    if os.path.lexists(destination):
        raise DetectorInputError("scanner lab destination already exists")
    require_directory(destination.parent)
    binary = native_executable("nuclei", executable)
    launcher = native_executable("bwrap")
    python = native_executable("python3", "/usr/bin/python3")
    if not binary or not launcher or not python:
        raise DetectorInputError("Nuclei fixture lab requires pinned Nuclei, Bubblewrap and system Python")
    _check_binary(binary)
    host_namespace = os.readlink("/proc/self/ns/net")
    if not re.fullmatch(r"net:\[[0-9]+\]", host_namespace):
        raise DetectorInputError("Nuclei network namespace identity unavailable")
    env = {"PATH": os.defpath, "LANG": "C.UTF-8"}
    probe = bounded_process(_sandbox_argv(launcher, binary, python, "probe", host_namespace),
                            stdin=b"", env=env, timeout=PROBE_TIMEOUT)
    if probe.error or probe.returncode != 0:
        raise DetectorInputError("Nuclei network isolation preflight denied or unavailable; no scan executed")
    try:
        probe_data = _decode(probe.stdout)
        if (set(probe_data) != {"schema_version", "network_isolated"}
                or probe_data["schema_version"] != WORKER_SCHEMA or probe_data["network_isolated"] is not True):
            raise DetectorInputError("invalid probe")
    except DetectorInputError:
        raise DetectorInputError("Nuclei network isolation preflight invalid; no scan executed") from None
    # A fresh namespace is independently checked again by the worker. No
    # fallback to shared networking or a host fixture server is provided.
    result = bounded_process(_sandbox_argv(launcher, binary, python, "scan", host_namespace),
                             stdin=b"", env=env, timeout=WORKER_TIMEOUT)
    if result.error or result.returncode != 0:
        raise DetectorInputError("Nuclei fixture worker failed or timed out; no usable assessment prepared")
    jsonl, cases = _validate_worker(result.stdout, key)
    with tempfile.TemporaryDirectory(prefix="magi-nuclei-lab-") as directory:
        root = Path(directory)
        write_new_document(root / "scan.jsonl", jsonl)
        write_new_document(root / "scope.json", _scope_bytes())
        write_new_document(root / "plan.json", _encode({
            "schema_version": PLAN_SCHEMA, "assessment_id": "nuclei-lab", "round_id": round_id,
            "max_candidates": 1, "sources": [{
                "source_id": "nuclei-fixtures", "tool": "nuclei", "input": "scan.jsonl", "scope": "scope.json",
                "engine_version": ENGINE_VERSION, "rules_version": TEMPLATE_SHA256,
            }],
        }))
        manifest = prepare_assessment(root / "plan.json", destination, key)
    return {
        "schema_version": "magi-scanner-lab-report/1", "corpus_version": LAB_VERSION,
        "tool": "nuclei", "engine_version": ENGINE_VERSION, "engine_sha256": ENGINE_SHA256,
        "rules_sha256": TEMPLATE_SHA256, "scope_id": SCOPE_ID,
        "acceptance_scope": "fixed_synthetic_loopback_only", "network_isolation": "loopback_namespace_checked",
        "production_coverage": "NOT_ATTESTED",
        "fixture_counts": {"tested": len(cases), "matched": 1, "nonmatched": 1},
        "cases": cases, "assessment_manifest": manifest,
    }
