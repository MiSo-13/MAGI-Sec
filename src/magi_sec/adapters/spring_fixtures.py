"""Pinned, in-process Spring Boot/Security fixture runner; no user application."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError, decode_object
from magi_sec.domain.models import EvidenceDirection

from .document_io import open_regular_document, read_document, require_directory, write_new_document
from .fixture_corpus import SPRING_CORPUS
from .local_fixtures import Control, FixtureResult, ProbeObservation, summarize_observations
from .process import bounded_process
from .sandbox import native_executable

WORKER_SCHEMA = "magi-spring-fixture-worker/1"
LOCK_SCHEMA = "magi-spring-dependency-lock/1"
COMPILE_TIMEOUT = 40
WORKER_TIMEOUT = 90
RESOURCES = Path(__file__).resolve().parent / "spring_lab"
MAX_JAR_BYTES = 32 * 1024 * 1024
MAX_CLASSPATH_BYTES = 96 * 1024 * 1024
JAVA_VERSION = re.compile(r"(?:17|18|19|2[0-5])(?:\.[0-9]+){0,3}(?:[+.-][A-Za-z0-9.+-]{1,40})?")
JAR_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}\.jar")
SHA256 = re.compile(r"[0-9a-f]{64}")


def _resources() -> tuple[bytes, bytes, dict]:
    """Packaged source and reviewed dependency lock, never supplied in a bundle."""
    try:
        worker = read_document(RESOURCES / "SpringFixtureWorker.java")
        lock_raw = read_document(RESOURCES / "dependencies.json")
        lock = decode_object(lock_raw)
    except (OSError, ReviewInputError):
        raise DetectorInputError("packaged Spring fixture resources unavailable") from None
    if (set(lock) != {"schema_version", "runtime", "jars"} or lock["schema_version"] != LOCK_SCHEMA
            or not isinstance(lock["runtime"], dict) or set(lock["runtime"]) != {"boot", "framework", "security"}
            or not all(isinstance(v, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v)
                       for v in lock["runtime"].values())
            or not isinstance(lock["jars"], dict) or not 1 <= len(lock["jars"]) <= 64
            or not all(JAR_NAME.fullmatch(k) and isinstance(v, str) and SHA256.fullmatch(v)
                       for k, v in lock["jars"].items())):
        raise DetectorInputError("invalid packaged Spring dependency lock")
    return worker, lock_raw, lock


def _binding(worker: bytes, lock_raw: bytes) -> dict[str, str]:
    return {"worker_sha256": hashlib.sha256(worker).hexdigest(),
            "dependency_lock_sha256": hashlib.sha256(lock_raw).hexdigest()}


def _worker_runtime_valid(runtime: object, lock: dict) -> bool:
    return (isinstance(runtime, dict) and set(runtime) == {"java", "boot", "framework", "security"}
            and isinstance(runtime["java"], str) and bool(JAVA_VERSION.fullmatch(runtime["java"]))
            and all(runtime[k] == v for k, v in lock["runtime"].items()))


def runtime_valid(runtime: object) -> bool:
    if not isinstance(runtime, dict) or set(runtime) != {
        "java", "boot", "framework", "security", "worker_sha256", "dependency_lock_sha256"
    }:
        return False
    worker, lock_raw, lock = _resources()
    binding = _binding(worker, lock_raw)
    return (all(runtime[k] == v for k, v in binding.items())
            and _worker_runtime_valid({k: v for k, v in runtime.items() if k not in binding}, lock))


def _decode_worker(raw: bytes, lock: dict) -> tuple[dict[str, FixtureResult], dict[str, str]]:
    try:
        data = decode_object(raw)
    except ReviewInputError:
        raise DetectorInputError("invalid Spring fixture worker output") from None
    if (set(data) != {"schema_version", "runtime", "results"} or data["schema_version"] != WORKER_SCHEMA
            or not _worker_runtime_valid(data["runtime"], lock)
            or not isinstance(data["results"], list) or len(data["results"]) != len(SPRING_CORPUS.cases)):
        raise DetectorInputError("invalid Spring fixture output or runtime")
    results = {}
    for case, item in zip(SPRING_CORPUS.cases, data["results"], strict=True):
        if (not isinstance(item, dict) or set(item) != {"case_id", "observations"}
                or item["case_id"] != case.case_id or not isinstance(item["observations"], list)
                or len(item["observations"]) != 2):
            raise DetectorInputError("invalid Spring fixture observation inventory")
        mapping = ({"no-store-present": EvidenceDirection.REFUTES, "no-store-absent": EvidenceDirection.SUPPORTS}
                   if case.control is Control.CACHE else
                   {"permitted-with-marker": EvidenceDirection.SUPPORTS, "denied-without-marker": EvidenceDirection.REFUTES})
        observations = []
        for observed in item["observations"]:
            if (not isinstance(observed, dict) or set(observed) != {"baseline_ok", "boundary"}
                    or type(observed["baseline_ok"]) is not bool or not isinstance(observed["boundary"], str)
                    or observed["boundary"] not in (*mapping, "unexpected-response", "probe-error")):
                raise DetectorInputError("invalid Spring fixture observation")
            baseline, boundary = observed["baseline_ok"], observed["boundary"]
            observations.append(ProbeObservation(baseline, boundary, mapping.get(boundary) if baseline else None))
        results[case.case_id] = summarize_observations(tuple(observations))
    return results, data["runtime"]


def _stage_libraries(source: Path, destination: Path, lock: dict) -> list[str]:
    """Verify and copy only exact locked JARs, never load user jars or wildcards."""
    try:
        require_directory(source)
        if {p.name for p in source.iterdir()} != set(lock["jars"]):
            raise DetectorInputError("Spring fixture library inventory differs from dependency lock")
        destination.mkdir(mode=0o700)
        total = 0
        for name, expected in sorted(lock["jars"].items()):
            with open_regular_document(source / name) as stream:
                raw = stream.read(MAX_JAR_BYTES + 1)
            total += len(raw)
            if not 1 <= len(raw) <= MAX_JAR_BYTES or total > MAX_CLASSPATH_BYTES:
                raise DetectorInputError("Spring fixture library size limit exceeded")
            if hashlib.sha256(raw).hexdigest() != expected:
                raise DetectorInputError("Spring fixture dependency digest mismatch")
            write_new_document(destination / name, raw)
    except (OSError, ReviewInputError):
        raise DetectorInputError("Spring fixture libraries unavailable; prepare the locked dependency directory") from None
    return ["lib/" + name for name in sorted(lock["jars"])]


def run_spring_corpus() -> tuple[dict[str, FixtureResult], dict[str, str]]:
    """Run the trusted packaged Java source with exact locked dependency copies.

    No Maven/build execution, network listener, user app or inherited Java
    options. Like the Django corpus, this is not a hostile-code OS sandbox.
    """
    if sys.platform != "linux":
        raise DetectorInputError("Spring fixture worker currently requires Linux")
    source = os.environ.get("MAGI_SPRING_LIB_DIR")
    if not source:
        raise DetectorInputError("Spring fixture requires MAGI_SPRING_LIB_DIR; see docs/spring-benchmark.md")
    java = native_executable("java")
    if java is None:
        raise DetectorInputError("Spring fixture requires a trusted Java 17–25 JDK with compiler module")
    worker, lock_raw, lock = _resources()
    with tempfile.TemporaryDirectory(prefix="magi-spring-") as directory:
        root = Path(directory)
        for name in ("home", "tmp", "classes"):
            (root / name).mkdir(mode=0o700)
        classpath = _stage_libraries(Path(source), root / "lib", lock)
        write_new_document(root / "SpringFixtureWorker.java", worker)
        common = [str(java), "-Duser.home=" + str(root / "home"), "-Djava.io.tmpdir=" + str(root / "tmp"),
                  "-Djava.net.useSystemProxies=false", "-Xmx384m"]
        env = {"PATH": os.defpath, "LANG": "C.UTF-8", "HOME": str(root / "home")}
        compiled = bounded_process(
            [*common, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-proc:none", "-encoding", "UTF-8",
             "-classpath", os.pathsep.join(classpath), "-d", "classes", "SpringFixtureWorker.java"],
            cwd=root, stdin=b"", env=env, timeout=COMPILE_TIMEOUT,
        )
        if compiled.returncode != 0 or compiled.error:
            raise DetectorInputError("Spring fixture compilation failed, timed out or exceeded output limit")
        result = bounded_process(
            [*common, "--class-path", os.pathsep.join(["classes", *classpath]), "SpringFixtureWorker"],
            cwd=root, stdin=b"", env=env, timeout=WORKER_TIMEOUT,
        )
        if result.returncode != 0 or result.error:
            raise DetectorInputError("Spring fixture worker failed, timed out or exceeded output limit")
        results, runtime = _decode_worker(result.stdout, lock)
    return results, {**runtime, **_binding(worker, lock_raw)}
