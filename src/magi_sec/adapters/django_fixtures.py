"""Bounded trusted-process adapter for the optional fixed Django/DRF corpus."""

from __future__ import annotations

import importlib.metadata
import os
from pathlib import Path
import re
import sys

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError, decode_object
from magi_sec.domain.models import EvidenceDirection

from .django_fixture_worker import WORKER_SCHEMA
from .fixture_corpus import DJANGO_CORPUS
from .local_fixtures import Control, FixtureResult, ProbeObservation, summarize_observations
from .process import bounded_process

WORKER_TIMEOUT = 60
# Fixed code, fixed installed module roots, no caller-provided argv/URLs/settings.
_BOOTSTRAP = (
    "import sys; sys.path[:0] = sys.argv[1:]; "
    "from magi_sec.adapters.django_fixture_worker import main; raise SystemExit(main())"
)
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+-]{0,32})")


def _dependency_roots() -> list[str]:
    roots = [str(Path(__file__).resolve().parents[2])]
    for distribution in ("Django", "djangorestframework", "asgiref", "sqlparse"):
        try:
            dist = importlib.metadata.distribution(distribution)
        except importlib.metadata.PackageNotFoundError:
            raise DetectorInputError("Django fixture dependencies unavailable; install magi-sec[django-lab]") from None
        root = str(Path(dist.locate_file("")).resolve())
        if root not in roots:
            roots.append(root)
    return roots


def runtime_valid(runtime: object) -> bool:
    return (
        isinstance(runtime, dict) and set(runtime) == {"django", "drf", "python", "sqlite"}
        and all(isinstance(version, str) and _VERSION.fullmatch(version) for version in runtime.values())
        and runtime["django"].startswith("5.2.") and runtime["drf"].startswith("3.16.")
    )


def _decode_worker(raw: bytes) -> tuple[dict[str, FixtureResult], dict[str, str]]:
    try:
        data = decode_object(raw)
    except ReviewInputError:
        raise DetectorInputError("invalid Django fixture worker output") from None
    if (
        set(data) != {"schema_version", "runtime", "results"}
        or data["schema_version"] != WORKER_SCHEMA or not runtime_valid(data["runtime"])
        or not isinstance(data["results"], list) or len(data["results"]) != len(DJANGO_CORPUS.cases)
    ):
        raise DetectorInputError("invalid or unsupported Django fixture worker output")
    results = {}
    for case, entry in zip(DJANGO_CORPUS.cases, data["results"], strict=True):
        if (not isinstance(entry, dict) or set(entry) != {"case_id", "observations"}
                or entry["case_id"] != case.case_id or not isinstance(entry["observations"], list)
                or len(entry["observations"]) != 2):
            raise DetectorInputError("invalid Django fixture observation inventory")
        observations = []
        mapping = ({"no-store-present": EvidenceDirection.REFUTES, "no-store-absent": EvidenceDirection.SUPPORTS}
                   if case.control is Control.CACHE else
                   {"permitted-with-marker": EvidenceDirection.SUPPORTS, "denied-without-marker": EvidenceDirection.REFUTES})
        for observed in entry["observations"]:
            if (not isinstance(observed, dict) or set(observed) != {"baseline_ok", "boundary"}
                    or type(observed["baseline_ok"]) is not bool or not isinstance(observed["boundary"], str)
                    or observed["boundary"] not in (*mapping, "unexpected-response", "probe-error")):
                raise DetectorInputError("invalid Django fixture observation")
            baseline = observed["baseline_ok"]
            boundary = observed["boundary"]
            observations.append(ProbeObservation(baseline, boundary, mapping.get(boundary) if baseline else None))
        results[case.case_id] = summarize_observations(tuple(observations))
    return results, data["runtime"]


def run_django_corpus() -> tuple[dict[str, FixtureResult], dict[str, str]]:
    """Execute only the fixed installed lab, in a fresh Python process.

    No credentials, Django settings or arbitrary target are inherited. This
    is isolation of trusted framework fixture code, not a hostile-code OS
    sandbox. The Django test client makes no real network requests.
    """
    if sys.platform != "linux":
        raise DetectorInputError("Django fixture worker currently requires Linux")
    roots = _dependency_roots()
    result = bounded_process(
        [sys.executable, "-I", "-B", "-c", _BOOTSTRAP, *roots],
        stdin=b"", env={"PATH": os.defpath, "LANG": "C.UTF-8"}, timeout=WORKER_TIMEOUT,
    )
    if result.returncode != 0 or result.error:
        raise DetectorInputError("Django fixture worker unavailable, failed, or timed out")
    return _decode_worker(result.stdout)
