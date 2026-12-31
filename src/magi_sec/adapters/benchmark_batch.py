"""Opt-in hosted evaluation of the fixed, prevalidated synthetic corpus."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.domain.models import ParticipantRole

from .benchmark_workspace import PreparedBenchmark, build_benchmark_report, require_hosted_corpus
from .hosted_batch import BatchPlan, HostedBatch, plan_selection, preview_selection
from .local_cli import LocalCLIAdapter
from .fixture_corpus import LOCAL_CORPUS

DEFAULT_BENCHMARK_MAX_SESSIONS = len(LOCAL_CORPUS.cases) * len(ParticipantRole)


def plan_benchmark_batch(
    prepared: PreparedBenchmark, *, candidate_ids: Sequence[str] | None,
    all_candidates: bool, max_sessions: int, max_seconds: int, session_timeout: int,
) -> BatchPlan:
    return plan_selection(
        require_hosted_corpus(prepared), candidate_ids=candidate_ids, all_candidates=all_candidates,
        max_sessions=max_sessions, max_seconds=max_seconds, session_timeout=session_timeout,
    )


def preview_benchmark_batch(
    prepared: PreparedBenchmark, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
) -> dict:
    available = require_hosted_corpus(prepared)
    return {
        "schema_version": "magi-benchmark-execution-plan/1",
        "corpus_version": prepared.corpus.version,
        "scope_id": prepared.corpus.scope_id,
        "round_id": prepared.manifest["round_id"],
        "manifest_hmac_sha256": prepared.manifest["manifest_hmac_sha256"],
        **preview_selection(available, plan, configs),
        "valid_fixture_oracles": len(available),
        "metrics_scope": "all_oracle_valid_cases",
        "evaluation_scope": prepared.corpus.evaluation_scope,
        **({"runtime": prepared.manifest["runtime"]} if "runtime" in prepared.manifest else {}),
    }


def run_benchmark_batch(
    prepared: PreparedBenchmark, key: bytes, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    executables: Mapping[Client, str | None], *, allow_provider_transfer: bool,
) -> dict:
    # The checked PreparedBenchmark is produced by load_prepared_benchmark.
    # No trusted fixture evidence or expected label enters the shared runner.
    if allow_provider_transfer is not True:
        raise DetectorInputError("hosted benchmark requires explicit provider transfer consent")
    preview = preview_benchmark_batch(prepared, plan, configs)
    batch = HostedBatch(
        tuple(item.request for item in prepared.cases), plan, configs, executables,
        allow_provider_transfer=allow_provider_transfer, adapter_factory=LocalCLIAdapter,
    )
    report = build_benchmark_report(prepared, key, batch.review, review_mode="hosted_cli")
    report["execution"] = {**preview, **batch.summary()}
    return report
