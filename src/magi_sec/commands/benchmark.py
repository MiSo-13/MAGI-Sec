"""Fixed benchmark preparation, execution and evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from magi_sec.adapters.benchmark_workspace import (
    prepare_benchmark,
    evaluate_benchmark,
    load_prepared_benchmark,
    render_benchmark_markdown,
)
from magi_sec.adapters.benchmark_batch import (
    DEFAULT_BENCHMARK_MAX_SESSIONS,
    plan_benchmark_batch,
    preview_benchmark_batch,
    run_benchmark_batch,
)
from magi_sec.adapters.source_benchmark import (
    prepare_source_benchmark, evaluate_source_benchmark, render_source_benchmark_markdown,
)
from magi_sec.adapters.source_benchmark_corpus import CORPUS_NAMES
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.framework_guidance import FRAMEWORKS, framework_guidance
from magi_sec.application.review import ReviewInputError

from .common import (
    participant_configs,
    add_batch_options,
    add_binary_options,
    add_hosted_options,
    client_executables,
    evidence_key,
)


def _benchmark_prepare(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        manifest = prepare_benchmark(args.output_dir, key, args.round_id, corpus_name=args.corpus)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: benchmark output directory unavailable", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(manifest, ensure_ascii=True, indent=2) + "\n")
    return 0


def _benchmark_evaluate(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        report = evaluate_benchmark(args.run_dir, key)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: benchmark bundle missing or invalid", file=sys.stderr)
        return 2
    sys.stdout.write(render_benchmark_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 3 if report["has_warnings"] else 0


def _benchmark_run(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.allow_provider_transfer:
        print("magi-sec: hosted benchmark requires --allow-provider-transfer; "
              "inspect the synthetic requests and provider usage costs first", file=sys.stderr)
        return 2
    try:
        key = evidence_key()
        configs = participant_configs(args)
        prepared = load_prepared_benchmark(args.run_dir, key, require_valid=True)
        plan = plan_benchmark_batch(
            prepared, candidate_ids=args.candidate, all_candidates=args.all_candidates,
            max_sessions=args.max_sessions, max_seconds=args.max_seconds,
            session_timeout=args.timeout,
        )
        if args.dry_run:
            output = preview_benchmark_batch(prepared, plan, configs)
            sys.stdout.write(json.dumps(output, ensure_ascii=True, indent=2) + "\n")
            return 0
        print(f"magi-sec: hosted benchmark reviewing {len(plan.candidate_ids)} selected cases "
              f"({plan.planned_sessions} planned sessions; {plan.max_seconds}s batch budget)",
              file=sys.stderr)
        report = run_benchmark_batch(
            prepared, key, plan, configs,
            client_executables(args),
            allow_provider_transfer=args.allow_provider_transfer,
        )
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid benchmark bundle or participant configuration", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    sys.stdout.write(render_benchmark_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    if report["execution"]["stop_reason"] == "CANCELLED":
        return 130
    return 3 if report["has_warnings"] or report["execution"]["stop_reason"] != "NONE" else 0


def _source_benchmark_prepare(args: argparse.Namespace) -> int:
    try:
        report = prepare_source_benchmark(args.output, evidence_key(), args.corpus)
    except (OSError, ValueError):
        print("magi-sec: source benchmark preparation refused or output unavailable", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 0


def _source_benchmark_evaluate(args: argparse.Namespace) -> int:
    try:
        report = evaluate_source_benchmark(args.context, args.input, evidence_key(), framework_guidance(args.framework))
    except (OSError, ValueError):
        print("magi-sec: invalid source benchmark context or candidate document", file=sys.stderr)
        return 2
    sys.stdout.write(render_source_benchmark_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 3 if report["has_warnings"] else 0


def register_run(subparsers: argparse._SubParsersAction) -> None:
    benchmark_run = subparsers.add_parser("benchmark-run", help="Run bounded hosted reviews and score the fixed benchmark.")
    add_batch_options(benchmark_run, _benchmark_run, DEFAULT_BENCHMARK_MAX_SESSIONS)
    add_hosted_options(benchmark_run)
    add_binary_options(benchmark_run)


def register(subparsers: argparse._SubParsersAction) -> None:
    benchmark_prepare = subparsers.add_parser("benchmark-prepare", help="Prepare the fixed local security fixture corpus.")
    benchmark_prepare.add_argument("--output-dir", required=True, type=Path)
    benchmark_prepare.add_argument("--round-id", required=True)
    benchmark_prepare.add_argument("--corpus", choices=("local", "django", "spring"), default="local",
                                   help="Fixed fixture corpus (django requires django-lab; spring requires locked Java libraries).")
    benchmark_prepare.set_defaults(handler=_benchmark_prepare)
    benchmark_evaluate = subparsers.add_parser("benchmark-evaluate", help="Recheck local fixtures and score independent verdicts.")
    benchmark_evaluate.add_argument("--run-dir", required=True, type=Path)
    benchmark_evaluate.add_argument("--format", choices=("json", "markdown"), default="json")
    benchmark_evaluate.set_defaults(handler=_benchmark_evaluate)

    source_prepare = subparsers.add_parser("source-benchmark-prepare", help="Prepare a sealed fixed source discovery corpus.")
    source_prepare.add_argument("--corpus", choices=CORPUS_NAMES, default="all")
    source_prepare.add_argument("--output", type=Path, required=True)
    source_prepare.set_defaults(handler=_source_benchmark_prepare)
    source_evaluate = subparsers.add_parser("source-benchmark-evaluate", help="Score discovery proposals against the fixed source labels offline.")
    source_evaluate.add_argument("--context", type=Path, required=True)
    proposals = source_evaluate.add_mutually_exclusive_group(required=True)
    proposals.add_argument("--input", type=Path, help="Discovery candidate JSON file.")
    proposals.add_argument("--unavailable", action="store_true", help="Explicitly record that no discovery result was available.")
    source_evaluate.add_argument("--framework", choices=FRAMEWORKS, help="Declare the guidance used for this discovery result; not provider attestation.")
    source_evaluate.add_argument("--format", choices=("json", "markdown"), default="json")
    source_evaluate.set_defaults(handler=_source_benchmark_evaluate)
