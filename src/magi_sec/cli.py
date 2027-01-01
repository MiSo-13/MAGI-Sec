"""MAGI commands; hosted client execution requires explicit opt-in."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import time

from magi_sec.adapters.local_cli import LocalCLIAdapter
from magi_sec.adapters.assessment_workspace import (
    PLAN_SCHEMA, TOOLS, prepare_assessment, prepare_assessment_document, collect_assessment,
    load_prepared_assessment, render_assessment_markdown,
)
from magi_sec.adapters.assessment_compare import compare_assessments, render_comparison_markdown
from magi_sec.adapters.assessment_batch import (
    DEFAULT_MAX_SESSIONS, DEFAULT_MAX_SECONDS, plan_batch, preview_batch, run_batch,
)
from magi_sec.adapters.benchmark_workspace import (
    prepare_benchmark, evaluate_benchmark, load_prepared_benchmark, render_benchmark_markdown,
)
from magi_sec.adapters.benchmark_batch import (
    DEFAULT_BENCHMARK_MAX_SESSIONS, plan_benchmark_batch, preview_benchmark_batch, run_benchmark_batch,
)
from magi_sec.adapters.document_io import open_regular_document, read_document, write_new_document
from magi_sec.adapters.iac_import import import_checkov, import_trivy_config
from magi_sec.adapters.osv_advisory import (
    MAX_ADVISORY_BYTES, compare_advisories, render_advisory_request,
)
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.source_review_import import MAX_DISCOVERY_BYTES, import_source_review
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot, verify_source_snapshot
from magi_sec.adapters.source_context import (
    DEFAULT_SOURCE_BYTES, build_source_context, encode_context, load_source_context,
    parse_ast_grep_selection, parse_range_args, parse_selection, stage_graph_sources,
)
from magi_sec.adapters.source_review_context import bind_source_review
from magi_sec.adapters.source_review_plan import (
    DEFAULT_MAX_PROMPT_BYTES, DEFAULT_SURROUNDING_LINES, encode_source_review_plan,
    load_source_review_plan, prepare_source_review_plan, read_source_review_plan,
)
from magi_sec.adapters.source_discovery import (
    DISCOVERY_SCHEMA_JSON, discovery_prompt, normalize_discovery_response,
)
from magi_sec.adapters.semgrep_lab import run_semgrep_lab
from magi_sec.adapters.nuclei_lab import run_nuclei_lab
from magi_sec.adapters.trivy_lab import run_trivy_lab
from magi_sec.adapters.scanner_import import (
    MAX_JSON_BYTES, import_gitleaks, import_semgrep, import_trivy, normalize_nuclei,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import (
    export_detector_requests, render_detector_report, render_detector_request,
)
from magi_sec.adapters.nuclei_import import (
    MAX_FILE_BYTES, export_review_requests, has_import_warnings, import_nuclei,
    render_import_json, render_review_request,
)
from magi_sec.adapters.nuclei_scope import NucleiInputError, parse_fingerprint_key, parse_scope
from magi_sec.application.execution import Client, ParticipantConfig, run_independent_review
from magi_sec.application.report import render_execution_json, render_json
from magi_sec.application.review import (
    MAX_INPUT_BYTES,
    ReviewInputError,
    collect_review,
    parse_request,
)
from magi_sec.domain.models import AssessmentState, ParticipantRole
from magi_sec.skill_install import SKILL_NAME, SKILLS, SkillInstallError, install_skill



def _review(args: argparse.Namespace) -> int:
    try:
        request = parse_request(read_document(args.request))
    except (OSError, ReviewInputError):
        print("magi-sec: request is unreadable or invalid", file=sys.stderr)
        return 2

    responses: dict[ParticipantRole, bytes | AssessmentState] = {}
    for role, path in (
        (ParticipantRole.ANALYZER, args.analyzer),
        (ParticipantRole.VERIFIER, args.verifier),
        (ParticipantRole.AUDITOR, args.auditor),
    ):
        if path is None:
            continue
        try:
            responses[role] = read_document(path)
        except FileNotFoundError:
            responses[role] = AssessmentState.UNAVAILABLE
        except OSError:
            responses[role] = AssessmentState.FAILED
        except ReviewInputError:
            responses[role] = AssessmentState.INVALID

    decision = collect_review(request, responses)
    sys.stdout.write(render_json(decision))
    # Exit 0 means a report was emitted, not that the target is secure.
    return 0


def _install(args: argparse.Namespace) -> int:
    try:
        results = install_skill(args.checkout, args.project, args.client, args.skill)
    except (SkillInstallError, OSError):
        print(
            "magi-sec: skill installation failed (missing source, conflict, or "
            "filesystem error); existing files were not overwritten",
            file=sys.stderr,
        )
        return 2
    for destination, status in results:
        print(f"{status}: {destination}")
    return 0


def _participant_configs(args: argparse.Namespace) -> dict[ParticipantRole, ParticipantConfig]:
    configs = {}
    models = {Client.CODEX: args.codex_model, Client.CLAUDE: args.claude_model}
    for role, override in (
        (ParticipantRole.ANALYZER, args.analyzer),
        (ParticipantRole.VERIFIER, args.verifier),
        (ParticipantRole.AUDITOR, args.auditor),
    ):
        client = Client(override or args.client)
        configs[role] = ParticipantConfig(client, models[client])
    return configs


def _run(args: argparse.Namespace) -> int:
    if not args.allow_provider_transfer:
        print(
            "magi-sec: hosted execution requires --allow-provider-transfer; "
            "redact the request and review provider usage costs first",
            file=sys.stderr,
        )
        return 2
    try:
        request = parse_request(read_document(args.request))
        configs = _participant_configs(args)
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid request or participant configuration", file=sys.stderr)
        return 2

    executables = {Client.CODEX: args.codex_bin, Client.CLAUDE: args.claude_bin}
    adapters = {
        client: LocalCLIAdapter(
            client, executable=executables[client], timeout=args.timeout,
            allow_provider_transfer=True,
        )
        for client in {config.client for config in configs.values()}
    }
    report = run_independent_review(request, configs, adapters)
    sys.stdout.write(render_execution_json(report))
    return 130 if any(s.state is AssessmentState.CANCELLED for s in report.sessions) else 0


def _doctor(args: argparse.Namespace) -> int:
    clients = tuple(Client) if args.client == "both" else (Client(args.client),)
    executables = {Client.CODEX: args.codex_bin, Client.CLAUDE: args.claude_bin}
    results = {
        client.value: asdict(LocalCLIAdapter(client, executable=executables[client]).probe())
        for client in clients
    }
    print(json.dumps(results, indent=2))
    return 0 if all(result["ready"] for result in results.values()) else 2


def _nuclei_import(args: argparse.Namespace) -> int:
    selected = args.review_candidate is not None or args.requests_dir is not None
    if selected != (args.round_id is not None):
        print("magi-sec: review export requires a round ID", file=sys.stderr)
        return 2
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_scope(read_document(args.scope))
        with open_regular_document(args.input) as source:
            if os.fstat(source.fileno()).st_size > MAX_FILE_BYTES:
                raise NucleiInputError("JSONL import file size limit exceeded")
            report = import_nuclei(
                source, scope, key, engine_version=args.engine_version,
                template_version=args.template_version,
            )
        if args.review_candidate is not None:
            output = render_review_request(report, args.review_candidate, args.round_id)
        else:
            output = render_import_json(report)
            if args.requests_dir is not None:
                export_review_requests(report, args.requests_dir, args.round_id)
    except NucleiInputError as exc:
        # All NucleiInputError messages are fixed; never emit raw row contents.
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: input unreadable or output directory unavailable; no existing output overwritten",
              file=sys.stderr)
        return 2
    sys.stdout.write(output)
    if has_import_warnings(report):
        print("magi-sec: import has excluded or discarded data; inspect its counts and diagnostics",
              file=sys.stderr)
        return 3
    return 0


def _source_snapshot(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_artifact_scope(read_document(args.scope), "source")
        if os.path.lexists(args.output):
            raise DetectorInputError("source snapshot output already exists")
        snapshot = create_source_snapshot(args.project_root, args.file, scope, key)
        write_new_document(args.output, encode_snapshot(snapshot))
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: source snapshot input or output unavailable; no existing output overwritten",
              file=sys.stderr)
        return 2
    print(json.dumps(snapshot.summary(), indent=2))
    return 0


def _source_snapshot_verify(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_artifact_scope(read_document(args.scope), "source")
        snapshot = verify_source_snapshot(read_document(args.snapshot), args.project_root, scope, key)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: source snapshot verification input missing or unreadable", file=sys.stderr)
        return 2
    print(json.dumps({**snapshot.summary(), "current_bytes_match": True}, indent=2))
    return 0


def _source_graph_stage(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_artifact_scope(read_document(args.scope), "source")
        summary = stage_graph_sources(read_document(args.snapshot), args.project_root, scope, key,
                                      args.output_dir)
    except (OSError, ReviewInputError, DetectorInputError):
        print("magi-sec: graph staging refused; check scope, snapshot, current files and new directory",
              file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


def _source_context(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_artifact_scope(read_document(args.scope), "source")
        if os.path.lexists(args.output):
            raise DetectorInputError("context output already exists")
        if args.ast_grep_json is not None:
            ranges = parse_ast_grep_selection(read_document(args.ast_grep_json))
        elif args.selection is not None:
            ranges = parse_selection(read_document(args.selection))
        else:
            ranges = parse_range_args(args.range)
        context = build_source_context(read_document(args.snapshot), args.project_root, scope, key,
                                       ranges, max_bytes=args.max_bytes)
        write_new_document(args.output, encode_context(context))
    except (OSError, ReviewInputError, DetectorInputError):
        print("magi-sec: context creation refused; check snapshot, coordinates, budget and new output",
              file=sys.stderr)
        return 2
    print(json.dumps(context.summary(), indent=2))
    return 0


def _source_discover_run(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        context = load_source_context(read_document(args.context), key)
        config = ParticipantConfig(Client(args.client), args.model)
        prompt = discovery_prompt(context)
        summary = {**context.summary(), "client": config.client.value, "model": config.model,
                   "prompt_bytes": len(prompt), "planned_sessions": 1, "timeout_seconds": args.timeout,
                   "dry_run": args.dry_run}
        if args.dry_run:
            if args.approved_context is not None or args.output is not None:
                raise DetectorInputError("dry run does not accept approval or output")
            print(json.dumps(summary, indent=2))
            return 0
        if args.approved_context != context.context_hmac_sha256 or args.output is None:
            raise DetectorInputError("live discovery requires exact context seal approval and new output")
        if os.path.lexists(args.output) or not args.output.parent.is_dir():
            raise DetectorInputError("discovery output unavailable")
        adapter = LocalCLIAdapter(config.client, executable=(
            args.codex_bin if config.client is Client.CODEX else args.claude_bin
        ), timeout=args.timeout, deadline=time.monotonic() + args.timeout, allow_provider_transfer=True)
        result = adapter.run_structured(prompt, config, schema_json=DISCOVERY_SCHEMA_JSON)
        summary["execution_state"] = result.state.value
        if result.state is not AssessmentState.COMPLETED:
            print(json.dumps({**summary, "candidate_file_written": False}, indent=2))
            return 3
        try:
            if result.response is None:
                raise DetectorInputError("missing discovery response")
            normalized = normalize_discovery_response(result.response, context)
            raw = json.dumps(normalized, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
            if len(raw) > MAX_DISCOVERY_BYTES:
                raise DetectorInputError("discovery document exceeds limit")
        except DetectorInputError:
            print(json.dumps({**summary, "execution_state": "INVALID",
                              "candidate_file_written": False}, indent=2))
            return 3
        write_new_document(args.output, raw)
        print(json.dumps({**summary, "discovery_state": normalized["state"],
                          "candidate_count": len(normalized["candidates"]),
                          "candidate_file_written": True}, indent=2))
        return 0 if normalized["state"] == "COMPLETED" else 3
    except (OSError, ReviewInputError, DetectorInputError, ValueError):
        print("magi-sec: discovery refused or output unavailable; check context, approval and client options",
              file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("magi-sec: discovery interrupted", file=sys.stderr)
        return 130


def _scan_import(args: argparse.Namespace) -> int:
    selected = args.review_candidate is not None or args.requests_dir is not None
    if selected != (args.round_id is not None):
        print("magi-sec: review export requires a round ID", file=sys.stderr)
        return 2
    if (args.tool != "nuclei") != (args.observed_at is not None):
        print("magi-sec: --observed-at is required except for Nuclei",
              file=sys.stderr)
        return 2
    if (args.tool == "gitleaks") != (args.gitleaks_mode is not None):
        print("magi-sec: --gitleaks-mode is required only for Gitleaks", file=sys.stderr)
        return 2
    if (args.tool in ("trivy-config", "checkov")) != (args.source_root is not None):
        print("magi-sec: --source-root is required only for Trivy config/Checkov", file=sys.stderr)
        return 2
    if ((args.source_snapshot is None) != (args.snapshot_root is None)
            or (args.source_snapshot is not None and args.tool != "source-review")):
        print("magi-sec: --source-snapshot and --snapshot-root must be supplied together for source-review",
              file=sys.stderr)
        return 2
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope_bytes = read_document(args.scope)
        with open_regular_document(args.input) as source:
            limit = {"nuclei": MAX_FILE_BYTES, "source-review": MAX_DISCOVERY_BYTES}.get(args.tool, MAX_JSON_BYTES)
            if os.fstat(source.fileno()).st_size > limit:
                raise DetectorInputError("scanner input size limit exceeded")
            if args.tool == "nuclei":
                report = normalize_nuclei(import_nuclei(
                    source, parse_scope(scope_bytes), key, engine_version=args.engine_version,
                    template_version=args.rules_version,
                ))
            else:
                raw = source.read(limit + 1)
                kind = "artifact" if args.tool == "trivy" else "source"
                scope = parse_artifact_scope(scope_bytes, kind)
                options = {
                    "engine_version": args.engine_version, "rules_version": args.rules_version,
                    "observed_at": args.observed_at,
                }
                if args.tool == "source-review":
                    snapshot = None
                    if args.source_snapshot is not None:
                        snapshot = verify_source_snapshot(
                            read_document(args.source_snapshot), args.snapshot_root, scope, key,
                        )
                    report = import_source_review(raw, scope, key, snapshot=snapshot, **options)
                elif args.tool == "gitleaks":
                    report = import_gitleaks(raw, scope, key, scan_mode=args.gitleaks_mode, **options)
                elif args.tool in ("trivy-config", "checkov"):
                    importer = import_trivy_config if args.tool == "trivy-config" else import_checkov
                    report = importer(raw, scope, key, source_root=args.source_root, **options)
                else:
                    importer = import_semgrep if args.tool == "semgrep" else import_trivy
                    report = importer(raw, scope, key, **options)
        if args.review_candidate is not None:
            output = render_detector_request(report, args.review_candidate, args.round_id)
        else:
            output = render_detector_report(report)
            if args.requests_dir is not None:
                export_detector_requests(report, args.requests_dir, args.round_id)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: scan input unreadable or output directory unavailable; no existing output overwritten",
              file=sys.stderr)
        return 2
    sys.stdout.write(output)
    if report.has_warnings:
        print("magi-sec: detector import has warnings; inspect counts and diagnostics", file=sys.stderr)
        return 3
    return 0


def _advisory_check(args: argparse.Namespace) -> int:
    if (args.review_candidate is not None) != (args.round_id is not None):
        print("magi-sec: review export requires a candidate and round ID", file=sys.stderr)
        return 2
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        scope = parse_artifact_scope(read_document(args.scope), "artifact")
        with open_regular_document(args.input) as stream:
            report = import_trivy(
                stream.read(MAX_JSON_BYTES + 1), scope, key,
                engine_version=args.engine_version, rules_version=args.rules_version,
                observed_at=args.observed_at,
            )
        with open_regular_document(args.advisories) as stream:
            raw = stream.read(MAX_ADVISORY_BYTES + 1)
        comparison = compare_advisories(
            report, raw, retrieved_at=args.retrieved_at, evaluated_at=args.evaluated_at,
            max_age_days=args.max_age_days,
        )
        output = (
            render_advisory_request(report, comparison, args.review_candidate, args.round_id, key)
            if args.review_candidate is not None
            else json.dumps(comparison, ensure_ascii=True, indent=2) + "\n"
        )
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: advisory input unreadable or invalid", file=sys.stderr)
        return 2
    sys.stdout.write(output)
    if report.has_warnings or comparison["snapshot_stale"] or comparison["response_partial"]:
        print("magi-sec: incomplete or stale input; inspect advisory report", file=sys.stderr)
        return 3
    return 0


def _assessment_prepare(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        direct_fields = (
            "assessment_id", "round_id", "source_id", "max_candidates", "input", "scope",
            "engine_version", "rules_version", "observed_at", "gitleaks_mode", "source_root",
            "source_snapshot", "snapshot_root",
        )
        if args.plan is not None:
            if any(getattr(args, field) is not None for field in direct_fields):
                raise DetectorInputError("--plan cannot be combined with direct source options")
            manifest = prepare_assessment(args.plan, args.output_dir, key)
        else:
            required = ("assessment_id", "round_id", "input", "scope", "engine_version", "rules_version")
            missing = [f"--{field.replace('_', '-')}" for field in required if getattr(args, field) is None]
            if missing:
                raise DetectorInputError("direct preparation requires " + ", ".join(missing))
            source = {
                "source_id": args.source_id if args.source_id is not None else args.tool,
                "tool": args.tool,
                "input": args.input, "scope": args.scope,
                "engine_version": args.engine_version, "rules_version": args.rules_version,
            }
            for field in ("observed_at", "gitleaks_mode", "source_root", "source_snapshot", "snapshot_root"):
                if getattr(args, field) is not None:
                    source[field] = getattr(args, field)
            plan = {
                "schema_version": PLAN_SCHEMA,
                "assessment_id": args.assessment_id, "round_id": args.round_id,
                "sources": [source],
            }
            if args.max_candidates is not None:
                plan["max_candidates"] = args.max_candidates
            raw = json.dumps(plan, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
            manifest = prepare_assessment_document(raw, Path.cwd(), args.output_dir, key)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: invalid assessment plan or unavailable output directory", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(manifest, ensure_ascii=True, indent=2) + "\n")
    return 3 if manifest["has_warnings"] else 0


def _assessment_collect(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        report = collect_assessment(args.run_dir, key)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: prepared assessment missing or invalid", file=sys.stderr)
        return 2
    sys.stdout.write(render_assessment_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 3 if report["has_warnings"] else 0


def _assessment_compare(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        report = compare_assessments(args.baseline, args.current, key)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError):
        print("magi-sec: assessment comparison input missing or invalid", file=sys.stderr)
        return 2
    sys.stdout.write(render_comparison_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 3 if report["has_warnings"] else 0


def _prepare_source_review_plan(args: argparse.Namespace) -> int:
    try:
        if os.path.lexists(args.output):
            raise DetectorInputError("source review plan output already exists")
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        prepared = load_prepared_assessment(args.run_dir, key)
        source_plan = prepare_source_review_plan(
            prepared, args.source_id, key, raw_snapshot=read_document(args.snapshot),
            root=args.project_root, scope=parse_artifact_scope(read_document(args.scope), "source"),
            raw_proposals=read_document(args.proposals),
            candidate_ids=args.candidate, all_candidates=args.all_candidates,
            surrounding_lines=args.surrounding_lines, max_bytes=args.max_bytes,
            max_prompt_bytes=args.max_prompt_bytes,
        )
        write_new_document(args.output, encode_source_review_plan(source_plan))
        print(json.dumps(source_plan.summary(), ensure_ascii=True, indent=2))
        return 0
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid source review plan input or unavailable output", file=sys.stderr)
        return 2


def _assessment_run(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.allow_provider_transfer:
        print("magi-sec: hosted assessment requires --allow-provider-transfer; "
              "inspect the selected requests and provider usage costs first", file=sys.stderr)
        return 2
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        configs = _participant_configs(args)
        prepared = load_prepared_assessment(args.run_dir, key)
        source_plan = None
        if args.source_review_plan is not None:
            if any(value is not None for value in (args.source_context, args.source_location, args.approved_context)):
                raise DetectorInputError("source review plan and single source context are mutually exclusive")
            source_plan = load_source_review_plan(read_source_review_plan(args.source_review_plan), prepared, key)
        if ((source_plan is None and args.approved_context_plan is not None)
                or (args.dry_run and args.approved_context_plan is not None)):
            raise DetectorInputError("source review plan approval applies only to a live plan run")
        plan = plan_batch(
            prepared, candidate_ids=source_plan.candidate_ids if source_plan is not None else args.candidate,
            all_candidates=args.all_candidates,
            max_sessions=args.max_sessions, max_seconds=args.max_seconds,
            session_timeout=args.timeout,
        )
        if ((args.source_context is None) != (args.source_location is None)
                or (args.source_context is None and args.approved_context is not None)
                or (args.dry_run and args.approved_context is not None)):
            raise DetectorInputError("source context and target location must be supplied together; approve only a live run")
        source_review = None
        if args.source_context is not None:
            if args.all_candidates or len(args.candidate or ()) != 1:
                raise DetectorInputError("source context requires one explicit --candidate")
            target, = parse_range_args([args.source_location])
            source_review = bind_source_review(prepared, plan, key, read_document(args.source_context), target)
        if args.dry_run:
            output = preview_batch(prepared, plan, configs, source_review=source_review, source_plan=source_plan)
            sys.stdout.write(json.dumps(output, ensure_ascii=True, indent=2) + "\n")
            return 0
        print(f"magi-sec: reviewing {len(plan.candidate_ids)} selected candidates "
              f"({plan.planned_sessions} planned sessions; {plan.max_seconds}s batch budget)",
              file=sys.stderr)
        report = run_batch(
            prepared, key, plan, configs,
            {Client.CODEX: args.codex_bin, Client.CLAUDE: args.claude_bin},
            allow_provider_transfer=args.allow_provider_transfer,
            source_review=source_review, approved_context=args.approved_context,
            source_plan=source_plan, approved_context_plan=args.approved_context_plan,
        )
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid assessment bundle or participant configuration", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    sys.stdout.write(render_assessment_markdown(report) if args.format == "markdown"
                     else json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    if report["execution"]["stop_reason"] == "CANCELLED":
        return 130
    return 3 if report["has_warnings"] or report["execution"]["stop_reason"] != "NONE" else 0


def _scanner_lab(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        if args.tool != "trivy" and (args.trivy_bin is not None or args.trivy_cache_dir is not None):
            raise DetectorInputError("Trivy options apply only to the Trivy lab")
        if args.tool == "trivy":
            if args.semgrep_bin is not None or args.nuclei_bin is not None or args.allow_local_http:
                raise DetectorInputError("Semgrep and Nuclei options do not apply to the Trivy lab")
            report = run_trivy_lab(args.output_dir, key, args.round_id,
                                   executable=args.trivy_bin, cache_dir=args.trivy_cache_dir)
        elif args.tool == "nuclei":
            if args.semgrep_bin is not None:
                raise DetectorInputError("--semgrep-bin applies only to the Semgrep lab")
            report = run_nuclei_lab(args.output_dir, key, args.round_id,
                                    executable=args.nuclei_bin, allow_local_http=args.allow_local_http)
        else:
            if args.nuclei_bin is not None or args.allow_local_http:
                raise DetectorInputError("Nuclei options apply only to the Nuclei lab")
            report = run_semgrep_lab(args.output_dir, key, args.round_id, executable=args.semgrep_bin)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError):
        print("magi-sec: scanner lab workspace unavailable", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 3 if report["assessment_manifest"]["has_warnings"] else 0


def _benchmark_prepare(args: argparse.Namespace) -> int:
    try:
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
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
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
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
        key = parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))
        configs = _participant_configs(args)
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
            {Client.CODEX: args.codex_bin, Client.CLAUDE: args.claude_bin},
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


def _timeout(value: str) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be an integer") from exc
    if not 1 <= result <= 300:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 300 seconds")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="magi-sec")
    subparsers = parser.add_subparsers(dest="command", required=True)
    review = subparsers.add_parser("review", help="Collect independent local verdict files.")
    review.add_argument("--request", required=True, type=Path)
    review.add_argument("--analyzer", type=Path)
    review.add_argument("--verifier", type=Path)
    review.add_argument("--auditor", type=Path)
    review.set_defaults(handler=_review)
    install = subparsers.add_parser("install-skill", help="Install a shared MAGI skill from a trusted checkout.")
    install.add_argument("--checkout", required=True, type=Path)
    install.add_argument("--project", required=True, type=Path)
    install.add_argument("--client", required=True, choices=("codex", "claude", "both"))
    install.add_argument("--skill", choices=tuple(SKILLS), default=SKILL_NAME)
    install.set_defaults(handler=_install)
    run = subparsers.add_parser("run", help="Run three isolated hosted client sessions.")
    run.add_argument("--request", required=True, type=Path)
    batch = subparsers.add_parser("assessment-run", help="Run bounded hosted reviews of a sealed assessment.")
    batch.add_argument("--source-context", type=Path, help="Private sealed source context for one anchored source-review candidate.")
    batch.add_argument("--source-location", help="Exact candidate path:start-end within the sealed source selection.")
    batch.add_argument("--approved-context", help="Exact source context seal from a dry run; required for live source transfer.")
    batch.add_argument("--approved-context-plan", help="Exact source review plan seal from the dry run.")
    benchmark_run = subparsers.add_parser("benchmark-run", help="Run bounded hosted reviews and score the fixed benchmark.")
    for command, handler, max_sessions in (
        (batch, _assessment_run, DEFAULT_MAX_SESSIONS),
        (benchmark_run, _benchmark_run, DEFAULT_BENCHMARK_MAX_SESSIONS),
    ):
        command.add_argument("--run-dir", type=Path, required=True)
        selection = command.add_mutually_exclusive_group(required=True)
        selection.add_argument("--all-candidates", action="store_true")
        selection.add_argument("--candidate", action="append", help="Exact candidate ID; repeat for multiple candidates.")
        if command is batch:
            selection.add_argument("--source-review-plan", type=Path, help="Select exactly the candidates in the private sealed source-context plan.")
        command.add_argument("--max-sessions", type=int, default=max_sessions)
        command.add_argument("--max-seconds", type=int, default=DEFAULT_MAX_SECONDS)
        command.add_argument("--dry-run", action="store_true", help="Print the verified execution plan only; no clients launched.")
        command.add_argument("--format", choices=("json", "markdown"), default="json")
        command.set_defaults(handler=handler)

    for execution in (run, batch, benchmark_run):
        execution.add_argument("--client", choices=tuple(Client), default=Client.CODEX,
                     help="Default client for all roles; override each role if needed.")
        for role_name in ("analyzer", "verifier", "auditor"):
            execution.add_argument(f"--{role_name}", choices=tuple(Client))
        execution.add_argument("--codex-model")
        execution.add_argument("--claude-model")
        execution.add_argument("--timeout", type=_timeout, default=120, help="Seconds per model session (1-300).")
        execution.add_argument("--allow-provider-transfer", action="store_true")
    run.set_defaults(handler=_run)

    doctor = subparsers.add_parser("doctor", help="Offline client capability and sandbox probe.")
    doctor.add_argument("--client", choices=("codex", "claude", "both"), default="both")
    doctor.set_defaults(handler=_doctor)
    for command in (run, batch, benchmark_run, doctor):
        command.add_argument("--codex-bin", help="Path to a trusted native Codex ELF binary.")
        command.add_argument("--claude-bin", help="Path to a trusted native Claude Code ELF binary.")

    nuclei = subparsers.add_parser("nuclei-import", help="Import authorized HTTP(S) Nuclei JSONL results offline.")
    nuclei.add_argument("--input", required=True, type=Path)
    nuclei.add_argument("--scope", required=True, type=Path)
    nuclei.add_argument("--engine-version", required=True, help="Operator-declared scanner version.")
    nuclei.add_argument("--template-version", required=True, help="Operator-declared template catalog revision.")
    exports = nuclei.add_mutually_exclusive_group()
    exports.add_argument("--review-candidate", help="Emit a single selected candidate as a MAGI review request.")
    exports.add_argument("--requests-dir", type=Path, help="Export all review requests into a new directory.")
    nuclei.add_argument("--round-id", help="Required for review request export.")
    nuclei.set_defaults(handler=_nuclei_import)

    snapshot = subparsers.add_parser("source-snapshot", help="Capture a private inventory of explicitly approved source files.")
    snapshot.add_argument("--project-root", type=Path, required=True)
    snapshot.add_argument("--scope", type=Path, required=True)
    snapshot.add_argument("--file", action="append", required=True, help="Exact relative POSIX source path; repeat for each file.")
    snapshot.add_argument("--output", type=Path, required=True, help="New private snapshot JSON file.")
    snapshot.set_defaults(handler=_source_snapshot)

    snapshot_verify = subparsers.add_parser("source-snapshot-verify", help="Verify an inventory and current approved file bytes.")
    snapshot_verify.add_argument("--project-root", type=Path, required=True)
    snapshot_verify.add_argument("--scope", type=Path, required=True)
    snapshot_verify.add_argument("--snapshot", type=Path, required=True)
    snapshot_verify.set_defaults(handler=_source_snapshot_verify)

    graph = subparsers.add_parser("source-graph-stage", help="Copy only verified approved sources to a new private index input directory.")
    context = subparsers.add_parser("source-context", help="Create a private sealed, bounded selection of verified source lines.")
    for command in (graph, context):
        command.add_argument("--project-root", required=True, type=Path)
        command.add_argument("--scope", required=True, type=Path)
        command.add_argument("--snapshot", required=True, type=Path)
    graph.add_argument("--output-dir", required=True, type=Path)
    graph.set_defaults(handler=_source_graph_stage)
    selection = context.add_mutually_exclusive_group(required=True)
    selection.add_argument("--range", action="append", help="Exact path:start-end; repeat to select more.")
    selection.add_argument("--selection", type=Path, help="Portable source selection JSON.")
    selection.add_argument("--ast-grep-json", type=Path, help="Bounded read-only ast-grep JSON matches; coordinates only.")
    context.add_argument("--max-bytes", type=int, default=DEFAULT_SOURCE_BYTES)
    context.add_argument("--output", required=True, type=Path)
    context.set_defaults(handler=_source_context)

    source_plan = subparsers.add_parser("source-review-plan", help="Build private minimal source contexts for anchored candidates offline.")
    source_plan.add_argument("--run-dir", required=True, type=Path)
    source_plan.add_argument("--source-id", required=True)
    source_plan.add_argument("--project-root", required=True, type=Path)
    source_plan.add_argument("--scope", required=True, type=Path)
    source_plan.add_argument("--snapshot", required=True, type=Path)
    source_plan.add_argument("--proposals", required=True, type=Path)
    selection = source_plan.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all-candidates", action="store_true", help="All candidates for this anchored source only.")
    selection.add_argument("--candidate", action="append", help="Exact candidate ID; repeat for multiple candidates.")
    source_plan.add_argument("--surrounding-lines", type=int, default=DEFAULT_SURROUNDING_LINES)
    source_plan.add_argument("--max-bytes", type=int, default=DEFAULT_SOURCE_BYTES, help="Raw source byte budget per candidate.")
    source_plan.add_argument("--max-prompt-bytes", type=int, default=DEFAULT_MAX_PROMPT_BYTES, help="Total planned application prompt bytes across all roles.")
    source_plan.add_argument("--output", type=Path, required=True)
    source_plan.set_defaults(handler=_prepare_source_review_plan)

    discover = subparsers.add_parser("source-discover-run", help="Preview or explicitly approve one tool-disabled discovery session.")
    discover.add_argument("--context", required=True, type=Path)
    discover.add_argument("--client", required=True, choices=tuple(Client))
    discover.add_argument("--model")
    discover.add_argument("--codex-bin")
    discover.add_argument("--claude-bin")
    discover.add_argument("--timeout", type=_timeout, default=120)
    mode = discover.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--allow-provider-transfer", action="store_true")
    discover.add_argument("--approved-context", help="Exact context seal shown by the dry run.")
    discover.add_argument("--output", type=Path)
    discover.set_defaults(handler=_source_discover_run)

    scan = subparsers.add_parser("scan-import", help="Normalize authorized detector results offline.")
    scan.add_argument("--tool", choices=TOOLS, required=True)
    scan.add_argument("--input", required=True, type=Path)
    scan.add_argument("--scope", required=True, type=Path)
    scan.add_argument("--engine-version", required=True, help="Operator-declared scanner version.")
    scan.add_argument("--rules-version", required=True, help="Declared rule, template or vulnerability DB revision.")
    scan.add_argument("--observed-at", help="Operator-declared observation timestamp with timezone (except Nuclei).")
    scan.add_argument("--gitleaks-mode", choices=("dir", "git"), help="Required only for Gitleaks JSON.")
    scan.add_argument("--source-root", help="Original approved absolute POSIX scan root (Trivy config/Checkov only).")
    scan.add_argument("--source-snapshot", type=Path, help="Verified source inventory (source-review only).")
    scan.add_argument("--snapshot-root", type=Path, help="Approved current project root (required with --source-snapshot).")
    scan_exports = scan.add_mutually_exclusive_group()
    scan_exports.add_argument("--review-candidate", help="Emit one candidate as a MAGI review request.")
    scan_exports.add_argument("--requests-dir", type=Path, help="Export all review requests to a new directory.")
    scan.add_argument("--round-id", help="Required for review request export.")
    scan.set_defaults(handler=_scan_import)

    lab = subparsers.add_parser("scanner-lab", help="Execute the fixed synthetic scanner acceptance lab.")
    lab.add_argument("--tool", required=True, choices=("semgrep", "nuclei", "trivy"))
    lab.add_argument("--output-dir", required=True, type=Path)
    lab.add_argument("--round-id", required=True)
    lab.add_argument("--semgrep-bin", help="Path to the trusted pinned Semgrep CE CLI.")
    lab.add_argument("--nuclei-bin", help="Path to the pinned official Nuclei Linux amd64 binary.")
    lab.add_argument("--allow-local-http", action="store_true", help="Opt in to two fixed isolated loopback HTTP requests.")
    lab.add_argument("--trivy-bin", help="Path to the pinned official Trivy Linux amd64 binary.")
    lab.add_argument("--trivy-cache-dir", type=Path, help="Trusted local Trivy vulnerability database cache.")
    lab.set_defaults(handler=_scanner_lab)

    advisory = subparsers.add_parser("advisory-check", help="Compare Trivy candidates with local OSV records.")
    advisory.add_argument("--input", required=True, type=Path, help="Original Trivy vulnerability JSON.")
    advisory.add_argument("--scope", required=True, type=Path)
    advisory.add_argument("--advisories", required=True, type=Path, help="Local OSV JSON record or query response.")
    advisory.add_argument("--engine-version", required=True)
    advisory.add_argument("--rules-version", required=True)
    advisory.add_argument("--observed-at", required=True)
    advisory.add_argument("--retrieved-at", required=True)
    advisory.add_argument("--evaluated-at", required=True)
    advisory.add_argument("--max-age-days", type=int, default=7)
    advisory.add_argument("--review-candidate")
    advisory.add_argument("--round-id")
    advisory.set_defaults(handler=_advisory_check)

    prepare = subparsers.add_parser("assessment-prepare", help="Prepare a sealed offline assessment from one report or a multi-source plan.")
    prepare_mode = prepare.add_mutually_exclusive_group(required=True)
    prepare_mode.add_argument("--plan", type=Path, help="Existing multi-source assessment plan JSON.")
    prepare_mode.add_argument("--tool", choices=TOOLS, help="Prepare one authorized detector report without a plan file.")
    direct = prepare.add_argument_group("single-source options (with --tool only)")
    direct.add_argument("--assessment-id")
    direct.add_argument("--round-id")
    direct.add_argument("--source-id", help="Defaults to the selected tool name.")
    direct.add_argument("--input", help="Existing detector report; relative to the current directory.")
    direct.add_argument("--scope", help="Existing approved scope JSON; relative to the current directory.")
    direct.add_argument("--engine-version")
    direct.add_argument("--rules-version")
    direct.add_argument("--observed-at", help="Actual scan timestamp with timezone (required except for Nuclei).")
    direct.add_argument("--gitleaks-mode", choices=("dir", "git"), help="Required only for Gitleaks.")
    direct.add_argument("--source-root", help="Original approved absolute POSIX scan root (Trivy config/Checkov only).")
    direct.add_argument("--source-snapshot", help="Verified source inventory (source-review only).")
    direct.add_argument("--snapshot-root", help="Approved current project root (required with --source-snapshot).")
    direct.add_argument("--max-candidates", type=int)
    prepare.add_argument("--output-dir", required=True, type=Path)
    prepare.set_defaults(handler=_assessment_prepare)

    collect = subparsers.add_parser("assessment-collect", help="Collect local independent verdicts from a prepared bundle.")
    collect.add_argument("--run-dir", required=True, type=Path)
    collect.add_argument("--format", choices=("json", "markdown"), default="json")
    collect.set_defaults(handler=_assessment_collect)

    compare = subparsers.add_parser("assessment-compare", help="Compare two sealed assessment JSON reports without rescanning.")
    compare.add_argument("--baseline", required=True, type=Path, help="Earlier sealed assessment JSON report.")
    compare.add_argument("--current", required=True, type=Path, help="Current sealed assessment JSON report.")
    compare.add_argument("--format", choices=("json", "markdown"), default="json")
    compare.set_defaults(handler=_assessment_compare)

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

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
