"""Assessment preparation, bounded execution, collection and comparison."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys

from magi_sec.adapters.prompt_workload import measure_prompt_workload
from magi_sec.adapters.assessment_workspace import (
    PLAN_SCHEMA,
    PreparedAssessment,
    prepare_assessment,
    prepare_assessment_document,
    collect_assessment,
    load_prepared_assessment,
    render_assessment_markdown,
)
from magi_sec.adapters.detector_import import TOOLS
from magi_sec.adapters.assessment_compare import compare_assessments, render_comparison_markdown
from magi_sec.adapters.assessment_sarif import export_assessment_sarif
from magi_sec.adapters.assessment_handoff import export_assessment_handoff
from magi_sec.adapters.assessment_policy import check_assessment_policy
from magi_sec.adapters.assessment_checkpoint import AssessmentCheckpoint, check_location
from magi_sec.adapters.assessment_batch import (
    DEFAULT_MAX_SESSIONS, DEFAULT_MAX_SECONDS, plan_batch, preview_batch, run_batch,
)
from magi_sec.adapters.assessment_metadata import load_reported_severities
from magi_sec.adapters.assessment_workflow import assessment_start_summary, inspect_assessment
from magi_sec.adapters.hosted_batch import BatchPlan, ReviewSelectionError, validate_batch_budget
from magi_sec.adapters.review_profile_config import ProfileReference
from magi_sec.application.execution import ParticipantConfig
from magi_sec.application.framework_guidance import FRAMEWORKS, framework_guidance, require_guidance_approval
from magi_sec.adapters.source_review_plan import SourceReviewPlan
from magi_sec.adapters.document_io import read_document, write_new_document
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.assessment_revision import DEFAULT_GIT, check_assessment_revision
from magi_sec.adapters.source_context import parse_range_args
from magi_sec.adapters.source_review_context import bind_source_review
from magi_sec.adapters.source_review_plan import load_source_review_plan, read_source_review_plan
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError
from magi_sec.application.review_profiles import triage_candidates
from magi_sec.domain.models import ParticipantRole

from .common import (
    participant_configs,
    add_batch_options,
    add_binary_options,
    add_hosted_options,
    add_client_options,
    client_executables,
    evidence_key,
    add_review_mode,
    mode_default,
    read_custom_profile,
    mode_name,
    check_profile_approval,
)


def _prepare_from_args(args: argparse.Namespace, key: bytes) -> dict:
    """Share the exact direct/multi-source input contract with the offline starter."""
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
    return manifest


def _assessment_prepare(args: argparse.Namespace) -> int:
    try:
        manifest = _prepare_from_args(args, evidence_key())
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
        key = evidence_key()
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
        key = evidence_key()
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


def _assessment_sarif(args: argparse.Namespace) -> int:
    try:
        summary = export_assessment_sarif(
            args.report, args.output, evidence_key(), run_dir=args.run_dir,
            source_review_plan=args.source_review_plan,
            include_source_locations=args.include_source_locations,
        )
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError):
        print("magi-sec: invalid assessment SARIF input or unavailable output; no existing output overwritten",
              file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 3 if summary["has_warnings"] else 0



def _assessment_handoff(args: argparse.Namespace) -> int:
    try:
        summary = export_assessment_handoff(
            args.report, args.run_dir, args.output, evidence_key(),
            source_review_plan=args.source_review_plan,
            include_source_locations=args.include_source_locations, output_format=args.format,
        )
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError):
        print("magi-sec: invalid assessment handoff input or unavailable output", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 3 if summary["has_warnings"] else 0


def _assessment_policy(args: argparse.Namespace) -> int:
    try:
        summary = check_assessment_policy(args.report, args.run_dir, args.policy, args.output, evidence_key())
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError, OverflowError):
        print("magi-sec: invalid project policy input or unavailable output; no existing output overwritten",
              file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 3 if summary["decision"] == "POLICY_BLOCKED" else 0

@dataclass(frozen=True, slots=True)
class _ReviewSettings:
    mode: str | None
    profile_ref: ProfileReference | None
    configs: dict[ParticipantRole, ParticipantConfig]
    selection: str
    max_sessions: int
    max_seconds: int
    timeout: int


def _review_settings(args: argparse.Namespace, key: bytes) -> _ReviewSettings:
    custom = read_custom_profile(args)
    mode = mode_name(args, custom)
    profile_ref = custom.reference(key) if custom is not None else None
    configs = participant_configs(args, custom)
    max_sessions = mode_default(args, "max_sessions", "max_sessions", DEFAULT_MAX_SESSIONS, custom)
    max_seconds = mode_default(args, "max_seconds", "max_seconds", DEFAULT_MAX_SECONDS, custom)
    timeout = mode_default(args, "timeout", "session_timeout", 120, custom)
    validate_batch_budget(max_sessions, max_seconds, timeout)
    selection = custom.selection if custom is not None else (
        "triage" if mode == "light" else "all" if mode == "deep" else "explicit"
    )
    return _ReviewSettings(mode, profile_ref, configs, selection, max_sessions, max_seconds, timeout)


def _select_batch(
    args: argparse.Namespace, prepared: PreparedAssessment, run_dir: Path,
    settings: _ReviewSettings, source_plan: SourceReviewPlan | None = None,
) -> tuple[BatchPlan, str]:
    chosen = source_plan.candidate_ids if source_plan is not None else args.candidate
    all_candidates = args.all_candidates
    strategy = ("SEALED_SOURCE_PLAN" if source_plan is not None else
                "EXPLICIT_CANDIDATES" if chosen else "ALL_CANDIDATES")
    if not chosen and not all_candidates:
        if settings.selection == "triage":
            available = tuple(request.candidate.candidate_id for _, request in prepared.requests)
            chosen = triage_candidates(
                available, load_reported_severities(run_dir, prepared),
                settings.max_sessions // len(ParticipantRole),
            )
            all_candidates = not available
            strategy = "NATIVE_LABEL_TRIAGE"
        elif settings.selection == "all":
            all_candidates = True
        else:
            raise ReviewSelectionError("explicit selection requires --all-candidates, --candidate or --source-review-plan")
    plan = plan_batch(
        prepared, candidate_ids=chosen, all_candidates=all_candidates,
        max_sessions=settings.max_sessions, max_seconds=settings.max_seconds, session_timeout=settings.timeout,
    )
    return plan, strategy


def _assessment_start(args: argparse.Namespace) -> int:
    """Prepare authorized local reports and preview; never execute a client or scanner."""
    try:
        key = evidence_key()
        settings = _review_settings(args, key)  # fail invalid settings before creating the bundle
        _prepare_from_args(args, key)
        prepared = load_prepared_assessment(args.output_dir, key)
        try:
            plan, strategy = _select_batch(args, prepared, args.output_dir, settings)
        except ReviewSelectionError as exc:
            summary = assessment_start_summary(prepared, preview=None, selection_error=str(exc))
        else:
            preview = preview_batch(
                prepared, plan, settings.configs, review_profile=settings.mode,
                selection_strategy=strategy, custom_profile=settings.profile_ref,
            )
            workload = measure_prompt_workload(tuple(request for _, request in prepared.requests),
                                               plan.candidate_ids, settings.configs, preview)
            preview["prompt_workload"] = workload.summary()
            summary = assessment_start_summary(prepared, preview=preview)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid start input or unavailable assessment directory", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 3 if summary["has_warnings"] else 0


def _assessment_status(args: argparse.Namespace) -> int:
    try:
        summary = inspect_assessment(args.run_dir, evidence_key(), report_path=args.report)
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError):
        print("magi-sec: invalid or unavailable assessment status input", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 3 if summary["has_warnings"] else 0


def _assessment_revision_check(args: argparse.Namespace) -> int:
    try:
        if args.output is not None and os.path.lexists(args.output):
            raise DetectorInputError("revision check output already exists")
        key = evidence_key()
        scope = parse_artifact_scope(read_document(args.scope), "source")
        summary = check_assessment_revision(
            args.run_dir, args.report, args.source_id, read_document(args.snapshot),
            args.project_root, scope, args.commit, key, executable=args.git_bin,
        )
        if args.output is not None:
            write_new_document(args.output, (json.dumps(summary, ensure_ascii=True, indent=2) + "\n").encode("ascii"))
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError, TypeError, KeyError):
        print("magi-sec: revision check refused; check trusted checkout, report, snapshot and new output",
              file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 3 if summary["has_warnings"] else 0


def _assessment_run(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.allow_provider_transfer:
        print("magi-sec: hosted assessment requires --allow-provider-transfer; "
              "inspect the selected requests and provider usage costs first", file=sys.stderr)
        return 2
    try:
        key = evidence_key()
        settings = _review_settings(args, key)
        check_profile_approval(args, settings.profile_ref)
        prepared = load_prepared_assessment(args.run_dir, key)
        source_plan = None
        if args.source_review_plan is not None:
            if any(value is not None for value in (args.source_context, args.source_location, args.approved_context,
                                                    args.framework, args.approved_guidance)):
                raise DetectorInputError("source review plan and single source context are mutually exclusive")
            source_plan = load_source_review_plan(read_source_review_plan(args.source_review_plan), prepared, key)
        if ((source_plan is None and args.approved_context_plan is not None)
                or (args.dry_run and args.approved_context_plan is not None)):
            raise DetectorInputError("source review plan approval applies only to a live plan run")
        plan, strategy = _select_batch(args, prepared, args.run_dir, settings, source_plan)
        if ((args.source_context is None) != (args.source_location is None)
                or (args.source_context is None and args.approved_context is not None)
                or (args.dry_run and args.approved_context is not None)):
            raise DetectorInputError("source context and target location must be supplied together; approve only a live run")
        source_review = None
        guidance = framework_guidance(args.framework)
        if guidance is not None and args.source_context is None:
            raise DetectorInputError("framework guidance requires a single source context or a guided sealed plan")
        require_guidance_approval(guidance, args.approved_guidance, dry_run=args.dry_run)
        if args.source_context is not None:
            if args.all_candidates or len(args.candidate or ()) != 1:
                raise DetectorInputError("source context requires one explicit --candidate")
            target, = parse_range_args([args.source_location])
            source_review = bind_source_review(prepared, plan, key, read_document(args.source_context), target, guidance)
        checkpoint_path = args.resume_checkpoint or args.checkpoint_dir
        resume = args.resume_checkpoint is not None
        if args.approved_checkpoint is not None and (not resume or args.dry_run):
            raise DetectorInputError("checkpoint approval applies only to live resume")
        if checkpoint_path is not None:
            check_location(checkpoint_path, args.run_dir, resume=resume)
        executables = client_executables(args)
        if args.dry_run:
            output = preview_batch(prepared, plan, settings.configs, source_review=source_review, source_plan=source_plan,
                                   review_profile=settings.mode, selection_strategy=strategy, custom_profile=settings.profile_ref)
            requests = tuple(request for _, request in prepared.requests)
            workload = measure_prompt_workload(requests, plan.candidate_ids, settings.configs, output)
            eligible = None
            if checkpoint_path is not None:
                # The original execution plan remains the checkpoint binding.
                # Add derived display fields only after constructing the checkpoint.
                checkpoint = AssessmentCheckpoint(checkpoint_path, key, output, requests, executables)
                with checkpoint.open(resume=resume, dry_run=True):
                    output["checkpoint"] = checkpoint.summary()
                    if resume:
                        output["checkpoint"]["recovery"] = checkpoint.recovery_preview()
                        eligible = workload.eligible_keys(requests, checkpoint)
            output["prompt_workload"] = workload.summary(resume_eligible=eligible)
            sys.stdout.write(json.dumps(output, ensure_ascii=True, indent=2) + "\n")
            return 3 if source_plan is not None and source_plan.relation_warnings else 0
        action = "resuming" if resume else "reviewing"
        sessions = "original role slots; completed checkpoint roles are reused" if resume else "planned sessions"
        print(f"magi-sec: {action} {len(plan.candidate_ids)} selected candidates "
              f"({plan.planned_sessions} {sessions}; {plan.max_seconds}s batch budget)",
              file=sys.stderr)
        report = run_batch(
            prepared, key, plan, settings.configs,
            executables,
            allow_provider_transfer=args.allow_provider_transfer,
            source_review=source_review, approved_context=args.approved_context,
            approved_guidance=args.approved_guidance,
            source_plan=source_plan, approved_context_plan=args.approved_context_plan,
            review_profile=settings.mode, selection_strategy=strategy, custom_profile=settings.profile_ref,
            checkpoint_dir=checkpoint_path, resume_checkpoint=resume,
            approved_checkpoint=args.approved_checkpoint,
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


def register_run(subparsers: argparse._SubParsersAction) -> None:
    batch = subparsers.add_parser("assessment-run", help="Run bounded hosted reviews of a sealed assessment.")
    batch.add_argument("--source-context", type=Path, help="Private sealed source context for one anchored source-review candidate.")
    batch.add_argument("--source-location", help="Exact candidate path:start-end within the sealed source selection.")
    batch.add_argument("--framework", choices=FRAMEWORKS, help="Optional single-context framework checklist; sealed plans select it during preparation.")
    batch.add_argument("--approved-guidance", help="Exact framework guidance digest from a single-context dry run.")
    batch.add_argument("--approved-context", help="Exact source context seal from a dry run; required for live source transfer.")
    batch.add_argument("--approved-context-plan", help="Exact source review plan seal from the dry run.")
    checkpoint = batch.add_mutually_exclusive_group()
    checkpoint.add_argument("--checkpoint-dir", type=Path, help="New private local directory; save validated role results.")
    checkpoint.add_argument("--resume-checkpoint", type=Path, help="Resume the exact sealed plan from a private checkpoint.")
    batch.add_argument("--approved-checkpoint", help="Exact checkpoint seal from a resume dry run.")
    add_batch_options(batch, _assessment_run, DEFAULT_MAX_SESSIONS, source_plan=True, profiles=True)
    add_review_mode(batch)
    batch.add_argument("--approved-profile", help="Optional exact custom profile fingerprint from preview for a live run.")
    add_hosted_options(batch, profiles=True)
    add_binary_options(batch)


def _add_prepare_options(command: argparse.ArgumentParser) -> None:
    prepare_mode = command.add_mutually_exclusive_group(required=True)
    prepare_mode.add_argument("--plan", type=Path, help="Existing multi-source assessment plan JSON.")
    prepare_mode.add_argument("--tool", choices=TOOLS, help="Prepare one authorized detector report without a plan file.")
    direct = command.add_argument_group("single-source options (with --tool only)")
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
    command.add_argument("--output-dir", required=True, type=Path)


def register(subparsers: argparse._SubParsersAction) -> None:
    prepare = subparsers.add_parser("assessment-prepare", help="Prepare a sealed offline assessment from one report or a multi-source plan.")
    _add_prepare_options(prepare)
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

    sarif = subparsers.add_parser("assessment-sarif", help="Export a sealed assessment as private SARIF review candidates.")
    sarif.add_argument("--report", type=Path, required=True, help="Existing sealed assessment JSON report.")
    sarif.add_argument("--output", type=Path, required=True, help="New private SARIF file.")
    sarif.add_argument("--include-source-locations", action="store_true",
                       help="Explicitly release relative file paths and line ranges from a sealed source review plan.")
    sarif.add_argument("--run-dir", type=Path, help="Original prepared assessment (with source locations only).")
    sarif.add_argument("--source-review-plan", type=Path, help="Private sealed location plan (with source locations only).")
    sarif.set_defaults(handler=_assessment_sarif)

    handoff = subparsers.add_parser("assessment-handoff", help="Create a private, prioritized developer review work queue.")
    handoff.add_argument("--report", type=Path, required=True, help="Existing sealed assessment JSON report.")
    handoff.add_argument("--run-dir", type=Path, required=True, help="Original prepared assessment.")
    handoff.add_argument("--output", type=Path, required=True, help="New private output file outside the prepared bundle.")
    handoff.add_argument("--format", choices=("json", "markdown"), default="json")
    handoff.add_argument("--include-source-locations", action="store_true",
                         help="Explicitly disclose relative file paths and line ranges from a sealed plan.")
    handoff.add_argument("--source-review-plan", type=Path, help="Private sealed plan (with source locations only).")
    handoff.set_defaults(handler=_assessment_handoff)

    policy = subparsers.add_parser("assessment-policy", help="Evaluate project rules against a sealed assessment; never deploy.")
    policy.add_argument("--report", type=Path, required=True, help="Existing sealed assessment JSON report.")
    policy.add_argument("--run-dir", type=Path, required=True, help="Original prepared assessment directory.")
    policy.add_argument("--policy", type=Path, required=True, help="Trusted operator-managed project policy JSON.")
    policy.add_argument("--output", type=Path, required=True, help="New private, sealed policy decision JSON.")
    policy.set_defaults(handler=_assessment_policy)

    start = subparsers.add_parser("assessment-start", help="Prepare an authorized assessment and preview review work offline.")
    _add_prepare_options(start)
    selection = start.add_mutually_exclusive_group()
    selection.add_argument("--all-candidates", action="store_true")
    selection.add_argument("--candidate", action="append", help="Exact existing candidate ID; repeat for explicit selection.")
    start.add_argument("--max-sessions", type=int)
    start.add_argument("--max-seconds", type=int)
    add_review_mode(start)
    add_client_options(start, profiles=True)
    start.set_defaults(handler=_assessment_start, mode="light")

    status = subparsers.add_parser("assessment-status", help="Inspect prepared or saved review progress offline.")
    status.add_argument("--run-dir", required=True, type=Path)
    status.add_argument("--report", type=Path, help="Existing matching sealed report instead of manual verdict files.")
    status.set_defaults(handler=_assessment_status)

    revision = subparsers.add_parser("assessment-revision-check", help="Match an anchored source assessment to selected bytes at an explicit local Git HEAD.")
    revision.add_argument("--run-dir", type=Path, required=True)
    revision.add_argument("--report", type=Path, required=True, help="Matching sealed assessment JSON report.")
    revision.add_argument("--source-id", required=True, help="Exact anchored source-review source ID.")
    revision.add_argument("--snapshot", type=Path, required=True)
    revision.add_argument("--scope", type=Path, required=True)
    revision.add_argument("--project-root", type=Path, required=True, help="Explicitly trusted standard local Git checkout.")
    revision.add_argument("--commit", required=True, help="Full expected lowercase Git commit object ID; current HEAD must match.")
    revision.add_argument("--git-bin", type=Path, default=DEFAULT_GIT, help="Trusted absolute Git executable (default /usr/bin/git).")
    revision.add_argument("--output", type=Path, help="New private sealed revision check result.")
    revision.set_defaults(handler=_assessment_revision_check)
