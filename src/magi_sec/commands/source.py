"""Private snapshot, context and source discovery commands."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time

from magi_sec.adapters.local_cli import LocalCLIAdapter
from magi_sec.adapters.assessment_workspace import load_prepared_assessment
from magi_sec.adapters.document_io import read_document, write_new_document
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.source_review_import import MAX_DISCOVERY_BYTES
from magi_sec.adapters.source_snapshot import (
    create_source_snapshot,
    encode_snapshot,
    verify_source_snapshot,
)
from magi_sec.adapters.source_snapshot_delta import compare_source_snapshots
from magi_sec.adapters.source_context import (
    DEFAULT_SOURCE_BYTES,
    build_source_context,
    encode_context,
    load_source_context,
    parse_ast_grep_selection,
    parse_range_args,
    parse_selection,
    stage_graph_sources,
)
from magi_sec.adapters.git_diff_context import (
    DEFAULT_DIFF_SURROUNDING_LINES, build_git_diff_context, read_git_diff,
)
from magi_sec.adapters.review_profile_config import CustomReviewProfile
from magi_sec.adapters.source_relations import (
    DEFAULT_RELATED_RANGES, DEFAULT_RELATION_DEPTH, DEEP_RELATED_RANGES, DEEP_RELATION_DEPTH,
)
from magi_sec.adapters.source_review_plan import (
    DEFAULT_MAX_PROMPT_BYTES,
    DEFAULT_SURROUNDING_LINES,
    encode_source_review_plan,
    prepare_source_review_plan,
)
from magi_sec.adapters.source_discovery import (
    DISCOVERY_SCHEMA_JSON,
    discovery_prompt,
    normalize_discovery_response,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.framework_guidance import FRAMEWORKS, framework_guidance, require_guidance_approval
from magi_sec.application.review import ReviewInputError
from magi_sec.domain.models import AssessmentState

from .common import (
    session_timeout, evidence_key, add_review_mode, mode_default, mode_name, read_custom_profile, profile_summary,
    check_profile_approval,
)


def _source_snapshot(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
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
        key = evidence_key()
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


def _source_snapshot_compare(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        scope = parse_artifact_scope(read_document(args.scope), "source")
        summary, detail = compare_source_snapshots(read_document(args.baseline), read_document(args.current),
                                                   scope, key)
        if args.output is not None:
            write_new_document(args.output, (json.dumps(detail, ensure_ascii=True, indent=2) + "\n").encode("ascii"))
    except (OSError, ReviewInputError, DetectorInputError, ValueError):
        print("magi-sec: snapshot comparison refused; check authenticated snapshots, scope and new output",
              file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 3 if summary["has_warnings"] else 0


def _source_graph_stage(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        scope = parse_artifact_scope(read_document(args.scope), "source")
        summary = stage_graph_sources(read_document(args.snapshot), args.project_root, scope, key,
                                      args.output_dir)
    except (OSError, ReviewInputError, DetectorInputError):
        print("magi-sec: graph staging refused; check scope, snapshot, current files and new directory",
              file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


def _relation_options(args: argparse.Namespace, custom: CustomReviewProfile | None) -> tuple[bytes | None, int, int]:
    if args.relations is None and (args.relation_depth is not None or args.max_related_ranges is not None):
        raise DetectorInputError("source relation budget options require --relations")
    deep = mode_name(args, custom) == "deep"
    depth = args.relation_depth if args.relation_depth is not None else (
        DEEP_RELATION_DEPTH if deep else DEFAULT_RELATION_DEPTH)
    limit = args.max_related_ranges if args.max_related_ranges is not None else (
        DEEP_RELATED_RANGES if deep else DEFAULT_RELATED_RANGES)
    return read_document(args.relations) if args.relations is not None else None, depth, limit


def _add_relation_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("--relations", type=Path, help="Optional snapshot-bound relation hints.")
    command.add_argument("--relation-depth", type=int, help="Relation graph hop limit (1-3; requires --relations).")
    command.add_argument("--max-related-ranges", type=int, help="Maximum additional ranges per context (1-32; requires --relations).")


def _source_context(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        custom = read_custom_profile(args)
        metadata = profile_summary(args, custom, key)
        scope = parse_artifact_scope(read_document(args.scope), "source")
        if os.path.lexists(args.output):
            raise DetectorInputError("context output already exists")
        max_bytes = mode_default(args, "max_bytes", "source_bytes", DEFAULT_SOURCE_BYTES, custom)
        if args.relations is not None and args.git_diff is None:
            raise DetectorInputError("source context relation hints require --git-diff")
        raw_relations, depth, related_limit = _relation_options(args, custom)
        if args.git_diff is not None:
            context, summary = build_git_diff_context(
                read_git_diff(args.git_diff), read_document(args.snapshot), args.project_root, scope, key,
                surrounding_lines=mode_default(args, "surrounding_lines", "diff_lines", DEFAULT_DIFF_SURROUNDING_LINES, custom),
                max_bytes=max_bytes,
                raw_relations=raw_relations,
                relation_depth=depth, max_related_ranges=related_limit,
            )
            if context is not None:
                write_new_document(args.output, encode_context(context))
            if metadata:
                summary.update(metadata, max_source_bytes=max_bytes)
            print(json.dumps(summary, indent=2))
            return 3 if summary["has_warnings"] else 0
        if args.surrounding_lines is not None:
            raise DetectorInputError("--surrounding-lines requires --git-diff")
        if args.ast_grep_json is not None:
            ranges = parse_ast_grep_selection(read_document(args.ast_grep_json))
        elif args.selection is not None:
            ranges = parse_selection(read_document(args.selection))
        else:
            ranges = parse_range_args(args.range)
        context = build_source_context(read_document(args.snapshot), args.project_root, scope, key,
                                       ranges, max_bytes=max_bytes)
        write_new_document(args.output, encode_context(context))
    except (OSError, ReviewInputError, DetectorInputError):
        print("magi-sec: context creation refused; check snapshot, coordinates, budget and new output",
              file=sys.stderr)
        return 2
    summary = context.summary()
    if metadata:
        summary.update(metadata, max_source_bytes=max_bytes)
    print(json.dumps(summary, indent=2))
    return 0


def _source_discover_run(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
        custom = read_custom_profile(args)
        check_profile_approval(args, custom.reference(key) if custom is not None else None)
        metadata = profile_summary(args, custom, key)
        context = load_source_context(read_document(args.context), key)
        if args.client is None and custom is None:
            raise DetectorInputError("discovery requires --client or --profile")
        client = Client(args.client) if args.client is not None else custom.client
        model = args.model if args.model is not None else (custom.models.get(client) if custom else None)
        config = ParticipantConfig(client, model)
        guidance = framework_guidance(args.framework)
        require_guidance_approval(guidance, args.approved_guidance, dry_run=args.dry_run)
        prompt = discovery_prompt(context, guidance)
        timeout = mode_default(args, "timeout", "session_timeout", 120, custom)
        summary = {**context.summary(), "client": config.client.value, "model": config.model,
                   "prompt_bytes": len(prompt), "planned_sessions": 1, "timeout_seconds": timeout,
                   "dry_run": args.dry_run}
        summary.update(metadata)
        if guidance is not None:
            summary["framework_guidance"] = guidance.summary()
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
        ), timeout=timeout, deadline=time.monotonic() + timeout, allow_provider_transfer=True)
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


def _prepare_source_review_plan(args: argparse.Namespace) -> int:
    try:
        if os.path.lexists(args.output):
            raise DetectorInputError("source review plan output already exists")
        key = evidence_key()
        custom = read_custom_profile(args)
        metadata = profile_summary(args, custom, key)
        prepared = load_prepared_assessment(args.run_dir, key)
        surrounding_lines = mode_default(args, "surrounding_lines", "review_lines", DEFAULT_SURROUNDING_LINES, custom)
        max_bytes = mode_default(args, "max_bytes", "source_bytes", DEFAULT_SOURCE_BYTES, custom)
        max_prompt_bytes = mode_default(args, "max_prompt_bytes", "prompt_bytes", DEFAULT_MAX_PROMPT_BYTES, custom)
        raw_relations, depth, related_limit = _relation_options(args, custom)
        source_plan = prepare_source_review_plan(
            prepared, args.source_id, key, raw_snapshot=read_document(args.snapshot),
            root=args.project_root, scope=parse_artifact_scope(read_document(args.scope), "source"),
            raw_proposals=read_document(args.proposals),
            candidate_ids=args.candidate, all_candidates=args.all_candidates,
            surrounding_lines=surrounding_lines, max_bytes=max_bytes, max_prompt_bytes=max_prompt_bytes,
            raw_relations=raw_relations, relation_depth=depth, max_related_ranges=related_limit,
            guidance=framework_guidance(args.framework),
        )
        write_new_document(args.output, encode_source_review_plan(source_plan))
        summary = source_plan.summary()
        if metadata:
            summary.update(metadata, surrounding_lines=surrounding_lines, max_source_bytes=max_bytes)
        print(json.dumps(summary, ensure_ascii=True, indent=2))
        return 3 if source_plan.relation_warnings else 0
    except DetectorInputError as exc:
        print(f"magi-sec: {exc}", file=sys.stderr)
        return 2
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid source review plan input or unavailable output", file=sys.stderr)
        return 2


def register(subparsers: argparse._SubParsersAction) -> None:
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

    delta = subparsers.add_parser("source-snapshot-compare", help="Compare two authenticated selected source inventories offline.")
    delta.add_argument("--scope", type=Path, required=True)
    delta.add_argument("--baseline", type=Path, required=True)
    delta.add_argument("--current", type=Path, required=True)
    delta.add_argument("--output", type=Path, help="New private JSON including selected relative paths.")
    delta.set_defaults(handler=_source_snapshot_compare)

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
    selection.add_argument("--git-diff", type=Path, help="Bounded operator-generated Git zero-context patch.")
    context.add_argument("--surrounding-lines", type=int, help="Git diff context lines per side (default 3, maximum 50).")
    _add_relation_options(context)
    context.add_argument("--max-bytes", type=int)
    add_review_mode(context)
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
    source_plan.add_argument("--surrounding-lines", type=int)
    source_plan.add_argument("--max-bytes", type=int, help="Raw source byte budget per candidate.")
    source_plan.add_argument("--framework", choices=FRAMEWORKS, help="Optional built-in source review checklist; sealed in the plan.")
    source_plan.add_argument("--max-prompt-bytes", type=int, help="Total planned application prompt bytes across all roles.")
    _add_relation_options(source_plan)
    add_review_mode(source_plan)
    source_plan.add_argument("--output", type=Path, required=True)
    source_plan.set_defaults(handler=_prepare_source_review_plan)

    discover = subparsers.add_parser("source-discover-run", help="Preview or explicitly approve one tool-disabled discovery session.")
    discover.add_argument("--context", required=True, type=Path)
    discover.add_argument("--client", choices=tuple(Client), help="Explicit client, or inherit the custom profile default.")
    discover.add_argument("--model")
    discover.add_argument("--codex-bin")
    discover.add_argument("--claude-bin")
    discover.add_argument("--timeout", type=session_timeout)
    add_review_mode(discover)
    mode = discover.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--allow-provider-transfer", action="store_true")
    discover.add_argument("--framework", choices=FRAMEWORKS, help="Optional built-in source discovery checklist.")
    discover.add_argument("--approved-guidance", help="Exact framework guidance digest from the dry run.")
    discover.add_argument("--approved-context", help="Exact context seal shown by the dry run.")
    discover.add_argument("--approved-profile", help="Optional exact custom profile fingerprint from preview for a live run.")
    discover.add_argument("--output", type=Path)
    discover.set_defaults(handler=_source_discover_run)
