"""Offline detector import, advisory comparison and fixed scanner lab commands."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from magi_sec.adapters.detector_import import TOOLS, detector_input_limit, import_detector
from magi_sec.adapters.document_io import open_regular_document, read_document
from magi_sec.adapters.osv_advisory import (
    MAX_ADVISORY_BYTES,
    compare_advisories,
    render_advisory_request,
)
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.source_snapshot import verify_source_snapshot
from magi_sec.adapters.semgrep_lab import run_semgrep_lab
from magi_sec.adapters.nuclei_lab import run_nuclei_lab
from magi_sec.adapters.trivy_lab import run_trivy_lab
from magi_sec.adapters.scanner_import import MAX_JSON_BYTES, import_trivy
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import (
    export_detector_requests,
    render_detector_report,
    render_detector_request,
)
from magi_sec.adapters.nuclei_import import (
    MAX_FILE_BYTES,
    export_review_requests,
    has_import_warnings,
    import_nuclei,
    render_import_json,
    render_review_request,
)
from magi_sec.adapters.nuclei_scope import NucleiInputError, parse_scope
from magi_sec.application.review import ReviewInputError

from .common import evidence_key


def _nuclei_import(args: argparse.Namespace) -> int:
    selected = args.review_candidate is not None or args.requests_dir is not None
    if selected != (args.round_id is not None):
        print("magi-sec: review export requires a round ID", file=sys.stderr)
        return 2
    try:
        key = evidence_key()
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
        key = evidence_key()
        scope_bytes = read_document(args.scope)
        with open_regular_document(args.input) as source:
            if os.fstat(source.fileno()).st_size > detector_input_limit(args.tool):
                raise DetectorInputError("scanner input size limit exceeded")

            def load_snapshot(scope):
                return verify_source_snapshot(
                    read_document(args.source_snapshot), args.snapshot_root, scope, key,
                )

            report = import_detector(
                args.tool, source, scope_bytes, key,
                engine_version=args.engine_version, rules_version=args.rules_version,
                observed_at=args.observed_at, gitleaks_mode=args.gitleaks_mode,
                source_root=args.source_root,
                load_snapshot=load_snapshot if args.source_snapshot is not None else None,
            )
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
        key = evidence_key()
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


def _scanner_lab(args: argparse.Namespace) -> int:
    try:
        key = evidence_key()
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


def register_nuclei(subparsers: argparse._SubParsersAction) -> None:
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


def register(subparsers: argparse._SubParsersAction) -> None:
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
