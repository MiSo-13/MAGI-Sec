"""Local verdict collection, independent hosted review and skill installation."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from magi_sec.adapters.local_cli import LocalCLIAdapter
from magi_sec.adapters.document_io import read_document
from magi_sec.application.execution import Client, run_independent_review
from magi_sec.application.report import render_execution_json, render_json
from magi_sec.application.review import ReviewInputError, collect_review, parse_request
from magi_sec.domain.models import AssessmentState, ParticipantRole
from magi_sec.skill_install import ALL_SKILLS, SKILL_NAME, SKILLS, SkillInstallError, install_skill

from .common import participant_configs, add_binary_options, add_hosted_options, client_executables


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
        configs = participant_configs(args)
    except (OSError, ReviewInputError, ValueError):
        print("magi-sec: invalid request or participant configuration", file=sys.stderr)
        return 2

    executables = client_executables(args)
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
    executables = client_executables(args)
    results = {
        client.value: asdict(LocalCLIAdapter(client, executable=executables[client]).probe())
        for client in clients
    }
    print(json.dumps(results, indent=2))
    return 0 if all(result["ready"] for result in results.values()) else 2


def register_basic(subparsers: argparse._SubParsersAction) -> None:
    review = subparsers.add_parser("review", help="Collect independent local verdict files.")
    review.add_argument("--request", required=True, type=Path)
    review.add_argument("--analyzer", type=Path)
    review.add_argument("--verifier", type=Path)
    review.add_argument("--auditor", type=Path)
    review.set_defaults(handler=_review)
    install = subparsers.add_parser("install-skill", help="Install a shared MAGI skill from the installed package or trusted checkout.")
    install.add_argument("--checkout", type=Path,
                         help="Use an explicit trusted MAGI checkout instead of the bundled skills.")
    install.add_argument("--project", required=True, type=Path)
    install.add_argument("--client", required=True, choices=("codex", "claude", "both"))
    install.add_argument("--skill", choices=(*SKILLS, ALL_SKILLS), default=SKILL_NAME,
                         help="Install one skill or explicitly select the full MAGI skill set.")
    install.set_defaults(handler=_install)


def register_run(subparsers: argparse._SubParsersAction) -> None:
    run = subparsers.add_parser("run", help="Run three isolated hosted client sessions.")
    run.add_argument("--request", required=True, type=Path)
    add_hosted_options(run)
    run.set_defaults(handler=_run)
    add_binary_options(run)


def register_doctor(subparsers: argparse._SubParsersAction) -> None:
    doctor = subparsers.add_parser("doctor", help="Offline client capability and sandbox probe.")
    doctor.add_argument("--client", choices=("codex", "claude", "both"), default="both")
    doctor.set_defaults(handler=_doctor)
    add_binary_options(doctor)
