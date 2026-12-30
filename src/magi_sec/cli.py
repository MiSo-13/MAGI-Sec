"""MAGI commands; hosted client execution requires explicit opt-in."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import stat
import sys

from magi_sec.adapters.local_cli import LocalCLIAdapter
from magi_sec.application.execution import Client, ParticipantConfig, run_independent_review
from magi_sec.application.report import render_execution_json, render_json
from magi_sec.application.review import (
    MAX_INPUT_BYTES,
    ReviewInputError,
    collect_review,
    parse_request,
)
from magi_sec.domain.models import AssessmentState, ParticipantRole
from magi_sec.skill_install import SkillInstallError, install_skill


def read_document(path: Path) -> bytes:
    """Read a bounded regular file; reject special files and symlinks."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ReviewInputError("input must be a regular file")
    # O_NONBLOCK prevents a FIFO swap from blocking on POSIX.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ReviewInputError("input must be a regular file")
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ReviewInputError("input exceeds size limit")
    return data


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
        results = install_skill(args.checkout, args.project, args.client)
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
        configs = {}
        models = {Client.CODEX: args.codex_model, Client.CLAUDE: args.claude_model}
        for role, override in (
            (ParticipantRole.ANALYZER, args.analyzer),
            (ParticipantRole.VERIFIER, args.verifier),
            (ParticipantRole.AUDITOR, args.auditor),
        ):
            client = Client(override or args.client)
            configs[role] = ParticipantConfig(client, models[client])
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
    install = subparsers.add_parser("install-skill", help="Install the shared review skill from a trusted checkout.")
    install.add_argument("--checkout", required=True, type=Path)
    install.add_argument("--project", required=True, type=Path)
    install.add_argument("--client", required=True, choices=("codex", "claude", "both"))
    install.set_defaults(handler=_install)
    run = subparsers.add_parser("run", help="Run three isolated hosted client sessions.")
    run.add_argument("--request", required=True, type=Path)
    run.add_argument("--client", choices=tuple(Client), default=Client.CODEX,
                     help="Default client for all roles; override each role if needed.")
    for role_name in ("analyzer", "verifier", "auditor"):
        run.add_argument(f"--{role_name}", choices=tuple(Client))
    run.add_argument("--codex-model")
    run.add_argument("--claude-model")
    run.add_argument("--timeout", type=_timeout, default=120, help="Seconds per model session (1-300).")
    run.add_argument("--allow-provider-transfer", action="store_true")
    run.set_defaults(handler=_run)

    doctor = subparsers.add_parser("doctor", help="Offline client capability and sandbox probe.")
    doctor.add_argument("--client", choices=("codex", "claude", "both"), default="both")
    doctor.set_defaults(handler=_doctor)
    for command in (run, doctor):
        command.add_argument("--codex-bin", help="Path to a trusted native Codex ELF binary.")
        command.add_argument("--claude-bin", help="Path to a trusted native Claude Code ELF binary.")

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
