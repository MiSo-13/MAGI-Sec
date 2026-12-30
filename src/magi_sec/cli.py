"""Local, network-free MAGI commands."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys

from magi_sec.application.report import render_json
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
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
