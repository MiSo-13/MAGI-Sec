"""Stable MAGI CLI entry point and command registry."""

from __future__ import annotations

import argparse
from importlib.metadata import PackageNotFoundError, version

from magi_sec.adapters.document_io import read_document as read_document
from magi_sec.commands import assessment, benchmark, detectors, profile, review, source


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="magi-sec")
    try:
        installed_version = version("magi-sec")
    except PackageNotFoundError:
        installed_version = "uninstalled source checkout"
    parser.add_argument("--version", action="version", version=f"%(prog)s {installed_version}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    review.register_basic(subparsers)
    review.register_run(subparsers)
    assessment.register_run(subparsers)
    benchmark.register_run(subparsers)
    review.register_doctor(subparsers)
    detectors.register_nuclei(subparsers)
    source.register(subparsers)
    detectors.register(subparsers)
    assessment.register(subparsers)
    benchmark.register(subparsers)
    profile.register(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
