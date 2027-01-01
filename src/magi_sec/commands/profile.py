"""Create a reusable, explicitly requested local review configuration."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from magi_sec.adapters.document_io import write_new_document
from magi_sec.adapters.review_profile_config import default_review_profile
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client
from magi_sec.application.review import ReviewInputError
from magi_sec.application.review_profiles import PROFILES


def _profile_init(args: argparse.Namespace) -> int:
    try:
        profile = default_review_profile(args.profile_id, args.mode, Client(args.client))
        raw = (json.dumps(profile.document(), ensure_ascii=True, indent=2) + "\n").encode("ascii")
        write_new_document(args.output, raw)
    except (DetectorInputError, ReviewInputError, OSError, ValueError):
        print("magi-sec: profile creation refused; check ID and new output path", file=sys.stderr)
        return 2
    print(json.dumps({"profile_id": profile.profile_id, "base_mode": profile.base_mode,
                      "created": True}, indent=2))
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    command = subparsers.add_parser("profile-init", help="Create a private, editable review profile; no clients launched.")
    command.add_argument("--mode", choices=tuple(PROFILES), default="light")
    command.add_argument("--client", choices=tuple(Client), default=Client.CODEX)
    command.add_argument("--profile-id", default="custom-review")
    command.add_argument("--output", type=Path, required=True, help="New profile JSON file.")
    command.set_defaults(handler=_profile_init)
