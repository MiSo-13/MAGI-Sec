"""Shared command arguments and participant configuration."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hmac
import os
from pathlib import Path

from magi_sec.adapters.assessment_batch import DEFAULT_MAX_SECONDS
from magi_sec.adapters.nuclei_scope import parse_fingerprint_key
from magi_sec.adapters.review_profile_config import CustomReviewProfile, ProfileReference, load_review_profile
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review_profiles import PROFILES
from magi_sec.domain.models import ParticipantRole


def participant_configs(
    args: argparse.Namespace, custom: CustomReviewProfile | None = None,
) -> dict[ParticipantRole, ParticipantConfig]:
    configs = {}
    models = dict(custom.models) if custom is not None else {}
    for client, model in ((Client.CODEX, args.codex_model), (Client.CLAUDE, args.claude_model)):
        if model is not None:
            models[client] = model
    default = Client(args.client) if args.client is not None else (
        custom.client if custom is not None else Client.CODEX
    )
    for role, name, override in (
        (ParticipantRole.ANALYZER, "analyzer", args.analyzer),
        (ParticipantRole.VERIFIER, "verifier", args.verifier),
        (ParticipantRole.AUDITOR, "auditor", args.auditor),
    ):
        # An explicit CLI default overrides all saved role defaults; the
        # explicit CLI per-role selection still has highest precedence.
        saved = custom.roles.get(name, default) if custom is not None and args.client is None else default
        client = Client(override) if override is not None else saved
        configs[role] = ParticipantConfig(client, models.get(client))
    return configs


def session_timeout(value: str) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be an integer") from exc
    if not 1 <= result <= 300:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 300 seconds")
    return result


def evidence_key() -> bytes:
    return parse_fingerprint_key(os.environ.get("MAGI_EVIDENCE_HMAC_KEY"))


def client_executables(args: argparse.Namespace) -> dict[Client, str | None]:
    return {Client.CODEX: args.codex_bin, Client.CLAUDE: args.claude_bin}


def add_batch_options(
    command: argparse.ArgumentParser, handler: Callable[[argparse.Namespace], int],
    max_sessions: int, *, source_plan: bool = False, profiles: bool = False,
) -> None:
    command.add_argument("--run-dir", type=Path, required=True)
    selection = command.add_mutually_exclusive_group(required=not profiles)
    selection.add_argument("--all-candidates", action="store_true")
    selection.add_argument("--candidate", action="append", help="Exact candidate ID; repeat for multiple candidates.")
    if source_plan:
        selection.add_argument("--source-review-plan", type=Path, help="Select exactly the candidates in the private sealed source-context plan.")
    command.add_argument("--max-sessions", type=int, default=None if profiles else max_sessions)
    command.add_argument("--max-seconds", type=int, default=None if profiles else DEFAULT_MAX_SECONDS)
    command.add_argument("--dry-run", action="store_true", help="Print the verified execution plan only; no clients launched.")
    command.add_argument("--format", choices=("json", "markdown"), default="json")
    command.set_defaults(handler=handler)


def add_client_options(execution: argparse.ArgumentParser, *, profiles: bool = False) -> None:
    execution.add_argument("--client", choices=tuple(Client), default=None if profiles else Client.CODEX,
                 help="Default client for all roles; override each role if needed.")
    for role_name in ("analyzer", "verifier", "auditor"):
        execution.add_argument(f"--{role_name}", choices=tuple(Client))
    execution.add_argument("--codex-model")
    execution.add_argument("--claude-model")
    execution.add_argument("--timeout", type=session_timeout, default=None if profiles else 120, help="Seconds per model session (1-300).")


def add_hosted_options(execution: argparse.ArgumentParser, *, profiles: bool = False) -> None:
    add_client_options(execution, profiles=profiles)
    execution.add_argument("--allow-provider-transfer", action="store_true")


def add_binary_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("--codex-bin", help="Path to a trusted native Codex ELF binary.")
    command.add_argument("--claude-bin", help="Path to a trusted native Claude Code ELF binary.")


def add_review_mode(command: argparse.ArgumentParser) -> None:
    preset = command.add_mutually_exclusive_group()
    preset.add_argument("--mode", choices=tuple(PROFILES),
                        help="Review effort preset (light or deep); explicit budget options override it.")
    preset.add_argument("--profile", type=Path,
                        help="Explicit trusted custom review profile JSON; does not authorize execution.")


def read_custom_profile(args: argparse.Namespace) -> CustomReviewProfile | None:
    return load_review_profile(args.profile) if args.profile is not None else None


def mode_name(args: argparse.Namespace, custom: CustomReviewProfile | None) -> str | None:
    return custom.base_mode if custom is not None else args.mode


def profile_summary(args: argparse.Namespace, custom: CustomReviewProfile | None, key: bytes) -> dict:
    mode = mode_name(args, custom)
    if mode is None:
        return {}
    return {"review_profile": mode, **({"custom_profile": custom.reference(key).summary()} if custom else {})}



def check_profile_approval(
    args: argparse.Namespace, reference: ProfileReference | None,
) -> None:
    """An optional pin catches profile drift before any live provider transfer."""
    approved = args.approved_profile
    if approved is not None and (args.dry_run or reference is None
                                  or not hmac.compare_digest(approved.encode("utf-8"),
                                                             reference.profile_hmac_sha256.encode("ascii"))):
        raise DetectorInputError("custom profile approval requires the exact live profile fingerprint")

def mode_default(
    args: argparse.Namespace, option: str, profile_field: str, legacy: int,
    custom: CustomReviewProfile | None = None,
) -> int:
    value = getattr(args, option)
    if value is not None:
        return value
    if custom is not None:
        return getattr(custom.budgets, profile_field)
    return getattr(PROFILES[args.mode], profile_field) if args.mode is not None else legacy
