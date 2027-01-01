"""Explicit operator-owned review presets; never execution or authorization files."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review import decode_object
from magi_sec.application.review_profiles import PROFILES, ReviewProfile

from .artifact_codec import HEX_DIGEST, canonical_json, keyed_digest
from .document_io import read_document
from .git_diff_context import MAX_DIFF_SURROUNDING_LINES
from .hosted_batch import MAX_SECONDS, MAX_SESSIONS
from .source_context import MAX_SOURCE_BYTES
from .source_review_plan import MAX_PROMPT_BYTES, MAX_SURROUNDING_LINES

PROFILE_SCHEMA = "magi-review-profile/1"
SELECTIONS = ("triage", "all", "explicit")
ROLES = ("analyzer", "verifier", "auditor")

# Use the existing execution/selection ceilings rather than creating a second
# configurable authority. Explicit CLI options are still checked by each runner.
_BOUNDS = {
    "max_sessions": (3, MAX_SESSIONS),
    "max_seconds": (1, MAX_SECONDS),
    "session_timeout": (1, 300),
    "source_bytes": (1, MAX_SOURCE_BYTES),
    "diff_lines": (0, MAX_DIFF_SURROUNDING_LINES),
    "review_lines": (0, MAX_SURROUNDING_LINES),
    "prompt_bytes": (1, MAX_PROMPT_BYTES),
}


@dataclass(frozen=True, slots=True)
class ProfileReference:
    profile_id: str
    base_mode: str
    profile_hmac_sha256: str

    def __post_init__(self) -> None:
        safe_label(self.profile_id)
        if (not isinstance(self.base_mode, str) or self.base_mode not in PROFILES
                or not isinstance(self.profile_hmac_sha256, str)
                or not HEX_DIGEST.fullmatch(self.profile_hmac_sha256)):
            raise DetectorInputError("invalid custom profile reference")

    def summary(self) -> dict:
        return {"profile_id": self.profile_id, "profile_hmac_sha256": self.profile_hmac_sha256}


@dataclass(frozen=True, slots=True)
class CustomReviewProfile:
    profile_id: str
    base_mode: str
    budgets: ReviewProfile
    selection: str
    client: Client
    roles: dict[str, Client]
    models: dict[Client, str]

    def document(self) -> dict:
        """Normalized, reproducible file content including inherited defaults."""
        return {
            "schema_version": PROFILE_SCHEMA,
            "profile_id": self.profile_id,
            "base_mode": self.base_mode,
            "budgets": asdict(self.budgets),
            "selection": self.selection,
            "client": self.client.value,
            "roles": {role: client.value for role, client in self.roles.items()},
            "models": {client.value: model for client, model in self.models.items()},
        }

    def reference(self, key: bytes) -> ProfileReference:
        return ProfileReference(self.profile_id, self.base_mode,
                                keyed_digest(key, b"review-profile/1", canonical_json(self.document())))


def _client(value: object) -> Client:
    if not isinstance(value, str) or value not in tuple(Client):
        raise DetectorInputError("unsupported custom profile client")
    return Client(value)


def parse_review_profile(raw: bytes) -> CustomReviewProfile:
    data = decode_object(raw)
    required = {"schema_version", "profile_id", "base_mode"}
    optional = {"budgets", "selection", "client", "roles", "models"}
    if (not required <= data.keys() or not data.keys() <= required | optional
            or data["schema_version"] != PROFILE_SCHEMA):
        raise DetectorInputError("invalid custom review profile schema or fields")
    ident = safe_label(data["profile_id"])
    mode = data["base_mode"]
    if not isinstance(mode, str) or mode not in PROFILES:
        raise DetectorInputError("unsupported custom profile base mode")
    overrides = data.get("budgets", {})
    if not isinstance(overrides, dict) or not overrides.keys() <= _BOUNDS.keys():
        raise DetectorInputError("invalid custom profile budget fields")
    for field, value in overrides.items():
        lower, upper = _BOUNDS[field]
        if type(value) is not int or not lower <= value <= upper:
            raise DetectorInputError("custom profile budget out of bounds")
    selection = data.get("selection", "triage" if mode == "light" else "all")
    if not isinstance(selection, str) or selection not in SELECTIONS:
        raise DetectorInputError("invalid custom profile selection")
    client = _client(data.get("client", Client.CODEX.value))
    roles = data.get("roles", {})
    if not isinstance(roles, dict) or not roles.keys() <= set(ROLES):
        raise DetectorInputError("invalid custom profile role fields")
    role_clients = {role: _client(value) for role, value in roles.items()}
    models = data.get("models", {})
    if not isinstance(models, dict) or not models.keys() <= {item.value for item in Client}:
        raise DetectorInputError("invalid custom profile model fields")
    model_ids = {}
    for name, model in models.items():
        provider = Client(name)
        if not isinstance(model, str):
            raise DetectorInputError("invalid custom profile model")
        try:
            ParticipantConfig(provider, model)
        except ValueError as exc:
            raise DetectorInputError("invalid custom profile model") from exc
        model_ids[provider] = model
    return CustomReviewProfile(ident, mode, replace(PROFILES[mode], **overrides),
                               selection, client, role_clients, model_ids)


def load_review_profile(path: Path) -> CustomReviewProfile:
    return parse_review_profile(read_document(path))


def default_review_profile(ident: str, mode: str, client: Client) -> CustomReviewProfile:
    """Create a validated starter profile, without touching the filesystem."""
    return parse_review_profile(canonical_json({
        "schema_version": PROFILE_SCHEMA, "profile_id": ident, "base_mode": mode, "client": client.value,
    }))
