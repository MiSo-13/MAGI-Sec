"""Offline artifact/source scope declarations for SAST and SCA import."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.review import ReviewInputError, decode_object

SCOPE_SCHEMA = "magi-artifact-scope/1"
MAX_ASSETS = 512


def opaque_text(value: object, *, maximum: int = 4096) -> str:
    if (
        not isinstance(value, str) or not value.strip() or len(value) > maximum
        or any(ord(char) < 32 or 127 <= ord(char) <= 159 or 0xD800 <= ord(char) <= 0xDFFF for char in value)
    ):
        raise DetectorInputError("invalid scan identity field")
    return value


def relative_path(value: object, *, root_allowed: bool = False) -> str:
    """Normalize only relative POSIX paths without filesystem lookup."""
    path = opaque_text(value)
    while path.startswith("./"):
        path = path[2:]
    if path == "." and root_allowed:
        return "."
    if path.endswith("/") and root_allowed:
        path = path.removesuffix("/")
    if (
        not path or path.startswith("/") or "\\" in path or ":" in path
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        raise DetectorInputError("source path must be a safe relative POSIX path")
    return path


@dataclass(frozen=True, slots=True)
class ArtifactAsset:
    asset_id: str
    selector: str
    artifact_type: str | None = None


@dataclass(frozen=True, slots=True)
class ArtifactScope:
    scope_id: str
    authorization_ref: str
    kind: str
    assets: tuple[ArtifactAsset, ...]
    manifest_sha256: str

    def source_asset(self, path: str) -> str | None:
        for asset in self.assets:
            if asset.selector == "." or path == asset.selector or path.startswith(asset.selector + "/"):
                return asset.asset_id
        return None

    def artifact_asset(self, name: str, artifact_type: str) -> str | None:
        return next(
            (asset.asset_id for asset in self.assets
             if asset.selector == name and asset.artifact_type == artifact_type),
            None,
        )


def _overlap(a: str, b: str) -> bool:
    return a == "." or b == "." or a == b or a.startswith(b + "/") or b.startswith(a + "/")


def parse_artifact_scope(raw: bytes, kind: str) -> ArtifactScope:
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise DetectorInputError("invalid artifact scope manifest") from exc
    if (
        set(data) != {"schema_version", "scope_id", "authorization_ref", "kind", "assets"}
        or data["schema_version"] != SCOPE_SCHEMA
        or data["kind"] != kind or kind not in ("source", "artifact")
        or not isinstance(data["assets"], list) or not 1 <= len(data["assets"]) <= MAX_ASSETS
    ):
        raise DetectorInputError("invalid artifact scope manifest")
    assets: list[ArtifactAsset] = []
    aliases: set[str] = set()
    for entry in data["assets"]:
        expected = {"asset_id", "path_prefix"} if kind == "source" else {
            "asset_id", "artifact_name", "artifact_type",
        }
        if not isinstance(entry, dict) or set(entry) != expected:
            raise DetectorInputError("invalid artifact scope asset")
        alias = safe_label(entry["asset_id"])
        if alias in aliases:
            raise DetectorInputError("duplicate asset alias")
        aliases.add(alias)
        if kind == "source":
            selector = relative_path(entry["path_prefix"], root_allowed=True)
            if any(_overlap(selector, asset.selector) for asset in assets):
                raise DetectorInputError("overlapping source scope prefixes")
            assets.append(ArtifactAsset(alias, selector))
        else:
            selector = opaque_text(entry["artifact_name"])
            artifact_type = safe_label(entry["artifact_type"])
            if any((selector, artifact_type) == (a.selector, a.artifact_type) for a in assets):
                raise DetectorInputError("duplicate artifact scope selector")
            assets.append(ArtifactAsset(alias, selector, artifact_type))
    return ArtifactScope(
        safe_label(data["scope_id"]), safe_label(data["authorization_ref"]), kind,
        tuple(assets), hashlib.sha256(raw).hexdigest(),
    )
