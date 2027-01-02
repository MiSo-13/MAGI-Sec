"""Offline artifact/source scope declarations for SAST and SCA import."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.review import ReviewInputError, decode_object
from magi_sec.local_filesystem import is_portable_filename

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


def windows_relative_path(value: object, *, root_allowed: bool = False) -> str:
    """Normalize explicitly declared Windows report paths, never access files.

    Retain exact case; reject drive/UNC/device paths, traversal and ambiguous
    filenames. Default POSIX imports continue rejecting backslashes.
    """
    path = relative_path(opaque_text(value).replace("\\", "/"), root_allowed=root_allowed)
    if path != "." and not all(is_portable_filename(part) for part in path.split("/")):
        raise DetectorInputError("source path must be an ordinary Windows-relative path")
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
    path_style: str = "posix"

    def report_path(self, value: object) -> str:
        if self.path_style == "windows-relative":
            return windows_relative_path(value)
        return relative_path(value)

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
    required = {"schema_version", "scope_id", "authorization_ref", "kind", "assets"}
    optional = {"path_style"} if kind == "source" else set()
    if (
        not required <= data.keys() or not data.keys() <= required | optional
        or data["schema_version"] != SCOPE_SCHEMA
        or data["kind"] != kind or kind not in ("source", "artifact")
        or not isinstance(data["assets"], list) or not 1 <= len(data["assets"]) <= MAX_ASSETS
    ):
        raise DetectorInputError("invalid artifact scope manifest")
    path_style = data.get("path_style", "posix")
    if path_style not in ("posix", "windows-relative"):
        raise DetectorInputError("unsupported source path style")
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
            if path_style == "windows-relative":
                selector = windows_relative_path(entry["path_prefix"], root_allowed=True)
                # Do not permit two aliases for case variants of the same
                # Windows directory. Actual report matching stays exact-case.
                overlapping = any(_overlap(selector.casefold(), asset.selector.casefold()) for asset in assets)
            else:
                selector = relative_path(entry["path_prefix"], root_allowed=True)
                overlapping = any(_overlap(selector, asset.selector) for asset in assets)
            if overlapping:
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
        tuple(assets), hashlib.sha256(raw).hexdigest(), path_style,
    )
