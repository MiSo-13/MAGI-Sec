"""Exact HTTP(S) origin scope and pseudonymous candidate identity."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import re
from urllib.parse import urlsplit

from magi_sec.application.review import ReviewInputError, decode_object

SCOPE_SCHEMA = "magi-nuclei-scope/1"
MAX_SCOPE_ASSETS = 512
MAX_URL_LENGTH = 8192
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class NucleiInputError(ValueError):
    """Input is not valid for the bounded offline import."""


class OriginConflict(NucleiInputError):
    """Nuclei identity fields disagree; do not infer redirect authorization."""


def safe_label(value: object) -> str:
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise NucleiInputError("invalid scope or asset label")
    return value


def _url_text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_URL_LENGTH
        or any(char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159
               or 0xD800 <= ord(char) <= 0xDFFF or char == "\\" for char in value)
    ):
        raise NucleiInputError("invalid URL identity")
    return value


def _host(value: str) -> str:
    # Zone IDs and percent-encoded hostnames are not portable origin identities.
    if "%" in value:
        raise NucleiInputError("invalid host identity")
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    try:
        # DNS trailing dot denotes the same fully qualified name.
        normalized = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise NucleiInputError("invalid host identity") from exc
    if (
        not normalized
        or len(normalized) > 253
        or not all(_DNS_LABEL.fullmatch(label) for label in normalized.split("."))
        or all(label.isdigit() for label in normalized.split("."))
    ):
        raise NucleiInputError("invalid host identity")
    return normalized


@dataclass(frozen=True, slots=True)
class Origin:
    scheme: str
    host: str
    port: int


def _authority(parts) -> tuple[str, int | None]:
    if (
        not parts.netloc
        or parts.username is not None
        or parts.password is not None
        or not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]@]+)(?::[0-9]+)?", parts.netloc)
    ):
        raise NucleiInputError("invalid URL authority")
    try:
        hostname = parts.hostname
        port = parts.port
        if hostname is None or port == 0:
            raise NucleiInputError("invalid URL authority")
        return _host(hostname), port
    except ValueError as exc:
        raise NucleiInputError("invalid URL authority") from exc


def http_url(value: object) -> tuple[Origin, str, tuple[str, ...]]:
    """Canonical origin; preserve exact path and parameter names for HMAC only."""
    raw = _url_text(value)
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise NucleiInputError("invalid URL identity") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise NucleiInputError("unsupported URL scheme")
    host, port = _authority(parts)
    if parts.path and not parts.path.startswith("/"):
        raise NucleiInputError("invalid URL path")
    # Query values and fragments are intentionally excluded from identity.
    names = parts.query.split("&") if parts.query else []
    if len(names) > 128:
        raise NucleiInputError("too many query parameters")
    parameters = tuple(sorted({entry.partition("=")[0] for entry in names if entry}))
    return Origin(scheme, host, port or (443 if scheme == "https" else 80)), parts.path or "/", parameters


def origin_only(value: object) -> Origin:
    raw = _url_text(value)
    origin, path, _ = http_url(raw)
    if path != "/" or "?" in raw or "#" in raw:
        raise NucleiInputError("scope must specify an exact origin without path/query/fragment")
    return origin


def target_identity(row: dict[str, object]) -> tuple[Origin, str, tuple[str, ...]]:
    """Resolve the matched URL and reject disagreeing scanner identity fields."""
    matched = row.get("matched-at")
    url = row.get("url")
    primary = matched if matched not in (None, "") else url
    origin, path, parameters = http_url(primary)
    for field, value in (("matched-at", matched), ("url", url), ("host", row.get("host"))):
        if value in (None, ""):
            continue
        raw = _url_text(value)
        if "://" in raw:
            other, _, _ = http_url(raw)
            if other != origin:
                raise OriginConflict("scanner origin fields disagree")
        else:
            # Host may be a bare authority; matched-at/url must be absolute.
            if field != "host":
                raise NucleiInputError("matched-at/url must be absolute")
            try:
                parts = urlsplit("//" + raw)
            except ValueError as exc:
                raise NucleiInputError("invalid host identity") from exc
            if parts.path or parts.query or parts.fragment:
                raise NucleiInputError("invalid host identity")
            host, port = _authority(parts)
            if host != origin.host or (port is not None and port != origin.port):
                raise OriginConflict("scanner origin fields disagree")
    return origin, path, parameters


@dataclass(frozen=True, slots=True)
class ScopeAsset:
    asset_id: str
    origin: Origin


@dataclass(frozen=True, slots=True)
class NucleiScope:
    scope_id: str
    authorization_ref: str
    assets: tuple[ScopeAsset, ...]
    manifest_sha256: str


def parse_scope(raw: bytes) -> NucleiScope:
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise NucleiInputError("invalid scope manifest") from exc
    if (
        set(data) != {"schema_version", "scope_id", "authorization_ref", "assets"}
        or data["schema_version"] != SCOPE_SCHEMA
        or not isinstance(data["assets"], list)
        or not 1 <= len(data["assets"]) <= MAX_SCOPE_ASSETS
    ):
        raise NucleiInputError("invalid scope manifest")
    assets = []
    origins, aliases = set(), set()
    for entry in data["assets"]:
        if not isinstance(entry, dict) or set(entry) != {"asset_id", "origin"}:
            raise NucleiInputError("invalid scope asset")
        origin = origin_only(entry["origin"])
        alias = safe_label(entry["asset_id"])
        if origin in origins or alias in aliases:
            raise NucleiInputError("duplicate origin or asset alias")
        origins.add(origin)
        aliases.add(alias)
        assets.append(ScopeAsset(alias, origin))
    return NucleiScope(
        safe_label(data["scope_id"]), safe_label(data["authorization_ref"]),
        tuple(assets), hashlib.sha256(raw).hexdigest(),
    )


def parse_fingerprint_key(value: str | None) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise NucleiInputError("MAGI_EVIDENCE_HMAC_KEY must be 64 hexadecimal characters")
    return bytes.fromhex(value)


def fingerprint(key: bytes, *parts: object) -> str:
    """Keyed stable identity; raw origin, path and parameter names never leave."""
    return hmac.new(
        key, json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
