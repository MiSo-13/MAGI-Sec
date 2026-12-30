"""Shared private identity primitives for detector evidence adapters."""

from __future__ import annotations

import hashlib
import hmac
import json
import re

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class DetectorInputError(ValueError):
    """Bounded detector input or scope validation failed."""


def safe_label(value: object) -> str:
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise DetectorInputError("invalid scope or asset label")
    return value


def parse_fingerprint_key(value: str | None) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise DetectorInputError("MAGI_EVIDENCE_HMAC_KEY must be 64 hexadecimal characters")
    return bytes.fromhex(value)


def fingerprint(key: bytes, *parts: object) -> str:
    """Domain-separated HMAC of sensitive identity fields; preserve no raw value."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid fingerprint key")
    return hmac.new(
        key, json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
