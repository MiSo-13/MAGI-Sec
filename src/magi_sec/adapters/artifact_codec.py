"""Canonical encoding, artifact digests and bounded sealed-document reads."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import re

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError

from .document_io import open_regular_document

HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def canonical_json(data: object) -> bytes:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def keyed_digest(key: bytes, domain: bytes, raw: bytes) -> str:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid assessment fingerprint key")
    digest = hmac.new(key, domain + b"\0", hashlib.sha256)
    digest.update(raw)
    return digest.hexdigest()


def read_assessment_document(path: Path, limit: int) -> bytes:
    with open_regular_document(path) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ReviewInputError("assessment document size limit exceeded")
    return raw
