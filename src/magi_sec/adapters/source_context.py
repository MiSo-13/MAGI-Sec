"""Minimized, sealed source context from an explicitly approved snapshot.

Graph suggestions are untrusted coordinates, never executable arguments or
source bytes. Only the operator's snapshot inventory is opened.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.review import MAX_INPUT_BYTES, ReviewInputError, decode_object

from .artifact_scope import ArtifactScope, relative_path
from .document_io import write_new_document
from .source_snapshot import (
    MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, SnapshotFile, _parse_snapshot, verify_source_snapshot,
)

SELECTION_SCHEMA = "magi-source-selection/1"
CONTEXT_SCHEMA = "magi-source-context/1"
MAX_RANGES = 64
MAX_LINES = 1000
DEFAULT_SOURCE_BYTES = 16 * 1024
MAX_SOURCE_BYTES = 32 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, order=True, slots=True)
class LineRange:
    path: str
    start_line: int
    end_line: int


@dataclass(frozen=True, slots=True)
class ContextSlice:
    path: str
    start_line: int
    end_line: int
    source: str


@dataclass(frozen=True, slots=True)
class SourceContext:
    scope_id: str
    snapshot_hmac_sha256: str
    snapshot_files: int
    snapshot_bytes: int
    complete_selection: bool
    slices: tuple[ContextSlice, ...]
    context_hmac_sha256: str

    @property
    def selected_bytes(self) -> int:
        return sum(len(item.source.encode("utf-8")) for item in self.slices)

    def document(self) -> dict:
        return {"schema_version": CONTEXT_SCHEMA, **asdict(self)}

    def summary(self) -> dict:
        return {"schema_version": CONTEXT_SCHEMA, "scope_id": self.scope_id,
                "context_hmac_sha256": self.context_hmac_sha256,
                "snapshot_hmac_sha256": self.snapshot_hmac_sha256,
                "snapshot_files": self.snapshot_files, "snapshot_bytes": self.snapshot_bytes,
                "selected_files": len({item.path for item in self.slices}),
                "selected_ranges": len(self.slices), "selected_bytes": self.selected_bytes,
                "selected_lines": sum(item.end_line - item.start_line + 1 for item in self.slices),
                "complete_selection": self.complete_selection, "coverage": "NOT_ATTESTED"}


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def _seal(body: dict, key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DetectorInputError("invalid context fingerprint key")
    return hmac.new(key, b"magi-source-context/1\0" + _canonical(body), hashlib.sha256).hexdigest()


def _range(path: object, start: object, end: object) -> LineRange:
    path = relative_path(path)
    if (len(path) > 512 or type(start) is not int or type(end) is not int
            or not 1 <= start <= end <= MAX_FILE_BYTES):
        raise DetectorInputError("invalid source context coordinates")
    return LineRange(path, start, end)


def parse_range_args(values: list[str]) -> tuple[LineRange, ...]:
    ranges = []
    if not 1 <= len(values) <= MAX_RANGES:
        raise DetectorInputError("invalid source context range count")
    for value in values:
        match = re.fullmatch(r"(.+):([0-9]{1,6})-([0-9]{1,6})", value)
        if not match:
            raise DetectorInputError("source range must be path:start-end")
        ranges.append(_range(match[1], int(match[2]), int(match[3])))
    return tuple(ranges)


def parse_selection(raw: bytes) -> tuple[LineRange, ...]:
    """Portable graph/manual selection; deliberately no third-party query format."""
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise DetectorInputError("invalid source selection document") from exc
    if (set(data) != {"schema_version", "ranges"} or data["schema_version"] != SELECTION_SCHEMA
            or not isinstance(data["ranges"], list) or not 1 <= len(data["ranges"]) <= MAX_RANGES):
        raise DetectorInputError("invalid source selection document")
    ranges = []
    for row in data["ranges"]:
        if not isinstance(row, dict) or set(row) != {"path", "start_line", "end_line"}:
            raise DetectorInputError("invalid source selection fields")
        ranges.append(_range(row["path"], row["start_line"], row["end_line"]))
    return tuple(ranges)


def _merged(ranges: tuple[LineRange, ...]) -> tuple[LineRange, ...]:
    if not 1 <= len(ranges) <= MAX_RANGES:
        raise DetectorInputError("invalid source context range count")
    merged: list[LineRange] = []
    for item in sorted(ranges):
        item = _range(item.path, item.start_line, item.end_line)
        if merged and merged[-1].path == item.path and item.start_line <= merged[-1].end_line + 1:
            before = merged[-1]
            merged[-1] = LineRange(before.path, before.start_line, max(before.end_line, item.end_line))
        else:
            merged.append(item)
    if sum(item.end_line - item.start_line + 1 for item in merged) > MAX_LINES:
        raise DetectorInputError("source context line limit exceeded")
    return tuple(merged)


def encode_context(context: SourceContext) -> bytes:
    return _canonical(context.document()) + b"\n"


def build_source_context(
    raw_snapshot: bytes, root: Path, scope: ArtifactScope, key: bytes,
    ranges: tuple[LineRange, ...], *, max_bytes: int = DEFAULT_SOURCE_BYTES,
) -> SourceContext:
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SOURCE_BYTES:
        raise DetectorInputError("invalid source context byte budget")
    snapshot = _parse_snapshot(raw_snapshot, scope, key)
    merged = _merged(ranges)
    files = {file.path: file for file in snapshot.files}
    by_file: dict[str, list[LineRange]] = {}
    for item in merged:
        if item.path not in files or item.end_line > files[item.path].line_count:
            raise DetectorInputError("source context range outside snapshot")
        by_file.setdefault(item.path, []).append(item)
    slices: list[ContextSlice] = []
    used = 0

    def capture(file: SnapshotFile, raw: bytes) -> None:
        nonlocal used
        if file.path not in by_file:
            return
        lines = raw.splitlines(keepends=True)
        for item in by_file[file.path]:
            selected = b"".join(lines[item.start_line - 1:item.end_line])
            used += len(selected)
            if used > max_bytes:
                raise DetectorInputError("source context byte budget exceeded")
            slices.append(ContextSlice(file.path, item.start_line, item.end_line, selected.decode("utf-8")))

    verify_source_snapshot(raw_snapshot, root, scope, key, on_verified_file=capture)
    complete = all(file.line_count == 0 or by_file.get(file.path) == [
        LineRange(file.path, 1, file.line_count)] for file in snapshot.files)
    body = {"schema_version": CONTEXT_SCHEMA, "scope_id": snapshot.scope_id,
            "snapshot_hmac_sha256": snapshot.snapshot_hmac_sha256,
            "snapshot_files": len(snapshot.files), "snapshot_bytes": snapshot.total_bytes,
            "complete_selection": complete, "slices": tuple(asdict(item) for item in slices)}
    context = SourceContext(snapshot.scope_id, snapshot.snapshot_hmac_sha256, len(snapshot.files),
                            snapshot.total_bytes, complete, tuple(slices), _seal(body, key))
    if len(encode_context(context)) > MAX_INPUT_BYTES:
        raise DetectorInputError("source context document size limit exceeded")
    return context


def load_source_context(raw: bytes, key: bytes) -> SourceContext:
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise DetectorInputError("invalid source context document") from exc
    if (set(data) != {"schema_version", "scope_id", "snapshot_hmac_sha256", "snapshot_files",
                      "snapshot_bytes", "complete_selection", "slices", "context_hmac_sha256"}
            or data["schema_version"] != CONTEXT_SCHEMA):
        raise DetectorInputError("invalid source context document")
    seal = data.pop("context_hmac_sha256")
    scope_id = safe_label(data["scope_id"])
    snapshot_digest = data["snapshot_hmac_sha256"]
    files, size, complete = data["snapshot_files"], data["snapshot_bytes"], data["complete_selection"]
    rows = data["slices"]
    if (not isinstance(seal, str) or not _DIGEST.fullmatch(seal)
            or not isinstance(snapshot_digest, str) or not _DIGEST.fullmatch(snapshot_digest)
            or type(files) is not int or not 1 <= files <= MAX_FILES
            or type(size) is not int or not 1 <= size <= MAX_TOTAL_BYTES or type(complete) is not bool
            or not isinstance(rows, list) or not 1 <= len(rows) <= MAX_RANGES):
        raise DetectorInputError("invalid source context metadata")
    slices, ranges = [], []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "start_line", "end_line", "source"}:
            raise DetectorInputError("invalid source context slice")
        item = _range(row["path"], row["start_line"], row["end_line"])
        text = row["source"]
        if (item.path != row["path"] or not isinstance(text, str)
                or any((ord(char) < 32 and char not in "\t\r\n") or 127 <= ord(char) <= 159
                       or 0xD800 <= ord(char) <= 0xDFFF for char in text)
                or len(text.encode("utf-8").splitlines()) != item.end_line - item.start_line + 1):
            raise DetectorInputError("invalid source context slice")
        ranges.append(item)
        slices.append(ContextSlice(item.path, item.start_line, item.end_line, text))
    if tuple(ranges) != _merged(tuple(ranges)) or len({item.path for item in ranges}) > files:
        raise DetectorInputError("invalid source context range inventory")
    context = SourceContext(scope_id, snapshot_digest, files, size, complete, tuple(slices), seal)
    if (not 1 <= context.selected_bytes <= min(size, MAX_SOURCE_BYTES)
            or (complete and context.selected_bytes != size)
            or not hmac.compare_digest(seal, _seal(data, key))):
        raise DetectorInputError("source context seal or budget mismatch")
    return context


def stage_graph_sources(raw_snapshot: bytes, root: Path, scope: ArtifactScope, key: bytes,
                        destination: Path) -> dict:
    """Optional private exact-file copy for an operator-managed local index."""
    if os.path.lexists(destination):
        raise DetectorInputError("graph staging directory already exists")
    captured: list[tuple[SnapshotFile, bytes]] = []
    snapshot = verify_source_snapshot(raw_snapshot, root, scope, key,
                                      on_verified_file=lambda file, raw: captured.append((file, raw)))
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        for file, raw in captured:
            output = destination / file.path
            output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_new_document(output, raw)
    except OSError:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return {**snapshot.summary(), "staged": True, "index_built": False}
