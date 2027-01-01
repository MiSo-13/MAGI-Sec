"""Read bounded operator-generated Git patches as source selection hints.

No Git invocation, checkout, patch application, or path opened from a diff.
The approved snapshot supplies all source bytes; new-side lines are checked
against its verified current files before creating a partial source context.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import re

from magi_sec.application.detector_identity import DetectorInputError

from .artifact_codec import keyed_digest
from .artifact_scope import ArtifactScope, relative_path
from .document_io import open_regular_document
from .source_context import (
    CONTEXT_SCHEMA, DEFAULT_SOURCE_BYTES, MAX_RANGES, MAX_SOURCE_BYTES, LineRange, SourceContext,
    _context_from_verified_files,
)
from .source_snapshot import SnapshotFile, _parse_snapshot, verify_source_snapshot
from .source_relations import (
    DEFAULT_RELATED_RANGES, DEFAULT_RELATION_DEPTH, expand_relation_context,
    parse_relation_hints, validate_relation_limits,
)

MAX_DIFF_BYTES = 2 * 1024 * 1024
MAX_DIFF_FILES = 256
MAX_DIFF_HUNKS = 1024
DEFAULT_DIFF_SURROUNDING_LINES = 3
MAX_DIFF_SURROUNDING_LINES = 50
_HUNK = re.compile(rb"@@ -([0-9]{1,7})(?:,([0-9]{1,7}))? \+([0-9]{1,7})(?:,([0-9]{1,7}))? @@(?: .*)?")
_INDEX = re.compile(rb"index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}(?: ([0-7]{6}))?")
_MODE = re.compile(rb"(old mode|new mode|new file mode|deleted file mode) ([0-7]{6})")
_REGULAR_MODES = (b"100644", b"100755")
_NO_NEWLINE = b"\\ No newline at end of file"


@dataclass(frozen=True, slots=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    new_lines: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class DiffFile:
    old_path: str | None
    new_path: str | None
    hunks: tuple[DiffHunk, ...]
    unsupported: bool = False
    metadata_changed: bool = False


def read_git_diff(path: Path) -> bytes:
    with open_regular_document(path) as stream:
        raw = stream.read(MAX_DIFF_BYTES + 1)
    if len(raw) > MAX_DIFF_BYTES:
        raise DetectorInputError("Git diff exceeds input size limit")
    return raw


def _header_path(line: bytes, prefix: bytes) -> str | None:
    """Decode Git's a/b path header, including UTF-8 octal quoting."""
    if line.endswith(b"\t"):
        line = line[:-1]  # Git can append a separator for names containing spaces.
    if line.startswith(b'"'):
        if not line.endswith(b'"') or len(line) < 2:
            raise DetectorInputError("invalid Git diff quoted path")
        value = bytearray()
        cursor = 1
        while cursor < len(line) - 1:
            byte = line[cursor]
            cursor += 1
            if byte == ord('"'):
                raise DetectorInputError("invalid Git diff quoted path")
            if byte != ord("\\"):
                value.append(byte)
                continue
            if cursor >= len(line) - 1:
                raise DetectorInputError("invalid Git diff quoted path")
            escape = line[cursor:cursor + 1]
            if escape in (b'"', b"\\"):
                value.extend(escape)
                cursor += 1
            else:
                digits = line[cursor:cursor + 3]
                if len(digits) != 3 or not re.fullmatch(rb"[0-3][0-7]{2}", digits):
                    raise DetectorInputError("unsupported Git diff path escape")
                value.append(int(digits, 8))
                cursor += 3
        line = bytes(value)
    if line == b"/dev/null":
        return None
    if not line.startswith(prefix):
        raise DetectorInputError("Git diff requires standard a/ and b/ path prefixes")
    try:
        value = line[len(prefix):].decode("utf-8")
    except UnicodeError as exc:
        raise DetectorInputError("Git diff requires UTF-8 source paths") from exc
    path = relative_path(value)
    if path != value or len(path) > 512:
        raise DetectorInputError("invalid Git diff relative path")
    return path


def _parse_hunks(lines: list[bytes]) -> tuple[DiffHunk, ...]:
    hunks = []
    cursor = 0
    old_end = new_end = 0
    while cursor < len(lines):
        if len(hunks) >= MAX_DIFF_HUNKS:
            raise DetectorInputError("Git diff hunk limit exceeded")
        match = _HUNK.fullmatch(lines[cursor])
        if match is None:
            raise DetectorInputError("invalid Git diff hunk header; use zero-context Git patch")
        a, ac, b, bc = match.groups()
        old_start, old_count = int(a), int(ac) if ac is not None else 1
        new_start, new_count = int(b), int(bc) if bc is not None else 1
        if ((old_count and old_start == 0) or (new_count and new_start == 0)
                or not (old_count or new_count)
                or max(old_start, old_count, new_start, new_count) > 10_000_000):
            raise DetectorInputError("invalid Git diff hunk coordinates")
        old_index = old_start - int(old_count > 0)
        new_index = new_start - int(new_count > 0)
        if old_index < old_end or new_index < new_end:
            raise DetectorInputError("overlapping or unordered Git diff hunks")
        old_end, new_end = old_index + old_count, new_index + new_count
        cursor += 1
        removed = 0
        added: list[bytes] = []
        previous = b""
        while cursor < len(lines) and not lines[cursor].startswith(b"@@ "):
            line = lines[cursor]
            cursor += 1
            if line == _NO_NEWLINE:
                if previous not in (b"+", b"-"):
                    raise DetectorInputError("invalid Git diff newline marker")
                if previous == b"+":
                    added[-1] = added[-1][:-1]
                previous = b""
            elif line.startswith(b"-"):
                removed += 1
                previous = b"-"
            elif line.startswith(b"+"):
                added.append(line[1:] + b"\n")
                previous = b"+"
            else:
                raise DetectorInputError("Git diff contains unsupported hunk data; use --unified=0")
            if removed > old_count or len(added) > new_count:
                raise DetectorInputError("Git diff hunk line count mismatch")
        if removed != old_count or len(added) != new_count:
            raise DetectorInputError("Git diff hunk line count mismatch")
        hunks.append(DiffHunk(old_start, old_count, new_start, new_count, tuple(added)))
    if not hunks:
        raise DetectorInputError("missing Git diff hunks")
    return tuple(hunks)


def _parse_file(lines: list[bytes]) -> DiffFile:
    cursor = 0
    metadata_changed = False
    unsupported_mode = False
    while cursor < len(lines):
        line = lines[cursor]
        index, mode = _INDEX.fullmatch(line), _MODE.fullmatch(line)
        if index is not None:
            file_mode = index.group(1)
            unsupported_mode |= file_mode is not None and file_mode not in _REGULAR_MODES
        elif mode is not None:
            kind, file_mode = mode.groups()
            metadata_changed |= kind in (b"old mode", b"new mode")
            unsupported_mode |= file_mode not in _REGULAR_MODES
        else:
            break
        cursor += 1
    remainder = lines[cursor:]
    if not remainder and cursor:
        # Mode-only and empty-file changes have no hunk to select.
        return DiffFile(None, None, (), unsupported=True, metadata_changed=metadata_changed)
    if len(remainder) == 1 and remainder[0].startswith(b"Binary files ") and remainder[0].endswith(b" differ"):
        return DiffFile(None, None, (), unsupported=True, metadata_changed=metadata_changed)
    if (len(remainder) < 3 or not remainder[0].startswith(b"--- ")
            or not remainder[1].startswith(b"+++ ")):
        raise DetectorInputError("unsupported Git diff section; use standard zero-context patch without renames")
    old_path = _header_path(remainder[0][4:], b"a/")
    new_path = _header_path(remainder[1][4:], b"b/")
    if ((old_path is None and new_path is None)
            or (old_path is not None and new_path is not None and old_path != new_path)):
        raise DetectorInputError("Git diff rename or invalid path pair; use --no-renames")
    hunks = _parse_hunks(remainder[2:])
    if ((new_path is None and any(h.new_count or h.new_start for h in hunks))
            or (old_path is None and any(h.old_count or h.old_start for h in hunks))):
        raise DetectorInputError("invalid Git diff added or deleted file hunks")
    return DiffFile(old_path, new_path, hunks, unsupported_mode, metadata_changed)


def parse_git_diff(raw: bytes) -> tuple[DiffFile, ...]:
    """Parse an ordinary Git --unified=0 patch; not a provenance verifier."""
    if not isinstance(raw, bytes) or len(raw) > MAX_DIFF_BYTES:
        raise DetectorInputError("Git diff exceeds input size limit")
    if not raw:
        return ()
    if not raw.endswith(b"\n") or b"\0" in raw:
        raise DetectorInputError("Git diff must be a complete text patch")
    files = []
    section: list[bytes] | None = None
    seen: set[str] = set()
    hunk_count = 0

    def finish() -> None:
        nonlocal hunk_count
        if len(files) >= MAX_DIFF_FILES:
            raise DetectorInputError("Git diff file limit exceeded")
        item = _parse_file(section or [])
        path = item.new_path or item.old_path
        if path is not None:
            if path in seen:
                raise DetectorInputError("duplicate Git diff file section")
            seen.add(path)
        hunk_count += len(item.hunks)
        if hunk_count > MAX_DIFF_HUNKS:
            raise DetectorInputError("Git diff hunk limit exceeded")
        files.append(item)

    # Git patch records are LF-terminated; a CR belonging to a CRLF source
    # line must remain in the line data used for the new-side byte check.
    for line in raw.split(b"\n")[:-1]:
        if line.startswith(b"diff --git "):
            if section is not None:
                finish()
            section = []
        elif section is None:
            raise DetectorInputError("Git diff requires standard file headers")
        else:
            section.append(line)
    if section is not None:
        finish()
    return tuple(files)


def _file_ranges(file: DiffFile, raw: bytes, surrounding: int) -> tuple[LineRange, ...]:
    # Git counts LF-separated lines; the existing snapshot also recognizes CR.
    # Reject bare-CR files rather than applying ambiguous coordinates.
    if b"\r" in raw.replace(b"\r\n", b""):
        raise DetectorInputError("Git diff source line endings do not match snapshot coordinates")
    lines = raw.splitlines(keepends=True)
    if file.new_path is None:
        raise DetectorInputError("Git diff cannot select deleted file")
    ranges = []
    for hunk in file.hunks:
        if hunk.new_count:
            start = hunk.new_start
            end = start + hunk.new_count - 1
            if end > len(lines) or tuple(lines[start - 1:end]) != hunk.new_lines:
                raise DetectorInputError("Git diff new-side lines do not match current snapshot")
        else:
            # A deletion has no new lines. Select adjacent surviving lines,
            # not the removed text. At a file boundary just one side exists.
            boundary = hunk.new_start
            if boundary > len(lines):
                raise DetectorInputError("Git diff deletion boundary outside current snapshot")
            if not lines:
                continue
            start, end = max(1, boundary), min(len(lines), boundary + 1)
        ranges.append(LineRange(file.new_path, max(1, start - surrounding), min(len(lines), end + surrounding)))
    return tuple(ranges)


def build_git_diff_context(
    raw_diff: bytes, raw_snapshot: bytes, root: Path, scope: ArtifactScope, key: bytes, *,
    surrounding_lines: int = DEFAULT_DIFF_SURROUNDING_LINES, max_bytes: int = DEFAULT_SOURCE_BYTES,
    raw_relations: bytes | None = None, relation_depth: int = DEFAULT_RELATION_DEPTH,
    max_related_ranges: int = DEFAULT_RELATED_RANGES,
) -> tuple[SourceContext | None, dict]:
    """Produce only current approved slices; never infer full review coverage."""
    if (type(surrounding_lines) is not int or not 0 <= surrounding_lines <= MAX_DIFF_SURROUNDING_LINES
            or type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SOURCE_BYTES):
        raise DetectorInputError("invalid Git diff context budget")
    files = parse_git_diff(raw_diff)
    snapshot = _parse_snapshot(raw_snapshot, scope, key)
    hints = None
    if raw_relations is not None:
        validate_relation_limits(relation_depth, max_related_ranges)
        hints = parse_relation_hints(raw_relations, snapshot, key)
    approved = {file.path for file in snapshot.files}
    counts = Counter(patch_files=len(files), patch_hunks=sum(len(item.hunks) for item in files),
                     selected_hunks=0, deletion_only_hunks=0, deleted_files=0, unsupported_files=0,
                     out_of_scope_files=0, outside_snapshot_files=0,
                     empty_current_files=0, metadata_changed_files=0)
    selected = {}
    for file in files:
        if file.metadata_changed:
            counts["metadata_changed_files"] += 1
        if file.unsupported:
            counts["unsupported_files"] += 1
        elif file.new_path is None:
            counts["deleted_files"] += 1
        elif scope.source_asset(file.new_path) is None:
            counts["out_of_scope_files"] += 1
        elif file.new_path not in approved:
            counts["outside_snapshot_files"] += 1
        else:
            selected[file.new_path] = file
    captured: dict[str, bytes] = {}

    capture_paths = set(selected)
    if hints is not None:
        capture_paths.update(node.path for edge in hints.edges for node in (edge.source, edge.target))

    def capture(item: SnapshotFile, raw: bytes) -> None:
        if item.path in capture_paths:
            captured[item.path] = raw

    verify_source_snapshot(raw_snapshot, root, scope, key, on_verified_file=capture)
    ranges: list[LineRange] = []
    for path, file in selected.items():
        rows = _file_ranges(file, captured[path], surrounding_lines)
        counts["deletion_only_hunks"] += sum(hunk.new_count == 0 for hunk in file.hunks)
        if not rows:
            counts["empty_current_files"] += 1
            continue
        counts["selected_hunks"] += len(rows)
        ranges.extend(rows)
        if len(ranges) > MAX_RANGES:
            raise DetectorInputError("Git diff context range limit exceeded")
    context = (_context_from_verified_files(
        snapshot, captured, key, tuple(ranges), max_bytes=max_bytes, allow_complete_selection=False,
    ) if ranges else None)
    relation_summary = {}
    if hints is not None:
        context, relation_summary = expand_relation_context(
            snapshot, captured, key, context, hints, depth=relation_depth,
            max_related_ranges=max_related_ranges, max_bytes=max_bytes,
        )
    warnings = context is None or bool(relation_summary.get("relation_warnings")) or any(counts[name] for name in (
        "deleted_files", "unsupported_files", "out_of_scope_files", "outside_snapshot_files",
        "empty_current_files", "metadata_changed_files", "deletion_only_hunks",
    ))
    summary = {
        **(context.summary() if context is not None else {
            "scope_id": snapshot.scope_id, "snapshot_hmac_sha256": snapshot.snapshot_hmac_sha256,
            "snapshot_files": len(snapshot.files), "snapshot_bytes": snapshot.total_bytes,
            "selected_files": 0, "selected_ranges": 0, "selected_lines": 0, "selected_bytes": 0,
            "complete_selection": False,
        }),
        "schema_version": "magi-git-diff-context-summary/1",
        "context_schema_version": CONTEXT_SCHEMA,
        "selection_mode": "GIT_DIFF_RELATIONS" if hints is not None else "GIT_DIFF",
        "diff_hmac_sha256": keyed_digest(key, b"source-git-diff/1", raw_diff),
        "diff_counts": dict(counts),
        "surrounding_lines": surrounding_lines,
        "context_written": context is not None,
        "diff_provenance_verified": False,
        "coverage": "NOT_ATTESTED",
        "has_warnings": warnings,
        **relation_summary,
    }
    return context, summary
