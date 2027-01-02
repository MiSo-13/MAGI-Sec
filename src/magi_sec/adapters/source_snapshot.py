"""Private, bounded source inventory and current-byte verification.

Source snapshots contain explicitly approved relative filenames and keyed
digests, never source bytes. No discovery walk, subprocess or network access.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

from magi_sec.application.detector_identity import DetectorInputError, fingerprint
from magi_sec.application.review import MAX_INPUT_BYTES, ReviewInputError, decode_object

from .artifact_codec import canonical_json
from .artifact_scope import ArtifactScope, relative_path

SNAPSHOT_SCHEMA = "magi-source-snapshot/1"
MAX_SNAPSHOT_BYTES = MAX_INPUT_BYTES
MAX_FILES = 128
MAX_FILE_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_PATH_CHARS = 512
MAX_DIRECTORY_ENTRIES = 100_000
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SUFFIXES = frozenset({
    ".py", ".pyi", ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".cs", ".go", ".rs", ".c",
    ".cpp", ".cc", ".h", ".hpp", ".php", ".rb", ".swift", ".sql", ".sh",
    ".yaml", ".yml", ".json", ".toml", ".xml", ".ini", ".properties",
    ".conf", ".html", ".css", ".vue", ".svelte", ".tf",
})
_BLOCKED_PARTS = frozenset({
    "node_modules", "vendor", "venv", "__pycache__", "site-packages",
    "secrets", "secret", "credentials", "credential", "private-keys",
    "logs", "log", "dumps", "cache",
})
_CONFIG_SUFFIXES = frozenset({".yaml", ".yml", ".json", ".toml", ".xml", ".ini", ".properties", ".conf"})
_BLOCKED_NAME = re.compile(r"(?:^|[._-])(?:secret|secrets|credential|credentials|"
                           r"password|passwords|private[._-]?key|token|tokens)(?:[._-]|$)", re.I)


@dataclass(frozen=True, slots=True)
class SnapshotFile:
    path: str
    asset_id: str
    size: int
    line_count: int
    content_hmac_sha256: str


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    scope_id: str
    authorization_ref: str
    scope_hmac_sha256: str
    files: tuple[SnapshotFile, ...]
    snapshot_hmac_sha256: str

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)

    def document(self) -> dict:
        return {"schema_version": SNAPSHOT_SCHEMA, **asdict(self)}

    def summary(self) -> dict:
        # Never print paths or individual file digests to stdout.
        return {
            "schema_version": SNAPSHOT_SCHEMA,
            "scope_id": self.scope_id,
            "snapshot_hmac_sha256": self.snapshot_hmac_sha256,
            "file_count": len(self.files),
            "total_bytes": self.total_bytes,
            "coverage": "NOT_ATTESTED",
        }


def _seal(key: bytes, data: dict) -> str:
    return hmac.new(key, b"magi-source-snapshot/1\0" + canonical_json(data), hashlib.sha256).hexdigest()


def _scope_binding(scope: ArtifactScope, key: bytes) -> str:
    if scope.kind != "source":
        raise DetectorInputError("source snapshot requires source scope")
    if scope.path_style != "posix":
        raise DetectorInputError("source snapshot requires POSIX paths")
    return fingerprint(key, "source-snapshot-scope/1", scope.manifest_sha256)


def _approved_path(value: object, scope: ArtifactScope) -> tuple[str, str]:
    path = relative_path(value)
    parts = path.split("/")
    name = parts[-1]
    filename = PurePosixPath(name)
    suffix = filename.suffix.lower()
    if (len(path) > MAX_PATH_CHARS or len(parts) > 32
            or any(part.startswith(".") or part.casefold() in _BLOCKED_PARTS for part in parts)
            or filename.stem.casefold() in _BLOCKED_PARTS
            or (suffix in _CONFIG_SUFFIXES and _BLOCKED_NAME.search(name))
            or (suffix not in _SUFFIXES and name not in ("Dockerfile", "Makefile"))):
        raise DetectorInputError("source snapshot path is excluded or unsupported")
    asset = scope.source_asset(path)
    if asset is None:
        raise DetectorInputError("source snapshot file outside approved scope")
    return path, asset


def _directory_flags() -> int:
    # The read boundary depends on descriptor-relative no-follow opens.
    if (sys.platform not in ("linux", "darwin") or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd or os.stat not in os.supports_follow_symlinks
            or any(not hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK"))
            or (sys.platform == "darwin" and os.scandir not in os.supports_fd)):
        raise DetectorInputError("source snapshot requires Linux or macOS descriptor-relative no-follow support")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(slots=True)
class _NameLookup:
    # macOS volumes can resolve different case/Unicode spellings to the same
    # inode. The approved POSIX scope is exact-case. Check directory entry
    # names (not other file contents) by descriptor before and after each open.
    # A single shared budget prevents unbounded directory enumeration.
    remaining: int = MAX_DIRECTORY_ENTRIES

    def require_exact(self, fd: int, name: str) -> None:
        if sys.platform != "darwin":
            return
        # An independent directory description avoids a shared iteration offset
        # across repeated checks of the same retained directory descriptor.
        scan_fd = os.open(".", _directory_flags(), dir_fd=fd)
        try:
            with os.scandir(scan_fd) as entries:
                for entry in entries:
                    self.remaining -= 1
                    if self.remaining < 0:
                        raise DetectorInputError("source snapshot directory lookup budget exceeded")
                    if entry.name == name:
                        return
        finally:
            os.close(scan_fd)
        raise DetectorInputError("source snapshot path must match exact directory entry spelling")


def _open_directory(parent: int, name: str, flags: int, lookup: _NameLookup) -> int:
    lookup.require_exact(parent, name)
    fd = os.open(name, flags, dir_fd=parent)
    try:
        lookup.require_exact(parent, name)
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _root_directory(root: Path, lookup: _NameLookup):
    flags = _directory_flags()
    absolute = root.absolute()
    if absolute == Path("/") or ".." in absolute.parts or absolute.anchor != "/":
        raise DetectorInputError("invalid source snapshot project root")
    fd = os.open("/", flags)
    try:
        for part in absolute.parts[1:]:
            next_fd = _open_directory(fd, part, flags, lookup)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _stat_identity(value: os.stat_result) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _read_file(root_fd: int, path: str, limit: int, lookup: _NameLookup, *, expected_size: int | None = None) -> bytes:
    # No model-generated path reaches here: only operator selections or a
    # verified inventory. Reject link/special-file leaves before reading.
    flags = _directory_flags()
    components = path.split("/")
    parent = os.dup(root_fd)
    try:
        for name in components[:-1]:
            next_fd = _open_directory(parent, name, flags, lookup)
            os.close(parent)
            parent = next_fd
        leaf = components[-1]
        lookup.require_exact(parent, leaf)
        before_open = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(before_open.st_mode) or before_open.st_nlink != 1:
            raise DetectorInputError("source snapshot input must be a regular non-linked file")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            lookup.require_exact(parent, leaf)
            if _stat_identity(before) != _stat_identity(before_open):
                raise DetectorInputError("source snapshot input changed during open")
            if before.st_size > limit or (expected_size is not None and before.st_size != expected_size):
                raise DetectorInputError("source snapshot input size mismatch or limit exceeded")
            raw = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
            if len(raw) != before.st_size or _stat_identity(before) != _stat_identity(after):
                raise DetectorInputError("source snapshot input changed during read")
        # Check the selected name still refers to the file we read.
        lookup.require_exact(parent, leaf)
        if _stat_identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) != _stat_identity(after):
            raise DetectorInputError("source snapshot input changed during read")
        return raw
    finally:
        os.close(parent)


def _measure(scope: ArtifactScope, key: bytes, path: str, asset: str, raw: bytes) -> SnapshotFile:
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise DetectorInputError("source snapshot requires UTF-8 text") from exc
    if any((ord(char) < 32 and char not in "\t\r\n") or 127 <= ord(char) <= 159 for char in text):
        raise DetectorInputError("source snapshot rejects binary/control data")
    # Only CR, LF and CRLF delimit physical source lines. A final newline
    # does not create another line, and an empty file has zero lines.
    line_count = len(raw.splitlines())
    digest = hmac.new(key, b"source-snapshot-file/1\0" + canonical_json([scope.scope_id, path]) + b"\0" + raw,
                      hashlib.sha256).hexdigest()
    return SnapshotFile(path, asset, len(raw), line_count, digest)


def create_source_snapshot(root: Path, paths: Sequence[str], scope: ArtifactScope, key: bytes) -> SourceSnapshot:
    """Read only exact operator-selected, in-scope files; all-or-nothing inventory."""
    scope_binding = _scope_binding(scope, key)
    if not 1 <= len(paths) <= MAX_FILES:
        raise DetectorInputError("invalid source snapshot file count")
    selections = dict()
    for item in paths:
        path, asset = _approved_path(item, scope)
        if path in selections:
            raise DetectorInputError("duplicate source snapshot path")
        selections[path] = asset
    files = []
    remaining = MAX_TOTAL_BYTES
    lookup = _NameLookup()
    with _root_directory(root, lookup) as root_fd:
        for path, asset in sorted(selections.items()):
            raw = _read_file(root_fd, path, min(MAX_FILE_BYTES, remaining), lookup)
            remaining -= len(raw)
            files.append(_measure(scope, key, path, asset, raw))
    body = {
        "schema_version": SNAPSHOT_SCHEMA, "scope_id": scope.scope_id,
        "authorization_ref": scope.authorization_ref, "scope_hmac_sha256": scope_binding,
        "files": tuple(asdict(item) for item in files),
    }
    snapshot = SourceSnapshot(scope.scope_id, scope.authorization_ref, scope_binding,
                              tuple(files), _seal(key, body))
    if len(encode_snapshot(snapshot)) > MAX_SNAPSHOT_BYTES:
        raise DetectorInputError("source snapshot document size limit exceeded")
    return snapshot


def encode_snapshot(snapshot: SourceSnapshot) -> bytes:
    return canonical_json(snapshot.document()) + b"\n"


def _parse_snapshot(raw: bytes, scope: ArtifactScope, key: bytes) -> SourceSnapshot:
    scope_binding = _scope_binding(scope, key)
    try:
        data = decode_object(raw)
    except ReviewInputError as exc:
        raise DetectorInputError("invalid source snapshot document") from exc
    if (set(data) != {"schema_version", "scope_id", "authorization_ref", "scope_hmac_sha256",
                      "files", "snapshot_hmac_sha256"} or data["schema_version"] != SNAPSHOT_SCHEMA):
        raise DetectorInputError("invalid source snapshot document")
    seal = data.pop("snapshot_hmac_sha256")
    if not isinstance(seal, str) or not _DIGEST.fullmatch(seal):
        raise DetectorInputError("source snapshot seal mismatch")
    if (data["scope_id"] != scope.scope_id or data["authorization_ref"] != scope.authorization_ref
            or data["scope_hmac_sha256"] != scope_binding):
        raise DetectorInputError("source snapshot scope mismatch")
    rows = data["files"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_FILES:
        raise DetectorInputError("invalid source snapshot file count")
    files, previous, total = [], "", 0
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "asset_id", "size", "line_count", "content_hmac_sha256"}:
            raise DetectorInputError("invalid source snapshot file metadata")
        path, asset = _approved_path(row["path"], scope)
        size, lines, digest = row["size"], row["line_count"], row["content_hmac_sha256"]
        if (path != row["path"] or path <= previous or asset != row["asset_id"]
                or type(size) is not int or not 0 <= size <= MAX_FILE_BYTES
                or type(lines) is not int or not (0 <= lines <= size)
                or (size == 0) != (lines == 0)
                or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise DetectorInputError("invalid source snapshot file metadata")
        total += size
        if total > MAX_TOTAL_BYTES:
            raise DetectorInputError("source snapshot byte limit exceeded")
        files.append(SnapshotFile(path, asset, size, lines, digest))
        previous = path
    if not hmac.compare_digest(seal, _seal(key, data)):
        raise DetectorInputError("source snapshot seal mismatch")
    return SourceSnapshot(scope.scope_id, scope.authorization_ref, scope_binding, tuple(files), seal)


def verify_source_snapshot(
    raw: bytes, root: Path, scope: ArtifactScope, key: bytes,
    *, reserve_bytes: Callable[[int], None] | None = None,
    on_verified_file: Callable[[SnapshotFile, bytes], None] | None = None,
) -> SourceSnapshot:
    """Verify seal, scope and every captured file's current bytes before use."""
    snapshot = _parse_snapshot(raw, scope, key)
    if reserve_bytes is not None:
        # At most one extra byte per selected file can be read to detect drift.
        reserve_bytes(snapshot.total_bytes + len(snapshot.files))
    lookup = _NameLookup()
    with _root_directory(root, lookup) as root_fd:
        for item in snapshot.files:
            current = _read_file(root_fd, item.path, item.size, lookup, expected_size=item.size)
            if _measure(scope, key, item.path, item.asset_id, current) != item:
                raise DetectorInputError("source snapshot contents changed; create a new snapshot")
            if on_verified_file is not None:
                on_verified_file(item, current)
    return snapshot
