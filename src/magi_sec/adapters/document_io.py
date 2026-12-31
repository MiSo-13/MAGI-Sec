"""Bounded local document reads used by existing and assessment CLIs."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import stat

from magi_sec.application.review import MAX_INPUT_BYTES, ReviewInputError

@contextmanager
def open_regular_document(path: Path):
    """Open a regular file; reject special files and symlinks."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ReviewInputError("input must be a regular file")
    # O_NONBLOCK prevents a FIFO swap from blocking on POSIX.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ReviewInputError("input must be a regular file")
        yield stream


def read_document(path: Path) -> bytes:
    """Read a bounded regular JSON file."""
    with open_regular_document(path) as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ReviewInputError("input exceeds size limit")
    return data



def write_new_document(path: Path, raw: bytes) -> None:
    """Create a private regular file; never overwrite an existing path."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)


def require_directory(path: Path) -> None:
    """Disallow symlink leaf directories in private local workspaces."""
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ReviewInputError("workspace path is not a regular directory")
