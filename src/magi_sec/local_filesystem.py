"""Portable checks at trusted local file and skill installation boundaries."""

from __future__ import annotations

from pathlib import PurePath, PureWindowsPath
import stat


def _reparse_point(info) -> bool:
    # Windows junctions can have a directory mode rather than a symlink mode.
    # POSIX stat results do not have st_file_attributes.
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def is_plain_file(info) -> bool:
    return stat.S_ISREG(info.st_mode) and not _reparse_point(info)


def is_plain_directory(info) -> bool:
    return stat.S_ISDIR(info.st_mode) and not _reparse_point(info)


def is_portable_filename(name: str) -> bool:
    """Reject Windows device names and ambiguous filename syntax on any host."""
    if (not name or name.endswith((".", " "))
            or any(char in '<>:"/\\|?*' or ord(char) < 32 for char in name)):
        return False
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    if stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}:
        return False
    if len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3] in "0123456789¹²³":
        return False
    return True


def is_local_path(path: PurePath) -> bool:
    """On Windows accept ordinary local absolute or relative paths only.

    Drive-relative/root-relative paths, UNC shares and device namespaces are
    ambiguous or outside this local workflow. This is a lexical check, not
    a filesystem sandbox or proof of the volume's access controls.
    """
    if not isinstance(path, PureWindowsPath):
        return True
    if path.drive.startswith("\\\\") or (path.anchor and not path.is_absolute()):
        return False
    parts = path.parts[1:] if path.anchor else path.parts
    return all(part in {".", ".."} or is_portable_filename(part) for part in parts)
