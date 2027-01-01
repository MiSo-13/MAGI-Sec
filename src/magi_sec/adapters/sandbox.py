"""Fresh, minimal Linux bubblewrap mount/PID namespaces for trusted native CLIs."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import sys

# Only system runtime libraries and DNS/TLS material; no home, project, sockets,
# user config, executable search path or peer files are mounted.
RUNTIME_PATHS = (
    "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ld.so.cache",
    "/etc/ssl/certs", "/usr/share/ca-certificates", "/etc/resolv.conf",
    "/etc/nsswitch.conf", "/etc/hosts",
)
PRIVATE_ENV = {
    "HOME": "/home/magi", "USER": "magi", "LOGNAME": "magi",
    "PATH": "/magi", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "TERM": "dumb",
    "XDG_CONFIG_HOME": "/home/magi/.config", "XDG_CACHE_HOME": "/home/magi/.cache",
    "XDG_DATA_HOME": "/home/magi/.local/share", "XDG_STATE_HOME": "/home/magi/.local/state",
    "CODEX_HOME": "/home/magi/.codex", "CLAUDE_CONFIG_DIR": "/home/magi/.claude",
}


@dataclass(frozen=True, slots=True)
class NativeExecutableCheck:
    path: Path | None
    detail: str | None = None


def inspect_native_executable(name: str, selected: str | None = None) -> NativeExecutableCheck:
    """Return a trusted-binary resolution or a fixed, non-path diagnostic."""
    if sys.platform != "linux":
        return NativeExecutableCheck(None, "unsupported_platform")
    try:
        found = selected if selected is not None else shutil.which(name)
        if not found:
            return NativeExecutableCheck(None, "not_found")
        path = Path(found).resolve(strict=True)
        if not path.is_file():
            return NativeExecutableCheck(None, "not_regular_file")
        if not os.access(path, os.X_OK):
            return NativeExecutableCheck(None, "not_executable")
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                return NativeExecutableCheck(None, "not_native_elf")
        return NativeExecutableCheck(path)
    except FileNotFoundError:
        return NativeExecutableCheck(None, "not_found")
    except (OSError, RuntimeError, ValueError):
        return NativeExecutableCheck(None, "unreadable_or_invalid_path")


def native_executable(name: str, selected: str | None = None) -> Path | None:
    """Resolve a trusted installed ELF executable (not a shell/Node shim)."""
    return inspect_native_executable(name, selected).path


def sandbox_argv(
    launcher: Path, executable: Path, arguments: list[str], *,
    schema: Path | None = None, provider_network: bool = False,
) -> list[str]:
    """Construct a fresh namespace; never fall back to an unsandboxed launch.

    Network is disabled for probes. Explicitly consented hosted calls share
    the host network; this is a trust boundary for the installed client, not
    a network allowlist. No assessment/scan tools are enabled in this mode.
    """
    args = [
        str(launcher), "--unshare-user", "--disable-userns", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--hostname", "magi",
    ]
    if not provider_network:
        args.append("--unshare-net")
    args.extend(["--proc", "/proc", "--dev", "/dev"])
    for path in RUNTIME_PATHS:
        args.extend(["--ro-bind-try", path, path])
    args.extend([
        "--size", "33554432", "--tmpfs", "/tmp",
        "--size", "33554432", "--tmpfs", "/work",
        "--size", "33554432", "--tmpfs", "/home",
        "--dir", "/home/magi", "--dir", "/home/magi/.codex",
        "--dir", "/home/magi/.claude", "--dir", "/magi",
        "--ro-bind", str(executable), "/magi/client",
    ])
    if schema is not None:
        args.extend(["--ro-bind", str(schema), "/magi/verdict-schema.json"])
    args.extend(["--chdir", "/work", "--", "/magi/client", *arguments])
    return args
