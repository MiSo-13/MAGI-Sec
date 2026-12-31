"""Bounded Linux subprocess transport; never print raw client diagnostics."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time

MAX_PROCESS_OUTPUT = 256 * 1024


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int | None
    stdout: bytes = b""
    error: str | None = None


def _stop(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def bounded_process(
    argv: list[str], *, stdin: bytes, env: dict[str, str], timeout: float,
    max_output: int = MAX_PROCESS_OUTPUT, cwd: Path | None = None,
    merge_stderr: bool = False,
) -> ProcessResult:
    """Use argv, a bounded input file descriptor and streamed output caps.

    The caller supplies a trusted executable or sandbox launcher. This
    transport does not itself enforce sandboxing. No shell, inherited user
    environment, output logging or automatic retry. For bubblewrap callers,
    killing the launcher also kills its sandbox child via die-with-parent.
    """
    deadline = time.monotonic() + timeout
    try:
        with tempfile.TemporaryFile() as input_file:
            input_file.write(stdin)
            input_file.seek(0)
            process = subprocess.Popen(
                argv, stdin=input_file, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                env=env, cwd=cwd, start_new_session=True, close_fds=True,
            )
            try:
                assert process.stdout is not None
                stdout = bytearray()
                total = 0
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ, True)
                    if process.stderr is not None:
                        selector.register(process.stderr, selectors.EVENT_READ, False)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return ProcessResult(None, error="timeout")
                        events = selector.select(remaining)
                        if not events:
                            return ProcessResult(None, error="timeout")
                        for key, _ in events:
                            chunk = os.read(key.fileobj.fileno(), 16384)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            total += len(chunk)
                            if total > max_output:
                                return ProcessResult(None, error="output_limit")
                            if key.data:
                                stdout.extend(chunk)
                try:
                    exit_code = process.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    return ProcessResult(None, error="timeout")
                return ProcessResult(exit_code, bytes(stdout))
            finally:
                if process.poll() is None:
                    _stop(process)
                else:
                    # Also stop any child retaining the launcher's process group.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()
    except OSError:
        return ProcessResult(None, error="launch_error")
