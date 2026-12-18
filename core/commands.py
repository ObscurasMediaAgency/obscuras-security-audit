"""Shared helper for running fixed, read-only inspection commands."""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Sequence
from dataclasses import dataclass

DEFAULT_TIMEOUT_SECONDS = 15
DEFAULT_MAX_OUTPUT_BYTES = 200_000
MAX_STDERR_BYTES = 10_000
_SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}
_CHUNK_SIZE = 65_536


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    stdout: str
    stderr: str
    returncode: int
    truncated: bool = False
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        # A process killed by us after reaching the output limit is not a command failure.
        return not self.timed_out and (self.returncode == 0 or self.truncated)

    def describe_error(self) -> str:
        if self.timed_out:
            return f"{self.args[0]}: timed out"
        detail = self.stderr.strip() or f"exit status {self.returncode}"
        return f"{self.args[0]}: {detail}"


def run_command(
    args: Sequence[str],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> CommandResult:
    """Run a fixed argument list without a shell, with timeout and bounded stdout.

    A fixed PATH and C locale are used so results do not depend on the caller's
    environment. Stdout beyond ``max_output_bytes`` is discarded and the process
    is terminated.
    """
    argv = tuple(args)
    if not argv or not all(isinstance(item, str) for item in argv):
        raise ValueError("Command must be a non-empty sequence of strings.")

    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_SAFE_ENV,
            shell=False,
        )
    except OSError as exc:
        return CommandResult(argv, "", f"{type(exc).__name__}: {exc}", 127)

    stderr_buffer = bytearray()

    def _drain_stderr() -> None:
        # Keep only the first MAX_STDERR_BYTES but keep reading so the child never blocks.
        assert proc.stderr is not None
        while chunk := proc.stderr.read(_CHUNK_SIZE):
            if len(stderr_buffer) < MAX_STDERR_BYTES:
                stderr_buffer.extend(chunk[: MAX_STDERR_BYTES - len(stderr_buffer)])

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()
    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        proc.kill()

    timer = threading.Timer(timeout, _on_timeout)
    timer.start()
    chunks: list[bytes] = []
    size = 0
    truncated = False
    try:
        assert proc.stdout is not None
        while chunk := proc.stdout.read(_CHUNK_SIZE):
            remaining = max_output_bytes - size
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                truncated = True
                proc.kill()
                break
            chunks.append(chunk)
            size += len(chunk)
        proc.stdout.close()
        returncode = proc.wait()
    finally:
        timer.cancel()
    stderr_thread.join(timeout=2)
    stderr = bytes(stderr_buffer)

    return CommandResult(
        args=argv,
        stdout=b"".join(chunks).decode("utf-8", errors="replace"),
        stderr=stderr.decode("utf-8", errors="replace"),
        returncode=returncode,
        truncated=truncated,
        timed_out=timed_out.is_set(),
    )
