"""Read CLI lifecycle events and coordinate subprocess cancellation across workers."""

import contextlib
import json
import subprocess
import threading
import time
from typing import Any


class CancelledError(RuntimeError):
    """Raised when a scenario is aborted due to an incoming termination signal."""


class Cancellation:
    """Track active subprocesses so SIGINT/SIGTERM terminates them before cleanup."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self._lock = threading.Lock()
        self._children: set[subprocess.Popen[str]] = set()

    @property
    def requested(self) -> bool:
        return self.event.is_set()

    def terminate_all(self, *, grace: float = 5.0) -> None:
        self.event.set()
        with self._lock:
            children = list(self._children)
        for child in children:
            if child.poll() is None:
                with contextlib.suppress(OSError):
                    child.terminate()
        deadline = time.monotonic() + grace
        for child in children:
            if child.poll() is not None:
                continue
            remaining = max(0.0, deadline - time.monotonic())
            try:
                child.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    child.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=5)

    def run(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        stdout: Any = subprocess.PIPE,
        stderr: Any = subprocess.STDOUT,
        timeout: float = 120,
        allow_cancelled: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if not allow_cancelled and self.requested:
            raise CancelledError("interrupted")
        child = subprocess.Popen(
            argv,
            env=env,
            text=True,
            stdout=stdout,
            stderr=stderr,
        )
        terminated_early = False
        if not allow_cancelled:
            with self._lock:
                if self.requested:
                    terminated_early = True
                    with contextlib.suppress(OSError):
                        child.terminate()
                else:
                    self._children.add(child)
        if terminated_early:
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    child.kill()
                child.communicate()
            raise CancelledError("interrupted")
        try:
            output, error = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                child.kill()
            child.communicate()
            raise
        finally:
            if not allow_cancelled:
                with self._lock:
                    self._children.discard(child)
        if not allow_cancelled and self.requested:
            raise CancelledError("interrupted")
        return subprocess.CompletedProcess(argv, child.returncode, output, error)


def has_event(lines: list[str], expected: str):
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            # Argument and subscriber setup failures can precede JSON logging.
            continue
        if (
            isinstance(record, dict)
            and record.get("target") == "kotoconn"
            and record.get("fields", {}).get("event") == expected
        ):
            return True
    return False
