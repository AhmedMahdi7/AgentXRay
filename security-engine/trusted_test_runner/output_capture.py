"""Thread-safe bounded byte capture for native stdout/stderr pipe readers.

The collector is intentionally transport-agnostic. A production backend must
continuously drain both OS pipes and terminate the Job immediately when
``append_*`` reports that the configured aggregate byte limit was exceeded.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import threading


@dataclass
class BoundedOutputCapture:
    """Retain at most ``max_bytes`` across stdout and stderr combined."""

    max_bytes: int
    _stdout: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _stderr: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _total_bytes: int = field(default=0, init=False, repr=False)
    _exceeded: bool = field(default=False, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.max_bytes, bool) or not isinstance(self.max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        if self.max_bytes <= 0:
            raise ValueError("max_bytes must be positive")

    @property
    def total_bytes(self) -> int:
        with self._lock:
            return self._total_bytes

    @property
    def exceeded(self) -> bool:
        with self._lock:
            return self._exceeded

    def append_stdout(self, chunk: bytes) -> bool:
        return self._append(self._stdout, chunk)

    def append_stderr(self, chunk: bytes) -> bool:
        return self._append(self._stderr, chunk)

    def _append(self, target: bytearray, chunk: bytes) -> bool:
        if not isinstance(chunk, bytes):
            raise TypeError("pipe chunks must be bytes")
        with self._lock:
            if self._exceeded:
                return False
            remaining = self.max_bytes - self._total_bytes
            if len(chunk) > remaining:
                if remaining:
                    target.extend(chunk[:remaining])
                    self._total_bytes += remaining
                self._exceeded = True
                return False
            target.extend(chunk)
            self._total_bytes += len(chunk)
            return True

    @property
    def stdout(self) -> bytes:
        with self._lock:
            return bytes(self._stdout)

    @property
    def stderr(self) -> bytes:
        with self._lock:
            return bytes(self._stderr)

    def stdout_text(self, encoding: str = "utf-8") -> str:
        return self.stdout.decode(encoding, errors="replace")

    def stderr_text(self, encoding: str = "utf-8") -> str:
        return self.stderr.decode(encoding, errors="replace")
