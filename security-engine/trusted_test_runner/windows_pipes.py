"""Bounded, concurrent readers for native Windows child stdout/stderr pipes.

The launcher owns pipe creation and the child-side inherited handles. This
class owns only the parent-side read handles. Readers are started before the
child's primary thread is resumed so a verbose child cannot fill a pipe before
capture begins.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import threading
from typing import Any, Callable

from .output_capture import BoundedOutputCapture

_ERROR_BROKEN_PIPE = 109
_READ_CHUNK_SIZE = 64 * 1024


class WindowsPipeCaptureError(RuntimeError):
    """Raised when a native output pipe cannot be drained or closed safely."""


@dataclass
class WindowsPipeOutputCapture:
    """Drain stdout/stderr concurrently into one aggregate byte budget."""

    stdout_read_handle: Any
    stderr_read_handle: Any
    kernel32: Any
    max_bytes: int
    on_limit_exceeded: Callable[[], None]
    capture: BoundedOutputCapture = field(init=False)
    _threads: list[threading.Thread] = field(default_factory=list, init=False, repr=False)
    _errors: list[str] = field(default_factory=list, init=False, repr=False)
    _callback_called: bool = field(default=False, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.stdout_read_handle or not self.stderr_read_handle:
            raise ValueError("both parent-side pipe read handles are required")
        if not callable(self.on_limit_exceeded):
            raise TypeError("on_limit_exceeded must be callable")
        self.capture = BoundedOutputCapture(self.max_bytes)

    @property
    def exceeded(self) -> bool:
        return self.capture.exceeded

    @property
    def stdout(self) -> bytes:
        return self.capture.stdout

    @property
    def stderr(self) -> bytes:
        return self.capture.stderr

    @property
    def errors(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._errors)

    def start(self) -> None:
        if self._threads:
            raise WindowsPipeCaptureError("pipe readers have already been started")
        for name, handle, append in (
            ("stdout", self.stdout_read_handle, self.capture.append_stdout),
            ("stderr", self.stderr_read_handle, self.capture.append_stderr),
        ):
            thread = threading.Thread(
                target=self._read_loop,
                args=(name, handle, append),
                name=f"trusted-test-{name}-reader",
                daemon=True,
            )
            self._threads.append(thread)
            thread.start()

    def _request_termination(self, reason: str) -> None:
        with self._lock:
            should_call = not self._callback_called
            self._callback_called = True
            if reason:
                self._errors.append(reason)
        if should_call:
            try:
                self.on_limit_exceeded()
            except BaseException as error:
                with self._lock:
                    self._errors.append(f"output-pipeline termination callback failed: {error!r}")

    def _read_loop(self, name: str, handle: Any, append: Callable[[bytes], bool]) -> None:
        try:
            while True:
                buffer = ctypes.create_string_buffer(_READ_CHUNK_SIZE)
                bytes_read = wintypes.DWORD()
                ok = self.kernel32.ReadFile(
                    handle, buffer, _READ_CHUNK_SIZE, ctypes.byref(bytes_read), None
                )
                if not ok:
                    error = int(self.kernel32.GetLastError()) if hasattr(self.kernel32, "GetLastError") else 0
                    if error == _ERROR_BROKEN_PIPE:
                        return
                    self._request_termination(f"ReadFile({name}) failed (WinError {error})")
                    return
                if bytes_read.value == 0:
                    return
                if not append(buffer.raw[: bytes_read.value]):
                    self._request_termination("")
                    # Continue draining/discarding until the child closes the pipe.
                    # This prevents a blocked writer while termination is processed.
        except BaseException as error:
            self._request_termination(f"output pipe reader {name} raised {error!r}")

    def join(self, timeout: float | None = None) -> bool:
        if not self._threads:
            return True
        for thread in self._threads:
            thread.join(timeout)
        return all(not thread.is_alive() for thread in self._threads)

    def close(self) -> None:
        if self._closed:
            return
        if not self.join(0):
            raise WindowsPipeCaptureError("cannot close output pipes while readers are still active")
        failures: list[str] = []
        for name, handle in (("stdout", self.stdout_read_handle), ("stderr", self.stderr_read_handle)):
            if handle and not self.kernel32.CloseHandle(handle):
                failures.append(f"CloseHandle({name} read pipe) failed")
            else:
                if name == "stdout":
                    self.stdout_read_handle = None
                else:
                    self.stderr_read_handle = None
        if failures:
            raise WindowsPipeCaptureError("; ".join(failures))
        self._closed = True

    def stdout_text(self, encoding: str = "utf-8") -> str:
        return self.capture.stdout_text(encoding)

    def stderr_text(self, encoding: str = "utf-8") -> str:
        return self.capture.stderr_text(encoding)
