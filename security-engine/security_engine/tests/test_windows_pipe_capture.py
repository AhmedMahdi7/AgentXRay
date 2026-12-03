import ctypes
import threading
import time

from trusted_test_runner.windows_pipes import WindowsPipeOutputCapture


class FakePipeKernel32:
    def __init__(self, streams):
        self.streams = {handle: bytearray(data) for handle, data in streams.items()}
        self.closed = []
        self.lock = threading.Lock()

    def ReadFile(self, handle, buffer, size, bytes_read_ptr, overlapped):
        with self.lock:
            data = self.streams[handle]
            chunk = bytes(data[: min(size, 1024)])
            del data[: len(chunk)]
        if not chunk:
            ctypes.cast(bytes_read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 0
            return False
        ctypes.memmove(buffer, chunk, len(chunk))
        ctypes.cast(bytes_read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = len(chunk)
        return True

    def GetLastError(self):
        return 109

    def CloseHandle(self, handle):
        self.closed.append(handle)
        return True


def test_native_pipe_reader_drains_both_streams_with_one_aggregate_limit():
    api = FakePipeKernel32({11: b"stdout-data", 22: b"stderr-data"})
    terminated = []
    capture = WindowsPipeOutputCapture(11, 22, api, 12, lambda: terminated.append(True))
    capture.start()
    assert capture.join(2)
    assert capture.exceeded
    assert len(capture.stdout) + len(capture.stderr) == 12
    assert terminated == [True]
    capture.close()
    assert api.closed == [11, 22]


def test_native_pipe_reader_preserves_stream_identity_without_overflow():
    api = FakePipeKernel32({11: b"out", 22: b"err"})
    terminated = []
    capture = WindowsPipeOutputCapture(11, 22, api, 20, lambda: terminated.append(True))
    capture.start()
    assert capture.join(2)
    assert capture.stdout == b"out"
    assert capture.stderr == b"err"
    assert not capture.exceeded
    assert terminated == []
    capture.close()


def test_unexpected_read_failure_requests_job_termination_and_records_error():
    class BrokenPipeApi(FakePipeKernel32):
        def ReadFile(self, handle, buffer, size, bytes_read_ptr, overlapped):
            return False

        def GetLastError(self):
            return 5  # ERROR_ACCESS_DENIED, not normal pipe EOF.

    api = BrokenPipeApi({11: b"", 22: b""})
    terminated = []
    capture = WindowsPipeOutputCapture(11, 22, api, 64, lambda: terminated.append(True))
    capture.start()
    assert capture.join(2)
    assert terminated == [True]
    assert any("ReadFile" in error and "WinError 5" in error for error in capture.errors)
    capture.close()


def test_pipe_handle_close_failure_retains_only_failed_handle_for_retry():
    class CloseFailureApi(FakePipeKernel32):
        def __init__(self):
            super().__init__({11: b"", 22: b""})
            self.fail_once = {22}

        def CloseHandle(self, handle):
            self.closed.append(handle)
            if handle in self.fail_once:
                self.fail_once.remove(handle)
                return False
            return True

    api = CloseFailureApi()
    capture = WindowsPipeOutputCapture(11, 22, api, 32, lambda: None)
    capture.start()
    assert capture.join(2)
    try:
        capture.close()
    except Exception as error:
        assert "stderr read pipe" in str(error)
    else:
        raise AssertionError("expected stderr pipe close failure")
    assert capture.stdout_read_handle is None
    assert capture.stderr_read_handle == 22
    capture.close()
    assert api.closed == [11, 22, 22]
