import threading

import pytest

from trusted_test_runner.output_capture import BoundedOutputCapture


def test_capture_keeps_stdout_and_stderr_under_one_aggregate_limit():
    capture = BoundedOutputCapture(max_bytes=10)
    assert capture.append_stdout(b"1234") is True
    assert capture.append_stderr(b"56") is True
    assert capture.append_stdout(b"7890") is True
    assert capture.append_stderr(b"!") is False
    assert capture.exceeded is True
    assert capture.total_bytes == 10
    assert capture.stdout == b"12347890"
    assert capture.stderr == b"56"


def test_capture_does_not_retain_bytes_after_limit_is_exceeded():
    capture = BoundedOutputCapture(max_bytes=4)
    assert capture.append_stderr(b"abcdef") is False
    assert capture.stderr == b"abcd"
    assert capture.append_stdout(b"x") is False
    assert capture.total_bytes == 4


def test_capture_handles_invalid_utf8_without_crashing():
    capture = BoundedOutputCapture(max_bytes=4)
    assert capture.append_stdout(b"\xff\xfe") is True
    assert "\ufffd" in capture.stdout_text()


def test_capture_is_thread_safe_for_concurrent_pipe_readers():
    capture = BoundedOutputCapture(max_bytes=1000)
    barrier = threading.Barrier(3)

    def writer(stream):
        barrier.wait()
        for _ in range(100):
            stream(b"x" * 10)

    first = threading.Thread(target=writer, args=(capture.append_stdout,))
    second = threading.Thread(target=writer, args=(capture.append_stderr,))
    first.start(); second.start(); barrier.wait(); first.join(); second.join()
    assert capture.total_bytes == 1000
    assert capture.exceeded is True
    assert len(capture.stdout) + len(capture.stderr) == 1000


@pytest.mark.parametrize("value", [0, -1])
def test_capture_rejects_non_positive_limits(value):
    with pytest.raises(ValueError):
        BoundedOutputCapture(max_bytes=value)


def test_capture_rejects_boolean_and_non_integer_limits():
    with pytest.raises(TypeError):
        BoundedOutputCapture(max_bytes=True)
    with pytest.raises(TypeError):
        BoundedOutputCapture(max_bytes="1024")
