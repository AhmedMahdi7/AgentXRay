
import pytest

from analysis_limiter import AnalysisLimiter


def test_analysis_limiter_capacity():
    limiter = AnalysisLimiter(2)

    assert limiter.acquire() is True
    assert limiter.acquire() is True
    assert limiter.acquire() is False


def test_analysis_limiter_release():
    limiter = AnalysisLimiter(2)

    assert limiter.acquire() is True
    assert limiter.acquire() is True

    limiter.release()

    assert limiter.acquire() is True
    assert limiter.acquire() is False


def test_analysis_limiter_invalid_capacity():
    with pytest.raises(ValueError):
        AnalysisLimiter(0)


def test_analysis_limiter_over_release():
    limiter = AnalysisLimiter(2)

    with pytest.raises(ValueError):
        limiter.release()


def test_analysis_limiter_isolation():
    first = AnalysisLimiter(1)
    second = AnalysisLimiter(1)

    assert first.acquire() is True
    assert first.acquire() is False

    assert second.acquire() is True



from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


def test_analysis_limiter_concurrent_access():
    limiter = AnalysisLimiter(2)
    barrier = Barrier(5)

    def attempt():
        barrier.wait()
        return limiter.acquire()

    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(
            lambda _: attempt(),
            range(5)
        ))

    assert results.count(True) == 2
    assert results.count(False) == 3

    limiter.release()
    limiter.release()

    assert limiter.acquire() is True
    assert limiter.acquire() is True
    assert limiter.acquire() is False



from unittest.mock import Mock

from analysis_tasks import run_analysis_task
from pipeline import PipelineError


def test_background_task_releases_limiter_on_pipeline_failure():
    limiter = AnalysisLimiter(1)

    assert limiter.acquire() is True

    pipeline = Mock()
    pipeline.run.side_effect = PipelineError("static_analyzer")

    session = Mock()
    session_factory = Mock(return_value=session)

    run_analysis_task(
        job_id="test-job",
        source_code="print('test')",
        pipeline=pipeline,
        session_factory=session_factory,
        limiter=limiter
    )

    # The slot must be available after task failure.
    assert limiter.acquire() is True



def test_background_task_releases_limiter_on_session_failure():
    limiter = AnalysisLimiter(1)

    assert limiter.acquire() is True

    pipeline = Mock()

    session_factory = Mock(
        side_effect=RuntimeError("Database unavailable")
    )

    run_analysis_task(
        job_id="test-job",
        source_code="print('test')",
        pipeline=pipeline,
        session_factory=session_factory,
        limiter=limiter
    )

    pipeline.run.assert_not_called()

    assert limiter.acquire() is True

