
from threading import BoundedSemaphore


class AnalysisLimiter:

    def __init__(self, max_concurrent: int = 2):
        if max_concurrent < 1:
            raise ValueError(
                "max_concurrent must be at least 1"
            )

        self.max_concurrent = max_concurrent

        self._semaphore = BoundedSemaphore(
            max_concurrent
        )

    def acquire(self) -> bool:
        return self._semaphore.acquire(
            blocking=False
        )

    def release(self) -> None:
        self._semaphore.release()
