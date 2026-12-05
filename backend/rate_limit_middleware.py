
import time
import math

from collections import deque

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Scope, Receive, Send


class RateLimitMiddleware:

    def __init__(self, app: ASGIApp):
        self.app = app
        self.window = 60

        self.limits = {
            ("POST", "/analyze"): 5,
            ("POST", "/analysis-jobs"): 5,
            ("POST", "/reports"): 20
        }

        self.get_limit = 120
        self.requests = {}
        self.max_keys = 10_000
        self.last_cleanup = time.monotonic()

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send
    ):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "")
        path = scope.get("path", "").rstrip("/")

        if method == "GET":
            limit = self.get_limit
            bucket = "GET"
        elif (
            method == "POST"
            and path.startswith("/reports/")
            and path.endswith("/what-if")
            and len(path.split("/")) == 4
        ):
            limit = 5
            bucket = ("POST", "/reports/{report_id}/what-if")
        else:
            limit = self.limits.get((method, path))
            bucket = (method, path)

        if limit is None:
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"

        key = (client_ip, bucket)
        now = time.monotonic()

        if now - self.last_cleanup >= self.window:
            expired_keys = [
                k for k, timestamps in self.requests.items()
                if not timestamps
                or now - timestamps[-1] >= self.window
            ]

            for expired_key in expired_keys:
                del self.requests[expired_key]

            self.last_cleanup = now

        if key not in self.requests:
            if len(self.requests) >= self.max_keys:
                response = JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests"},
                    headers={"Retry-After": "60"}
                )

                await response(scope, receive, send)
                return

            self.requests[key] = deque()

        timestamps = self.requests[key]

        while timestamps and now - timestamps[0] >= self.window:
            timestamps.popleft()

        if len(timestamps) >= limit:
            retry_after = max(
                1,
                math.ceil(
                    self.window - (now - timestamps[0])
                )
            )

            response = JSONResponse(
                status_code=429,
                content={"detail": "Too many requests"},
                headers={
                    "Retry-After": str(retry_after)
                }
            )

            await response(scope, receive, send)
            return

        timestamps.append(now)

        await self.app(scope, receive, send)
