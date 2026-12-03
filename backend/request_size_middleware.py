
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Scope, Receive, Send


class RequestSizeLimitMiddleware:

    def __init__(self, app: ASGIApp):
        self.app = app

        self.limits = {
            "/analyze": 1 * 1024 * 1024,
            "/analysis-jobs": 1 * 1024 * 1024,
            "/reports": 10 * 1024 * 1024
        }

        self.default_limit = 1 * 1024 * 1024

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send
    ):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "").rstrip("/")
        limit = self.limits.get(
            path,
            self.default_limit
        )

        async def reject_request():
            response = JSONResponse(
                status_code=413,
                content={
                    "detail": "Request body too large"
                }
            )

            await response(scope, receive, send)

        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    content_length = int(value)

                    if content_length < 0:
                        raise ValueError

                except ValueError:
                    response = JSONResponse(
                        status_code=400,
                        content={
                            "detail": "Invalid Content-Length"
                        }
                    )

                    await response(scope, receive, send)
                    return

                if content_length > limit:
                    await reject_request()
                    return

        body = bytearray()

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")

            if len(body) + len(chunk) > limit:
                await reject_request()
                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        body_sent = False

        async def limited_receive():
            nonlocal body_sent

            if not body_sent:
                body_sent = True

                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False
                }

            return await receive()

        await self.app(
            scope,
            limited_receive,
            send
        )
