"""Production HTTP policy. The server normalizes scheme at a trusted proxy boundary."""

import asyncio
import re

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_JSON_BODY_LIMIT = 1024 * 1024
_JSON_BODY_TIMEOUT = 10
_STREAMING_ROUTES = re.compile(
    r"/api/v1/(?:integrations/github/webhook|"
    r"projects/[0-9a-fA-F-]{36}/tasks/[0-9a-fA-F-]{36}/submissions)"
)


class ProductionHTTPPolicy:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def policy_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["cache-control"] = "private, no-store"
                headers["x-content-type-options"] = "nosniff"
                headers["x-frame-options"] = "DENY"
                headers["referrer-policy"] = "no-referrer"
                headers["permissions-policy"] = "camera=(), microphone=(), geolocation=()"
                headers["content-security-policy"] = (
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
                )
                if scope["scheme"] == "https":
                    headers["strict-transport-security"] = "max-age=31536000"
            await send(message)

        if scope["scheme"] != "https":
            response = JSONResponse({"detail": "HTTPS is required"}, status_code=400)
            await response(scope, receive, policy_send)
            return
        # Upload and webhook routes enforce their own bounded streaming policies.
        if scope["method"] == "POST" and _STREAMING_ROUTES.fullmatch(scope["path"]):
            await self.app(scope, receive, policy_send)
            return

        body = bytearray()
        try:
            async with asyncio.timeout(_JSON_BODY_TIMEOUT):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > _JSON_BODY_LIMIT:
                        response = JSONResponse({"detail": "Request too large"}, status_code=413)
                        await response(scope, receive, policy_send)
                        return
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            response = JSONResponse({"detail": "Request body timed out"}, status_code=408)
            await response(scope, receive, policy_send)
            return

        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, policy_send)
