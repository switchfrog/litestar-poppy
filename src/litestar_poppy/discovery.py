from __future__ import annotations

from dataclasses import replace

from litestar import asgi
from litestar.config.app import AppConfig
from litestar.enums import ScopeType
from litestar.plugins import InitPlugin
from litestar.types import ASGIApp, HTTPScope, Message, Receive, Scope, Send

from .config import POPPY, RESOURCE, Host, PoppyConfig

_REPLACED_HEADERS = {
    b"content-type",
    b"content-length",
    b"content-encoding",
    b"transfer-encoding",
    b"cache-control",
    b"etag",
    b"allow",
    b"last-modified",
    b"expires",
    b"cdn-cache-control",
    b"surrogate-control",
    b"vercel-cdn-cache-control",
}


def _path(scope: HTTPScope) -> str:
    path = scope["path"]
    root = scope["root_path"].rstrip("/") if "root_path" in scope else ""
    return path.removeprefix(root) if path.startswith(root + "/") else path


def _response(
    config: PoppyConfig, scope: HTTPScope, path: str
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    hosts: list[bytes] = []
    match: list[bytes] = []
    none_match: list[bytes] = []
    for key, value in scope["headers"]:
        key = key.lower()
        if key == b"host":
            hosts.append(value.lower())
        elif key == b"if-match":
            match.extend(tag.strip() for tag in value.split(b","))
        elif key == b"if-none-match":
            none_match.extend(
                tag.strip().removeprefix(b"W/") for tag in value.split(b",")
            )
    authority = hosts[0] if len(hosts) == 1 else b""
    # Stripping :443 blindly would make example.org:8443:443 match an allowed host.
    if authority.count(b":") == 1:
        authority = authority.removesuffix(b":443")
    host = Host(authority.decode("latin-1"))
    doc = config.documents.get((path, host))
    headers = [(b"content-type", b"application/json; charset=utf-8")]
    if scope["method"] not in ("GET", "HEAD") and (POPPY, host) in config.documents:
        status, body = 405, b'{"detail":"Method Not Allowed"}'
        headers.append((b"allow", b"GET, HEAD"))
    elif doc is None:
        status, body = 404, b'{"detail":"Not Found"}'
    else:
        status, body = 200, doc.body
        headers.extend([(b"vary", b"Host"), (b"x-content-type-options", b"nosniff")])
        if match and match != [b"*"] and doc.etag not in match:
            status, body = 412, b'{"detail":"Precondition Failed"}'
        else:
            headers.append((b"etag", doc.etag))
            if none_match == [b"*"] or doc.etag in none_match:
                status, body = 304, b""
    cache = b"private, max-age=300" if status in (200, 304) else b"no-store"
    headers.append((b"cache-control", cache))
    if status != 304:
        headers.append((b"content-length", str(len(body)).encode()))
    return status, headers, b"" if scope["method"] == "HEAD" else body


async def _respond(
    config: PoppyConfig, scope: HTTPScope, send: Send, path: str
) -> None:
    status, headers, body = _response(config, scope, path)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _fallback(
    config: PoppyConfig, scope: HTTPScope, message: Message, state: dict[str, bytes]
) -> None:
    # Only the router knows about dynamic, mounted and late-registered OAuth routes.
    if "route_handler" in scope:
        return
    if message["type"] == "http.response.start" and message["status"] == 404:
        status, headers, body = _response(config, scope, RESOURCE)
        headers.extend(
            (key, value)
            for key, value in message.get("headers", ())
            if key.lower() not in _REPLACED_HEADERS
        )
        message["status"] = status
        message["headers"] = headers
        state["litestar_poppy.body"] = body
    elif message["type"] == "http.response.body" and "litestar_poppy.body" in state:
        message["body"] = state["litestar_poppy.body"]
        state["litestar_poppy.body"] = b""


class PoppyMiddleware:
    """Serve discovery outside the application's router and middleware stack."""

    def __init__(self, app: ASGIApp, config: PoppyConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == ScopeType.HTTP:
            path = _path(scope)
            manage = self.config.manage_oauth_route
            if path == POPPY or (path == RESOURCE and manage):
                await _respond(self.config, scope, send, path)
                return
            if path == RESOURCE and manage is None:
                state: dict[str, bytes] = {}

                async def fallback(message: Message) -> None:
                    _fallback(self.config, scope, message, state)
                    await send(message)

                await self.app(scope, receive, fallback)
                return
        await self.app(scope, receive, send)


class PoppyPlugin(InitPlugin):
    """Install hidden ASGI routes during Litestar initialization."""

    def __init__(self, config: PoppyConfig) -> None:
        self.config = config

    async def _before_send(self, message: Message, scope: Scope) -> None:
        if scope["type"] != ScopeType.HTTP:
            return
        path = _path(scope)
        manage = self.config.manage_oauth_route
        if path == POPPY or (path == RESOURCE and manage):
            if message["type"] != "http.response.start":
                return
            # Litestar CORS can replace Vary instead of appending Origin.
            if message["status"] in (200, 304) and not any(
                k.lower() == b"vary" and b"host" in v.lower().split(b", ")
                for k, v in message["headers"]
            ):
                message["headers"] = [*message["headers"], (b"vary", b"Host")]
        elif path == RESOURCE and manage is None:
            _fallback(self.config, scope, message, scope["state"])

    def on_app_init(self, app_config: AppConfig) -> AppConfig:
        if (getattr(app_config, "path", "") or "").strip("/"):
            raise ValueError(
                "Install PoppyMiddleware at the origin root for a prefixed app"
            )
        paths = [POPPY]
        manage = self.config.manage_oauth_route
        if manage:
            paths.append(RESOURCE)
        if manage is None or app_config.cors_config:
            app_config.before_send.append(self._before_send)

        opt = {"exclude_from_auth": True, "skip_session": True}
        if csrf := app_config.csrf_config:
            opt[csrf.exclude_from_csrf_key] = True
        if compression := app_config.compression_config:
            # Compressed and identity responses cannot share a strong ETag.
            key = compression.exclude_opt_key or "poppy_skip_compression"
            app_config.compression_config = replace(compression, exclude_opt_key=key)
            opt[key] = True

        @asgi(paths, copy_scope=False, opt=opt)
        async def discovery(scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == ScopeType.HTTP:
                await _respond(self.config, scope, send, _path(scope))
            else:
                await send({"type": "websocket.close", "code": 1000, "reason": ""})

        app_config.route_handlers.append(discovery)
        return app_config
