import asyncio

import httpx
import pytest
from litestar import Controller, Litestar, Response, Router, get, post
from litestar.config.compression import CompressionConfig
from litestar.config.cors import CORSConfig
from litestar.config.csrf import CSRFConfig
from litestar.exceptions import NotAuthorizedException
from litestar.middleware import DefineMiddleware
from litestar.middleware.authentication import AbstractAuthenticationMiddleware
from litestar.middleware.session.server_side import ServerSideSessionConfig

from litestar_poppy import AgentProtocol, PoppyConfig, PoppyMiddleware, PoppyPlugin

POPPY = "/.well-known/poppy.json"
RESOURCE = "/.well-known/oauth-protected-resource"
ORG = {"name": "Shop", "domain": "shop.example"}
ISSUER = "https://auth.example/store"


def request(app, path=POPPY, method="GET", headers=None):
    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="https://shop.example"
        ) as client:
            return await client.request(method, path, headers=headers)

    return asyncio.run(send())


@pytest.fixture(params=["plugin", "middleware"])
def install(request):
    def build(config, *routes, **kwargs):
        if request.param == "plugin":
            return Litestar(routes, plugins=[PoppyPlugin(config)], **kwargs)
        return PoppyMiddleware(Litestar(routes, **kwargs), config)

    return build


def test_snapshot(install):
    hint = {"changes": "none", "personal_data": True}
    oauth = {
        "issuer": ISSUER,
        "scopes": {"read": "Read orders"},
        "scope_hints": {"read": hint},
    }
    protocol = {
        "type": "poppy",
        "endpoint": "https://shop.example/chat",
        "access": "signed_in",
        "description": "Orders",
    }
    extension = {"version": "2", "gift": ["card"]}
    config = PoppyConfig(
        organization=ORG,
        web={"disabled": True},
        oauth={**oauth, "scopes_supported": []},
        agent={"protocols": [protocol]},
        tasks={"endpoint": "https://shop.example/tasks"},
        extensions={"shop.example/wrap": [extension]},
        supported_versions={"0.4": "https://shop.example/old.json"},
    )
    extension["gift"].clear()
    hint["personal_data"] = False
    app = install(config)
    doc = request(app).json()
    assert doc["auth"] == {
        "issuer": ISSUER,
        "scopes": {"read": "Read orders"},
        "scope_hints": {"read": {"changes": "none", "personal_data": True}},
    }
    assert doc["agent"]["protocols"] == [protocol]
    assert doc["tasks"]["endpoint"] == "https://shop.example/tasks"
    assert doc["extensions"]["shop.example/wrap"] == [
        {"version": "2", "gift": ["card"]}
    ]
    assert doc["supported_versions"] == {"0.4": "https://shop.example/old.json"}
    assert request(app, RESOURCE).json() == {
        "resource": "https://shop.example",
        "authorization_servers": [ISSUER],
    }


@pytest.mark.parametrize("path", [POPPY, RESOURCE])
def test_http(install, path):
    app = install(PoppyConfig(organization=ORG, oauth={"issuer": ISSUER}))
    response = request(app, path)
    assert response.headers["vary"] == "Host"
    assert response.headers["x-content-type-options"] == "nosniff"
    tag = response.headers["etag"]
    for method in ("GET", "HEAD"):
        assert request(app, path, method, {"If-Match": "*"}).status_code == 200
        assert request(app, path, method, {"If-Match": tag}).status_code == 200
        for value in ("*", f"W/{tag}", f'"other", {tag}'):
            not_modified = request(app, path, method, {"If-None-Match": value})
            assert not_modified.status_code == 304
            assert not_modified.content == b""
        failed = request(
            app, path, method, {"If-Match": f"W/{tag}", "If-None-Match": "*"}
        )
        assert failed.status_code == 412
        assert failed.headers["cache-control"] == "no-store"
    for method in ("OPTIONS", "POST", "PATCH", "DELETE", "TRACE"):
        denied = request(app, path, method)
        assert denied.status_code == 405
        assert denied.headers["allow"] == "GET, HEAD"


def test_host_isolation(install):
    app = install(PoppyConfig(organization=ORG, hosts=["shop.example:8443"]))
    for headers in (
        {"Host": "shop.example:8443:443"},
        {"Host": "shop.example", "X-Forwarded-Host": "shop.example:8443"},
        [("Host", "shop.example:8443"), ("Host", "evil.example")],
    ):
        response = request(app, headers=headers)
        assert response.status_code == 404
        assert response.headers["cache-control"] == "no-store"
        assert "organization" not in response.json()


def test_coexistence(install):
    @get("/orders")
    async def orders() -> list:
        return []

    @get(RESOURCE)
    async def metadata() -> dict:
        return {"owner": "app"}

    for options in ({}, {"oauth": {"issuer": ISSUER}, "manage_oauth_route": False}):
        app = install(PoppyConfig(organization=ORG, **options), orders, metadata)
        assert request(app, RESOURCE).json() == {"owner": "app"}
        assert request(app, "/orders").json() == []
        schema = request(app, "/schema/openapi.json").json()
        assert POPPY not in schema["paths"]
        assert RESOURCE in schema["paths"]

    oauth = {"issuer": ISSUER, "scopes_supported": ["orders:read"]}
    app = install(PoppyConfig(organization=ORG, oauth=oauth), orders)
    assert request(app, RESOURCE).json() == {
        "resource": "https://shop.example",
        "authorization_servers": [ISSUER],
        "scopes_supported": ["orders:read"],
    }
    assert request(app, POPPY).json()["auth"] == {"issuer": ISSUER}
    assert set(request(app, "/schema/openapi.json").json()["paths"]) == {"/orders"}


def test_nested_ownership(install):
    class Auth(Controller):
        path = "/.well-known"

        @get("/oauth-protected-resource")
        async def metadata(self) -> dict:
            return {"owner": "auth"}

    for route in (Auth, Router(path="/", route_handlers=[Auth])):
        app = install(PoppyConfig(organization=ORG), route)
        assert request(app, RESOURCE).json() == {"owner": "auth"}


def test_cookie_policy():
    async def set_cookie(message, scope):
        if message["type"] == "http.response.start":
            message["headers"].append((b"set-cookie", b"session=1"))

    app = Litestar(
        plugins=[PoppyPlugin(PoppyConfig(organization=ORG))], before_send=[set_cookie]
    )
    response = request(app)
    assert response.headers["set-cookie"] == "session=1"
    assert "public" not in response.headers["cache-control"]
    assert request(app, RESOURCE).headers["cache-control"] == "no-store"


def test_api_only_discovery_is_public_not_the_api(install):
    class Auth(AbstractAuthenticationMiddleware):
        async def authenticate_request(self, connection):
            raise NotAuthorizedException()

    @get("/orders")
    async def orders() -> list:
        return []

    api = {
        "type": "openapi",
        "description": "Orders",
        "url": "https://shop.example/openapi.json",
    }
    app = install(
        PoppyConfig(organization=ORG, apis=[api]),
        orders,
        middleware=[DefineMiddleware(Auth)],
    )
    doc = request(app).json()
    assert doc["apis"] == [api]
    assert "web" not in doc
    assert request(app, "/orders").status_code == 401


def test_app_owned_dynamic_and_late_routes(install):
    @get("/.well-known/{name:str}")
    async def dynamic(name: str) -> dict:
        return {"name": name}

    config = PoppyConfig(organization=ORG)
    assert request(install(config, dynamic), RESOURCE).json() == {
        "name": "oauth-protected-resource"
    }

    @get(RESOURCE)
    async def missing() -> Response:
        return Response({"owner": "app"}, status_code=404)

    app = install(config)
    router = app.app if isinstance(app, PoppyMiddleware) else app
    router.register(missing)
    assert request(app, RESOURCE).json() == {"owner": "app"}


def test_guest_fallback_preserves_policy_not_representation(install):
    async def policy(message, scope):
        if message["type"] == "http.response.start":
            message["headers"].extend(
                [
                    (b"strict-transport-security", b"max-age=3600"),
                    (b"x-trace", b"123"),
                    (b"cache-control", b"public"),
                    (b"content-encoding", b"gzip"),
                    (b"etag", b'"old"'),
                    (b"allow", b"DELETE"),
                ]
            )

    origin = "https://app.example"
    app = install(
        PoppyConfig(organization=ORG),
        before_send=[policy],
        cors_config=CORSConfig(allow_origins=[origin]),
    )
    for method, status in (("GET", 404), ("POST", 405)):
        response = request(app, RESOURCE, method, {"origin": origin})
        assert response.status_code == status
        headers = response.headers
        assert headers["access-control-allow-origin"] == origin
        assert "origin" in headers["vary"].lower()
        assert headers["strict-transport-security"] == "max-age=3600"
        assert headers["x-trace"] == "123"
        assert headers["cache-control"] == "no-store"
        assert headers["content-type"] == "application/json; charset=utf-8"
        assert headers["content-length"] == str(len(response.content))
        assert "etag" not in headers and "content-encoding" not in headers
        assert headers.get("allow") == ("GET, HEAD" if status == 405 else None)
        assert response.json()["detail"] == (
            "Not Found" if status == 404 else "Method Not Allowed"
        )


def test_managed_routes_skip_session_and_csrf():
    @get("/orders")
    async def orders() -> list:
        return []

    @post("/orders")
    async def add_order() -> dict:
        return {}

    app = Litestar(
        [orders, add_order],
        plugins=[PoppyPlugin(PoppyConfig(organization=ORG, oauth={"issuer": ISSUER}))],
        middleware=[ServerSideSessionConfig().middleware],
        csrf_config=CSRFConfig(
            secret="test", cookie_name="custom_csrf", exclude_from_csrf_key="skip_csrf"
        ),
    )
    for path in (POPPY, RESOURCE):
        response = request(app, path)
        assert response.status_code == 200
        assert "set-cookie" not in response.headers
        denied = request(app, path, "POST")
        assert denied.status_code == 405
        assert denied.headers["cache-control"] == "no-store"
        assert "set-cookie" not in denied.headers
    assert "set-cookie" in request(app, "/orders").headers
    assert request(app, "/orders", "POST").status_code == 403


def test_unowned_and_spa(install):
    @get("/{path:path}", media_type="text/html")
    async def spa(path: str) -> str:
        return "app"

    for app in (
        install(PoppyConfig(organization=ORG)),
        install(PoppyConfig(organization=ORG, manage_oauth_route=True), spa),
    ):
        missing = request(app, RESOURCE)
        assert missing.status_code == 404
        assert missing.headers["cache-control"] == "no-store"
        assert missing.json() == {"detail": "Not Found"}
        assert request(app, RESOURCE, "POST").status_code == 405


def test_representation_does_not_vary_with_compression():
    @get("/orders")
    async def orders() -> dict:
        return {"foo": "bar"}

    app = Litestar(
        [orders],
        plugins=[PoppyPlugin(PoppyConfig(organization=ORG))],
        compression_config=CompressionConfig(backend="gzip", minimum_size=1),
    )
    headers = {"accept-encoding": "gzip"}
    assert (
        request(app, "/orders", headers=headers).headers["content-encoding"] == "gzip"
    )
    assert "content-encoding" not in request(app, headers=headers).headers


def test_cors_preserves_host_variation():
    app = Litestar(
        plugins=[PoppyPlugin(PoppyConfig(organization=ORG))],
        cors_config=CORSConfig(allow_origins=["https://app.example"]),
    )
    response = request(app, headers={"origin": "https://app.example"})
    assert response.headers["access-control-allow-origin"] == "https://app.example"
    assert set(response.headers["vary"].lower().split(", ")) == {"origin", "host"}


@pytest.mark.parametrize(
    "options",
    [
        {"hosts": []},
        {"hosts": ["127.1"]},
        {"hosts": ["0x7f.0.0.1"]},
        {"hosts": ["1.2.3.999"]},
        {"oauth": {"issuer": "https://auth.example:443"}},
        {
            "oauth": {
                "issuer": ISSUER,
                "scope_hints": {"read": {"changes": "none", "personal_data": 0}},
            }
        },
        {
            "apis": [
                {
                    "type": "mcp",
                    "url": "https://shop.example/mcp#part",
                    "description": "Shop",
                }
            ]
        },
        {"tasks": {"endpoint": "https://a.example/\t"}},
        {"web": {"disabled": True}, "agent": {"protocols": []}},
        {"extensions": {"browser-control": [{"version": "1"}]}},
        {"extensions": {"links": [{"version": "1"}, {"version": "1"}]}},
        {
            "extensions": {
                "shop.example/wrap": [{"version": "1", "extra": {7: "invalid"}}]
            }
        },
        {
            "extensions": {
                "shop.example/wrap": [{"version": "1", "extra": float("nan")}]
            }
        },
        {"supported_versions": {"0.4": "https://other.example/poppy.json"}},
        {"supported_versions": {"0.4": f"https://shop.example{POPPY}/"}},
        {"oauth": {"issuer": ISSUER, "client_secret": "not public"}},
    ],
)
def test_invalid(options):
    with pytest.raises(ValueError):
        PoppyConfig(organization=ORG, **options)


UCP: AgentProtocol = {
    "type": "ucp",
    "endpoint": "https://shop.example/.well-known/ucp",
    "description": "Catalog",
}
CHAT: AgentProtocol = {
    "type": "poppy",
    "endpoint": "https://shop.example/chat",
    "description": "Orders",
    "access": "session",
}
FIELD = {"name": "account", "label": "Account", "secret": False}
MEDIATED = {"version": "1", "scopes": ["read"], "fields": [FIELD]}


def test_agent_extensions_and_join(install):
    protocols = [UCP, CHAT]
    extensions = {
        "ucp": [{"version": "1"}],
        "mediated-sign-in": [MEDIATED],
        "shop.example/gifts": [
            {"version": "1", "endpoint": "https://shop.example/wrap"}
        ],
    }
    web = {"browser_session_endpoint": "https://shop.example/join"}
    app = install(
        PoppyConfig(
            organization=ORG,
            oauth={"issuer": ISSUER},
            agent={"protocols": protocols},
            extensions=extensions,
            web=web,
        )
    )
    doc = request(app).json()
    assert doc["agent"]["protocols"] == protocols
    assert doc["extensions"] == extensions
    assert doc["web"] == web


@pytest.mark.parametrize(
    ("fields", "error"),
    [
        ([], "needs fields and scopes"),
        ([FIELD, FIELD], "unique, non-reserved"),
        ([{**FIELD, "name": "client_secret"}], "unique, non-reserved"),
        ([{"name": "pin", "label": "PIN"}], "specify secret"),
        ([{**FIELD, "secret": 1}], "secret must be a boolean"),
    ],
)
def test_invalid_mediated_fields(fields, error):
    with pytest.raises(ValueError, match=error):
        PoppyConfig(
            organization=ORG,
            oauth={"issuer": ISSUER},
            extensions={"mediated-sign-in": [{**MEDIATED, "fields": fields}]},
        )


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"extensions": {"mediated-sign-in": [MEDIATED]}}, "disabled sign-in"),
        ({"agent": {"protocols": [UCP]}}, "UCP Ask requires"),
        (
            {
                "agent": {
                    "protocols": [{**UCP, "endpoint": "https://shop.example/other"}]
                },
                "extensions": {"ucp": [{"version": "1"}]},
            },
            "UCP Ask requires",
        ),
        (
            {
                "agent": {"protocols": [{**UCP, "access": "session"}]},
                "extensions": {"ucp": [{"version": "1"}]},
            },
            "Invalid Poppy access",
        ),
        (
            {"agent": {"protocols": [{**CHAT, "access": "signed_in"}]}},
            "needs an enabled issuer",
        ),
        (
            {"agent": {"protocols": [{**CHAT, "access": "wrong"}]}},
            "Invalid Poppy access",
        ),
        (
            {"extensions": {"Shop.example/gifts": [{"version": "1"}]}},
            "Namespace extensions",
        ),
        ({"extensions": {"gifts": [{"version": "1"}]}}, "Namespace extensions"),
        (
            {
                "extensions": {
                    "shop.example/gifts": [
                        {"version": "1", "endpoint": "http://shop.example/wrap"}
                    ]
                }
            },
            "extension endpoint must be an HTTPS URL",
        ),
        (
            {"web": {"browser_session_endpoint": "https://shop.example/join/"}},
            "trailing slash",
        ),
    ],
)
def test_invalid_channel(options, error):
    with pytest.raises(ValueError, match=error):
        PoppyConfig(organization=ORG, **options)


@pytest.mark.parametrize("prefix", ["/.", "/old/..", "/old/%2E%2e"])
def test_version_dot_segments(prefix):
    with pytest.raises(ValueError, match="same-host version URL"):
        PoppyConfig(
            organization=ORG,
            supported_versions={"0.4": f"https://shop.example{prefix}{POPPY}"},
        )
