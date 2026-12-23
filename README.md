# litestar-poppy

Litestar plugin and ASGI middleware for [Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/docs/1.0/spec.md) AI agent discovery. Serves `/.well-known/poppy.json` and optional [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) OAuth protected resource metadata at `/.well-known/oauth-protected-resource` so personal AI agents can discover your site, APIs, and OAuth server.

Requires Litestar `>=2.19,<3` and Python 3.10+ (tested through 3.14).

## Install

```sh
pip install litestar-poppy
```

Pass your public organization name and hostname to `PoppyConfig` and install `PoppyPlugin`:

```python
from litestar import Litestar
from litestar_poppy import PoppyConfig, PoppyPlugin

config = PoppyConfig(
    organization={"name": "Example", "domain": "example.com"},
)
app = Litestar(plugins=[PoppyPlugin(config)])
```

Try it locally—the `Host` header matters:

```sh
curl -i -H 'Host: example.com' http://127.0.0.1:8000/.well-known/poppy.json
```

```json
{"web":{},"protocol_version":"1.0","organization":{"name":"Example","domain":"example.com"}}
```

`"web": {}` tells personal agents they can browse signed out. `PoppyPlugin` installs hidden ASGI routes excluded from your OpenAPI schema, authentication, sessions, CSRF cookies, and compression (keeping strong ETags intact). It sets no cookies, makes no outbound calls, and does not verify tokens or implement the services you advertise.

## Who owns `/.well-known/oauth-protected-resource`?

Agents also check `/.well-known/oauth-protected-resource`. A JSON `404` means "no OAuth issuer"; a `200` returning your SPA's HTML homepage means "here is my OAuth metadata," followed by a JSON parse error.

Without `oauth`, your Litestar routes get first refusal. Existing handlers keep working, and an unmatched Litestar `404` becomes a JSON `404` with `Cache-Control: no-store`. If a catch-all route serves your SPA on unknown paths, pass `manage_oauth_route=True` to `PoppyConfig` to reserve that path for the JSON `404`.

With `oauth`, the plugin serves [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata on `/.well-known/oauth-protected-resource` by default. If your app already publishes that route, set `manage_oauth_route=False` in `PoppyConfig` to leave it untouched. Your OAuth issuer must list each origin (for example `https://example.com`, with no trailing slash) in its `protected_resources`.

## Advertising APIs, OAuth, and agent endpoints

Keep only the channels you actually serve—everything in `poppy.json` is public:

```python
from litestar import Litestar
from litestar_poppy import PoppyConfig, PoppyPlugin

config = PoppyConfig(
    organization={
        "name": "Example",
        "domain": "example.com",
        "logo_uri": "https://example.com/logo.png",
    },
    web={"browser_session_endpoint": "https://example.com/join"},  # /join is implemented by your app
    apis=[
        {
            "type": "mcp",
            "url": "https://example.com/mcp",
            "description": "Search the catalog",
        },
        {
            "type": "openapi",
            "url": "https://example.com/openapi.json",
            "description": "Orders and returns",
        },
    ],
    oauth={
        "issuer": "https://auth.example.com",
        "scopes_supported": ["orders:read", "poppy:browser-sign-in"],
        "scopes": {
            "orders:read": "Read orders",
            "poppy:browser-sign-in": "Sign in to the website",
        },
        "scope_hints": {
            "orders:read": {"changes": "none", "personal_data": True},
        },
    },
    agent={
        "protocols": [
            {
                "type": "poppy",
                "endpoint": "https://example.com/chat",
                "description": "Ask about orders",
                "access": "session",
            }
        ]
    },
    tasks={"endpoint": "https://example.com/tasks"},
    extensions={
        "example.com/gift-wrap": [
            {"version": "1", "endpoint": "https://example.com/wrap"}
        ]
    },
)

app = Litestar(plugins=[PoppyPlugin(config)])
```

`PoppyConfig` validates and encodes the JSON documents once at construction (you can also unpack parsed JSON as `PoppyConfig(**data)`). Omit optional fields rather than passing `None`. All URLs must use `https://` without credentials, fragments, or `:443`; `oauth["issuer"]` and `web["browser_session_endpoint"]` cannot contain a query string or dot segments, and `browser_session_endpoint` must omit a trailing slash.

`scopes` and `scope_hints` go under `auth` in `/.well-known/poppy.json`, while a non-empty `scopes_supported` list goes into `/.well-known/oauth-protected-resource`. Set `"disabled": True` in `oauth` to keep your issuer identity published while pausing agent sign-in (`"access": "signed_in"` on a `"poppy"` agent protocol requires an enabled issuer).

When neither `apis` nor `agent` is configured, `web` defaults to `{}`. If you list `apis` (`"openapi"` or `"mcp"`) or `agent`, pass `web={}` explicitly when you also want to advertise signed-out web browsing. Use `web={"disabled": True}` to tell agents not to browse the website—disabled web requires at least one entry in `apis` or `agent` (raises `ValueError` otherwise) and cannot be combined with `browser_session_endpoint`. Set `"unscoped": True` on `web` only when browser sign-in grants full account access.

## Hosts, proxies, and caching

Serve discovery over HTTPS at the origin root and preserve `Host` at your reverse proxy; forwarding headers are ignored, and unlisted hosts receive a non-cacheable JSON `404` on managed paths.

By default, only `organization["domain"]` matches. Passing `hosts` **replaces** that list, giving each host its own `organization.domain` and OAuth `resource`:

```python
from litestar import Litestar
from litestar_poppy import PoppyConfig, PoppyPlugin

config = PoppyConfig(
    organization={"name": "Example", "domain": "example.com"},
    hosts=["example.com", "shop.example.com:8443"],
)
app = Litestar(plugins=[PoppyPlugin(config)])
```

Use dotted ASCII hostnames or canonical nonzero IPv4 addresses, including non-default ports while omitting `:443` (for local browser checks, include `"127.0.0.1:8000"` rather than `"localhost:8000"`). If you advertise `browser_session_endpoint`, make sure its join cookie reaches every listed host. Links in `supported_versions` (such as `supported_versions={"0.4": "https://example.com/poppy-0.4.json"}`) must stay on the serving host and are allowed only on single-host configurations.

`200` and `304` responses send `Cache-Control: private, max-age=300`, `Vary: Host`, and a strong `ETag` (`If-None-Match` and `If-Match`). Error responses send `Cache-Control: no-store`.

## Running outside Litestar's router

`PoppyPlugin` requires your Litestar app to be mounted at the origin root. If your app uses a path prefix, sits behind an ASGI guard that redirects anonymous requests before routing, or runs inside another ASGI mount, wrap the root ASGI app with `PoppyMiddleware` **instead of** installing `PoppyPlugin`:

```python
from litestar import Litestar, get
from litestar_poppy import PoppyConfig, PoppyMiddleware


@get("/")
async def index() -> dict[str, bool]:
    return {"ok": True}


config = PoppyConfig(
    organization={"name": "Example", "domain": "example.com"},
)
app = PoppyMiddleware(Litestar(route_handlers=[index]), config)
```

The same `manage_oauth_route` behavior applies. Wrapping a generic ASGI app without `oauth` turns an upstream `404` on `/.well-known/oauth-protected-resource` into a JSON `404`; set `manage_oauth_route=False` to preserve upstream errors verbatim.

## License

[MIT](https://github.com/switchfrog/litestar-poppy/blob/main/LICENSE)
