from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address
from types import MappingProxyType
from typing import Literal, NamedTuple, NewType, cast
from urllib.parse import unquote, urlsplit

from litestar.utils import normalize_path

if sys.version_info >= (3, 11):
    from typing import NotRequired, TypedDict, Unpack
else:
    from typing_extensions import NotRequired, TypedDict, Unpack

POPPY = "/.well-known/poppy.json"
RESOURCE = "/.well-known/oauth-protected-resource"

Host = NewType("Host", str)
Fields = dict[str, object]
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
_STANDARD = {
    "browser-control",
    "disclosures",
    "links",
    "mediated-sign-in",
    "operations",
    "ucp",
}


def _fields(value: object, path: str, schema: type | None = None) -> Fields:
    fields = dict(cast(Fields, value)) if isinstance(value, dict) else None
    if fields is None or any(type(k) is not str for k in fields):
        raise ValueError(f"{path} must be a dictionary with string keys")
    if schema and (extra := fields.keys() - schema.__annotations__.keys()):
        raise ValueError(f"Unknown {path} field: {min(extra)}")
    return fields


def _items(value: object, path: str) -> tuple[object, ...]:
    if type(value) is list or type(value) is tuple:
        return tuple(cast(Sequence[object], value))
    raise ValueError(f"{path} must be a list or tuple")


def _text(value: object, path: str) -> str:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\ufeff" in value
    ):
        raise ValueError(f"{path} must be nonempty text without surrounding whitespace")
    return value


def _flag(fields: Fields, key: str) -> bool:
    value = fields.get(key, False)
    if type(value) is not bool:
        raise ValueError(f"{key} must be a boolean")
    return value


def _host(value: object) -> Host:
    authority = _text(value, "host")
    name, colon, port = authority.partition(":")
    # urlsplit also accepts single labels and out-of-range ports.
    if len(name) > 253 or not re.fullmatch(rf"{_LABEL}(?:\.{_LABEL})+", name):
        raise ValueError("Use an exact dotted hostname or IPv4 address")
    if colon and (
        not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535 or port == "443"
    ):
        raise ValueError("Use a non-default port from 1 to 65535; omit :443")
    # Browsers interpret a numeric last label as a possible short, octal or hex IP.
    if re.fullmatch(r"[0-9]+|0[xX][0-9a-fA-F]*", name.rpartition(".")[2]):
        try:
            if IPv4Address(name).is_unspecified:
                raise ValueError
        except ValueError:
            raise ValueError("Expected a canonical, nonzero IPv4 address") from None
    return Host(authority.lower())


class Endpoint(NamedTuple):
    host: Host
    path: str

    @property
    def has_dot_segments(self) -> bool:
        return any(segment in (".", "..") for segment in self.path.split("/"))


def _url(value: object, path: str, *, base: bool = False) -> Endpoint:
    url = _text(value, path)
    # urlsplit silently strips controls and accepts malformed percent escapes.
    if not url.startswith("https://") or re.search(
        r"[^A-Za-z0-9._~:/?@!$&'()*+,;=%-]|%(?![0-9a-fA-F]{2})", url
    ):
        raise ValueError(f"{path} must be an HTTPS URL without a fragment")
    parts = urlsplit(url)
    endpoint = Endpoint(_host(parts.netloc), unquote(parts.path, errors="strict"))
    if base and ("?" in url or endpoint.has_dot_segments):
        raise ValueError(f"{path} must not include a query or dot segments")
    return endpoint


def _scope(value: object) -> str:
    token = _text(value, "scope")
    if not re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", token):
        raise ValueError("Expected an RFC 6749 scope token")
    return token


def _oauth(value: object) -> tuple[Fields, tuple[str, ...]]:
    auth = _fields(value, "oauth", OAuth)
    _url(auth.get("issuer"), "oauth.issuer", base=True)
    _flag(auth, "disabled")
    if "scopes" in auth:
        auth["scopes"] = {
            _scope(k): _text(v, "scope description")
            for k, v in _fields(auth["scopes"], "oauth.scopes").items()
        }
    if "scope_hints" in auth:
        hints = {}
        for key, raw in _fields(auth["scope_hints"], "oauth.scope_hints").items():
            hint = _fields(raw, "scope hint", ScopeHint)
            if (
                _text(hint.get("changes"), "changes")
                not in ("none", "reversible", "irreversible")
                or "personal_data" not in hint
            ):
                raise ValueError("A hint needs changes and personal_data")
            _flag(hint, "personal_data")
            hints[_scope(key)] = hint
        auth["scope_hints"] = hints
    scopes = _items(auth.pop("scopes_supported", ()), "scopes_supported")
    return auth, tuple(_scope(token) for token in scopes)


def _json(value: object) -> object:
    # json.dumps coerces non-string keys and accepts subclasses with custom iteration.
    if isinstance(value, dict):
        return {
            k: _json(v) for k, v in _fields(cast(Fields, value), "extension").items()
        }
    if type(value) in (list, tuple):
        return tuple(_json(v) for v in _items(value, "extension"))
    if value is None or type(value) in (str, bool, int, float):
        return value
    raise ValueError("Extensions accept plain JSON values only")


def _mediated(entry: Fields) -> None:
    fields = _items(entry.get("fields"), "mediated fields")
    scopes = _items(entry.get("scopes"), "mediated scopes")
    if not fields or not scopes:
        raise ValueError("Mediated sign-in needs fields and scopes")
    names = {
        "grant_type",
        "scope",
        "resource",
        "client_id",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
        "sign_in_id",
        "one_time_code",
    }
    for value in fields:
        field = _fields(value, "credential field")
        name = _text(field.get("name"), "field name")
        if name in names or "secret" not in field:
            raise ValueError("Use unique, non-reserved names and specify secret")
        names.add(name)
        _text(field.get("label"), "field label")
        _flag(field, "secret")
    for token in scopes:
        _scope(token)


def _extensions(value: object, join: bool, sign_in: bool) -> Fields:
    extensions = _fields(value, "extensions")
    for name, raw in extensions.items():
        if name not in _STANDARD:
            prefix, _, suffix = name.partition("/")
            # Poppy-Extensions carries RFC 9651 strings, not arbitrary Unicode.
            if (
                prefix != prefix.lower()
                or ":" in prefix
                or not re.fullmatch(r"[!-~]+", suffix)
            ):
                raise ValueError("Namespace extensions as example.com/name")
            _host(prefix)
        entries = _items(raw, name)
        if not entries or (name == "mediated-sign-in" and not sign_in):
            raise ValueError(f"Missing versions or disabled sign-in for {name}")
        versions: dict[str, object] = {}
        for item in entries:
            entry = _fields(item, name)
            version = _text(entry.get("version"), "extension version")
            if not re.fullmatch("[1-9][0-9]*", version) or version in versions:
                raise ValueError("List each extension major version once")
            if "endpoint" in entry:
                _url(entry["endpoint"], "extension endpoint")
            if (name, version) == ("mediated-sign-in", "1"):
                _mediated(entry)
            if not join and (
                (name, version) == ("browser-control", "1")
                or (name == "operations" and version == "3" and "endpoint" in entry)
            ):
                raise ValueError(f"{name} requires browser_session_endpoint")
            versions[version] = _json(entry)
        extensions[name] = tuple(versions.values())
    return extensions


def _channels(config: Fields, sign_in: bool, hosts: set[Host]) -> Fields:
    web = _fields(config.get("web", {}), "web", Web)
    join = "browser_session_endpoint" in web
    disabled = _flag(web, "disabled")
    unscoped = _flag(web, "unscoped")
    if (unscoped and not join) or (disabled and join):
        raise ValueError("Browser join requires enabled web; unscoped requires join")
    if join:
        endpoint = _url(
            web["browser_session_endpoint"], "browser_session_endpoint", base=True
        )
        if endpoint.path.endswith("/"):
            raise ValueError("Omit the trailing slash from browser_session_endpoint")
    result: Fields = {}
    if "web" in config or not (config.get("apis") or "agent" in config):
        result["web"] = web
    extensions = _extensions(config.get("extensions", {}), join, sign_in)
    if extensions:
        result["extensions"] = extensions
    if "tasks" in config:
        tasks = _fields(config["tasks"], "tasks", Tasks)
        _url(tasks.get("endpoint"), "tasks.endpoint")
        result["tasks"] = tasks
    apis: list[Fields] = []
    for item in _items(config.get("apis", ()), "apis"):
        api = _fields(item, "api", API)
        if _text(api.get("type"), "api.type") not in ("openapi", "mcp"):
            raise ValueError("Expected an openapi or mcp API")
        _url(api.get("url"), "api.url")
        _text(api.get("description"), "api.description")
        apis.append(api)
    if apis:
        result["apis"] = apis
    if "agent" in config:
        agent = _fields(config["agent"], "agent", Agent)
        protocols: list[Fields] = []
        for item in _items(agent.get("protocols"), "agent.protocols"):
            protocol = _fields(item, "protocol", AgentProtocol)
            kind = _text(protocol.get("type"), "protocol.type")
            _text(protocol.get("description"), "protocol.description")
            host = _url(protocol.get("endpoint"), "protocol.endpoint").host
            if kind == "ucp" and (
                "ucp" not in extensions
                or hosts != {host}
                or protocol["endpoint"] != f"https://{host}/.well-known/ucp"
            ):
                raise ValueError(
                    "UCP Ask requires extensions.ucp and the site's UCP profile"
                )
            if "access" in protocol:
                access = _text(protocol["access"], "access")
                if (
                    kind != "poppy"
                    or access not in ("session", "signed_in")
                    or (access == "signed_in" and not sign_in)
                ):
                    raise ValueError(
                        "Invalid Poppy access; signed_in needs an enabled issuer"
                    )
            protocols.append(protocol)
        if not protocols:
            raise ValueError("List at least one agent protocol")
        result["agent"] = {"protocols": protocols}
    elif disabled and not apis:
        raise ValueError("Disabled web requires an API or agent")
    return result


class Document(NamedTuple):
    body: bytes
    etag: bytes

    @classmethod
    def encode(cls, fields: Fields) -> Document:
        body = json.dumps(
            fields, allow_nan=False, ensure_ascii=False, separators=(",", ":")
        ).encode()
        return cls(body, b'"' + sha256(body).hexdigest().encode() + b'"')


class Organization(TypedDict):
    name: str
    domain: str
    logo_uri: NotRequired[str]


class Web(TypedDict, total=False):
    disabled: bool
    unscoped: bool
    browser_session_endpoint: str


class ScopeHint(TypedDict):
    changes: Literal["none", "reversible", "irreversible"]
    personal_data: bool


class OAuth(TypedDict):
    issuer: str
    disabled: NotRequired[bool]
    scopes_supported: NotRequired[list[str]]
    scopes: NotRequired[dict[str, str]]
    scope_hints: NotRequired[dict[str, ScopeHint]]


class API(TypedDict):
    type: Literal["openapi", "mcp"]
    url: str
    description: str


class AgentProtocol(TypedDict):
    type: str
    endpoint: str
    description: str
    access: NotRequired[Literal["session", "signed_in"]]


class Agent(TypedDict):
    protocols: list[AgentProtocol]


class Tasks(TypedDict):
    endpoint: str


class Options(TypedDict, total=False):
    protocol_version: Literal["1.0"]
    supported_versions: dict[str, str]
    web: Web
    apis: list[API]
    agent: Agent
    tasks: Tasks
    extensions: Mapping[str, Sequence[Mapping[str, object]]]
    oauth: OAuth
    hosts: list[str]
    manage_oauth_route: bool


@dataclass(frozen=True, slots=True, init=False)
class PoppyConfig:
    """Compile public metadata once, before accepting requests."""

    documents: Mapping[tuple[str, Host], Document]
    manage_oauth_route: bool | None

    def __init__(
        self, *, organization: Organization, **options: Unpack[Options]
    ) -> None:
        config = _fields(options, "config", Options)
        org = _fields(organization, "organization", Organization)
        _text(org.get("name"), "organization.name")
        domain = _host(org.get("domain"))
        if "logo_uri" in org:
            _url(org["logo_uri"], "organization.logo_uri")
        hosts = (
            {_host(item) for item in _items(config["hosts"], "hosts")}
            if "hosts" in config
            else {domain}
        )
        if not hosts:
            raise ValueError("hosts must not be empty")
        if _text(config.get("protocol_version", "1.0"), "protocol_version") != "1.0":
            raise ValueError("Only Poppy 1.0 is supported")
        auth, scopes = _oauth(config["oauth"]) if "oauth" in config else ({}, ())
        manage = (
            _flag(config, "manage_oauth_route")
            if "manage_oauth_route" in config
            else (True if auth else None)
        )
        base = _channels(config, bool(auth) and not auth.get("disabled"), hosts)
        versions = _fields(config.get("supported_versions", {}), "supported_versions")
        for version, url in versions.items():
            target = _url(url, "supported_versions")
            if (
                not re.fullmatch(r"[0-9]+\.[0-9]+", version)
                or version == "1.0"
                or hosts != {target.host}
                or target.has_dot_segments
                or normalize_path(target.path) in (POPPY, RESOURCE)
            ):
                raise ValueError("Use another major.minor and a same-host version URL")
        if versions:
            base["supported_versions"] = versions
        docs: dict[tuple[str, Host], Document] = {}
        if auth:
            base["auth"] = auth
        for host in hosts:
            data = dict(
                base, protocol_version="1.0", organization=dict(org, domain=host)
            )
            if auth and manage:
                resource: Fields = {
                    "resource": f"https://{host}",
                    "authorization_servers": [auth["issuer"]],
                }
                if scopes:
                    resource["scopes_supported"] = scopes
                docs[RESOURCE, host] = Document.encode(resource)
            docs[POPPY, host] = Document.encode(data)
        object.__setattr__(self, "documents", MappingProxyType(docs))
        object.__setattr__(self, "manage_oauth_route", manage)
