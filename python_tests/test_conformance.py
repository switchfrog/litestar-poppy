import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
import trustme
import uvicorn
from litestar import Litestar, get

from litestar_poppy import PoppyConfig, PoppyMiddleware, PoppyPlugin

SUITE = Path(os.getenv("POPPY_CONFORMANCE", "../poppy-conformance"))
VECTORS = json.loads((SUITE / "vectors/config-vectors.json").read_text())["vectors"]
assert len(VECTORS) == 50


@pytest.mark.parametrize("case", VECTORS, ids=lambda case: case["id"])
def test_config(case):
    if case["valid"]:
        PoppyConfig(**case["config"])
    else:
        with pytest.raises((TypeError, ValueError)):
            PoppyConfig(**case["config"])


@pytest.mark.parametrize("mode", ["none", "configured", "disabled"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_uvicorn(mode, scheme, tmp_path):
    tls = {}
    env = os.environ.copy()
    if scheme == "https":
        ca = trustme.CA()
        cert = ca.issue_cert("127.0.0.1")
        ca.cert_pem.write_to_path(tmp_path / "ca.pem")
        cert.private_key_and_cert_chain_pem.write_to_path(tmp_path / "server.pem")
        env.update(NODE_EXTRA_CA_CERTS=str(tmp_path / "ca.pem"))
        tls["ssl_certfile"] = str(tmp_path / "server.pem")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = f"127.0.0.1:{sock.getsockname()[1]}"
        issuer = f"https://{host}"
        origin = f"{scheme}://{host}"
        args = ["node", str(SUITE / "dist/cli.js"), "--url", origin, "--oauth", mode]
        options = {}
        if mode != "none":
            args.extend(["--issuer", issuer])
            options["oauth"] = {
                "issuer": issuer,
                "disabled": mode == "disabled",
                "scopes_supported": [] if mode == "disabled" else ["read"],
                "scopes": {"read": "Read orders"},
            }

        @get("/.well-known/oauth-authorization-server")
        async def metadata() -> dict:
            return {
                "issuer": issuer,
                "protected_resources": [issuer],
                "authorization_endpoint": issuer + "/authorize",
                "token_endpoint": issuer + "/token",
                "revocation_endpoint": issuer + "/revoke",
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "response_types_supported": ["code"],
            }

        config = PoppyConfig(
            organization={"name": "Shop", "domain": "example.test"},
            hosts=[host, "example.test", "shop.example.test:8443"],
            **options,
        )
        app = (
            Litestar([metadata], plugins=[PoppyPlugin(config)])
            if scheme == "https"
            else PoppyMiddleware(Litestar([metadata]), config)
        )
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", **tls))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]})
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                assert thread.is_alive() and time.monotonic() < deadline
                time.sleep(0.01)
            extra = [
                "--host",
                "example.test",
                "--allow-host",
                "shop.example.test:8443",
                "--allow-host",
                host,
            ]
            subprocess.run(args + extra, check=True, env=env, timeout=30)
            if scheme == "https" and "POPPY_VALIDATOR" in env:
                env["POPPY_VALIDATOR_ALLOW_PRIVATE"] = "1"
                subprocess.run(
                    args + ["--run-official-validator"], check=True, env=env, timeout=90
                )
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()
