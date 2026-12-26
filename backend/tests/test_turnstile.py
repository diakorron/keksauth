"""Unit and integration tests for optional Cloudflare Turnstile verification."""

from __future__ import annotations

import json
import os
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import text

from keksauth.api.deps import get_http_client
from keksauth.config import Settings, get_settings
from keksauth.database import Base
from keksauth.main import create_app
from keksauth.security import Ed25519KeyManager, verify_turnstile_token
from keksauth.services import seed_initial_data


def test_settings_requires_turnstile_keys_when_enabled() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.turnstile_enabled is False

    with pytest.raises(ValidationError, match="TURNSTILE_SITE_KEY"):
        Settings(_env_file=None, turnstile_enabled=True, turnstile_secret_key="sec")
    with pytest.raises(ValidationError, match="TURNSTILE_SECRET_KEY"):
        Settings(_env_file=None, turnstile_enabled=True, turnstile_site_key="site")

    valid = Settings(
        _env_file=None,
        turnstile_enabled=True,
        turnstile_site_key="0x4AAAAAA_site",
        turnstile_secret_key="0x4AAAAAA_secret",
        turnstile_expected_hostnames=["auth.clckr.bond"],
    )
    assert valid.turnstile_expected_hostnames == ["auth.clckr.bond"]


async def test_verify_turnstile_token_unit_cases() -> None:
    captured: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        parsed = parse_qs(request.content.decode("utf-8"))
        captured.append({k: v[0] for k, v in parsed.items()})
        tok = parsed.get("response", [""])[0]
        if tok == "ok-tok":
            return httpx.Response(200, json={"success": True, "hostname": "auth.clckr.bond"})
        if tok == "wrong-host":
            return httpx.Response(200, json={"success": True, "hostname": "evil.example"})
        if tok == "http-500":
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"success": False, "error-codes": ["invalid-input"]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_client:
        assert (
            await verify_turnstile_token(
                mock_client,
                secret="sec",
                token=None,
                expected_hostnames={"auth.clckr.bond"},
            )
            is False
        )
        assert (
            await verify_turnstile_token(
                mock_client,
                secret="sec",
                token="bad-tok",
                expected_hostnames={"auth.clckr.bond"},
            )
            is False
        )
        assert (
            await verify_turnstile_token(
                mock_client,
                secret="sec",
                token="wrong-host",
                expected_hostnames={"auth.clckr.bond"},
            )
            is False
        )
        assert (
            await verify_turnstile_token(
                mock_client,
                secret="sec",
                token="http-500",
                expected_hostnames={"auth.clckr.bond"},
            )
            is False
        )
        assert (
            await verify_turnstile_token(
                mock_client,
                secret="sec",
                token="ok-tok",
                remote_ip="203.0.113.10",
                expected_hostnames={"AUTH.CLCKR.BOND"},
            )
            is True
        )
        assert captured[-1]["remoteip"] == "203.0.113.10"


async def test_verify_turnstile_token_fails_closed_on_network_error() -> None:
    def failing_handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network down")

    async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as mock_client:
        ok = await verify_turnstile_token(
            mock_client,
            secret="sec",
            token="any-token",
        )
        assert ok is False


async def test_auth_config_when_turnstile_disabled(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/auth/config")
    assert resp.status_code == 200
    assert resp.json() == {"turnstile_enabled": False, "turnstile_site_key": None}


async def test_auth_endpoints_enforce_turnstile_when_enabled(
    signing_keys: Ed25519KeyManager,
) -> None:
    base = get_settings()
    db_url = os.getenv("TEST_DATABASE_URL", base.database_url)
    cfg = Settings(
        _env_file=None,
        database_url=db_url,
        issuer_url="http://testserver",
        cookie_secure=False,
        bootstrap_admin_login="admin",
        bootstrap_admin_password="admin",
        bootstrap_admin_email="admin@admin.com",
        serve_frontend_dist=False,
        turnstile_enabled=True,
        turnstile_site_key="0x4TEST_SITE_KEY",
        turnstile_secret_key="0x4TEST_SECRET_KEY",
        turnstile_expected_hostnames=["auth.clckr.bond"],
    )
    app = create_app(cfg, key_manager=signing_keys)

    def siteverify(request: httpx.Request) -> httpx.Response:
        parsed = parse_qs(request.content.decode("utf-8"))
        tok = parsed.get("response", [""])[0]
        if tok == "valid-token":
            return httpx.Response(200, json={"success": True, "hostname": "auth.clckr.bond"})
        if tok == "wrong-host-token":
            return httpx.Response(200, json={"success": True, "hostname": "other.example"})
        return httpx.Response(200, json={"success": False})

    async with httpx.AsyncClient(transport=httpx.MockTransport(siteverify)) as mock_http:
        app.dependency_overrides[get_http_client] = lambda: mock_http
        async with app.state.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.execute(
                text(
                    "TRUNCATE TABLE user_consents, refresh_tokens, authorization_codes, "
                    "sso_sessions, oauth_clients, users RESTART IDENTITY CASCADE"
                )
            )
        async with app.state.session_factory() as session:
            await seed_initial_data(session, cfg)

        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Origin": "http://testserver"},
            ) as http_client:
                config_resp = await http_client.get("/api/v1/auth/config")
                assert config_resp.status_code == 200
                body = config_resp.json()
                assert body == {
                    "turnstile_enabled": True,
                    "turnstile_site_key": "0x4TEST_SITE_KEY",
                }
                assert "0x4TEST_SECRET_KEY" not in json.dumps(body)

                # Missing token on login/register -> 403
                no_tok_login = await http_client.post(
                    "/api/v1/auth/login",
                    json={"login": "admin", "password": "admin"},
                )
                assert no_tok_login.status_code == 403

                no_tok_reg = await http_client.post(
                    "/api/v1/auth/register",
                    json={"login": "botuser", "email": "b@e.com", "password": "password123"},
                )
                assert no_tok_reg.status_code == 403

                # Wrong hostname -> 403
                bad_host = await http_client.post(
                    "/api/v1/auth/login",
                    json={
                        "login": "admin",
                        "password": "admin",
                        "turnstile_token": "wrong-host-token",
                    },
                )
                assert bad_host.status_code == 403

                # Invalid token -> 403
                bad_tok = await http_client.post(
                    "/api/v1/auth/login",
                    json={
                        "login": "admin",
                        "password": "admin",
                        "turnstile_token": "invalid-token",
                    },
                )
                assert bad_tok.status_code == 403

                # Valid token on login -> 200
                ok_login = await http_client.post(
                    "/api/v1/auth/login",
                    json={
                        "login": "admin",
                        "password": "admin",
                        "turnstile_token": "valid-token",
                    },
                    headers={"CF-Connecting-IP": "198.51.100.7"},
                )
                assert ok_login.status_code == 200

                # Valid token on register -> 201
                ok_reg = await http_client.post(
                    "/api/v1/auth/register",
                    json={
                        "login": "realuser",
                        "email": "real@example.com",
                        "password": "password123",
                        "turnstile_token": "valid-token",
                    },
                )
                assert ok_reg.status_code == 201
        finally:
            await app.state.engine.dispose()
