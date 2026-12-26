"""Unit and integration tests for optional X-Origin-Secret enforcement."""

from __future__ import annotations

import os

from httpx import ASGITransport, AsyncClient

from keksauth.config import Settings, get_settings
from keksauth.main import create_app
from keksauth.security import Ed25519KeyManager


async def test_origin_secret_disabled_by_default(client: AsyncClient) -> None:
    cfg = Settings(_env_file=None)
    assert cfg.origin_secret == ""
    resp = await client.get("/.well-known/openid-configuration")
    assert resp.status_code == 200


async def test_origin_secret_blocks_missing_or_wrong_header(
    signing_keys: Ed25519KeyManager,
) -> None:
    secret = "a" * 64
    base = get_settings()
    db_url = os.getenv("TEST_DATABASE_URL", base.database_url)
    cfg = Settings(
        _env_file=None,
        database_url=db_url,
        issuer_url="http://testserver",
        cookie_secure=False,
        serve_frontend_dist=False,
        origin_secret=secret,
    )
    app = create_app(cfg, key_manager=signing_keys)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as http_client:
            # Missing header -> 403 without leaking header name
            missing = await http_client.get("/.well-known/openid-configuration")
            assert missing.status_code == 403
            assert missing.json() == {"detail": "Forbidden"}
            assert "origin" not in missing.text.lower()
            assert missing.headers.get("X-Content-Type-Options") == "nosniff"

            # Wrong header -> 403
            wrong = await http_client.get(
                "/.well-known/openid-configuration",
                headers={"X-Origin-Secret": "b" * 64},
            )
            assert wrong.status_code == 403

            # Protected API endpoint without header -> 403
            health_no_hdr = await http_client.get("/api/v1/health")
            assert health_no_hdr.status_code == 403

            # ACME HTTP-01 challenge path bypasses origin secret check
            acme = await http_client.get("/.well-known/acme-challenge/test-token")
            assert acme.status_code == 404

            # Valid header (case-insensitive header name) -> 200
            ok = await http_client.get(
                "/.well-known/openid-configuration",
                headers={"x-origin-secret": secret},
            )
            assert ok.status_code == 200
            assert "x-origin-secret" not in {k.lower() for k in ok.headers}
    finally:
        await app.state.engine.dispose()
