"""Defensive security & attack-resistance regression tests against PostgreSQL."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from httpx import ASGITransport, AsyncClient


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


async def _issue_demo_tokens(
    client: AsyncClient,
    *,
    login: str = "secuser",
    email: str = "sec@example.com",
    password: str = "strongpass",
    scope: str = "openid profile email offline_access",
) -> tuple[dict, str, str]:
    reg = await client.post(
        "/api/v1/auth/register",
        json={"login": login, "email": email, "password": password},
    )
    assert reg.status_code == 201
    verifier, challenge = _pkce_pair()
    consent = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "scope": scope,
            "state": "st",
            "nonce": "nn",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "approved": True,
        },
    )
    assert consent.status_code == 200
    code = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]
    tok = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:9000/callback",
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200
    return tok.json(), code, verifier


@pytest.mark.parametrize(
    "evil_uri",
    [
        "https://evil.example/callback",
        "http://localhost:9000.evil.example/callback",
        "http://localhost:9000/callback/",
        "http://localhost:9000/callback?extra=1",
        "javascript:alert(1)",
    ],
)
async def test_attack_open_redirect_blocked(client: AsyncClient, evil_uri: str) -> None:
    resp = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": evil_uri,
            "response_type": "code",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


async def test_attack_pkce_downgrade_and_unicode_verifier(client: AsyncClient) -> None:
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})

    # Create public client requiring PKCE S256.
    pub = await client.post(
        "/api/v1/clients",
        json={
            "name": "SPA App",
            "redirect_uris": ["http://localhost:4000/cb"],
            "is_confidential": False,
            "is_trusted": False,
        },
    )
    assert pub.status_code == 201
    pub_id = pub.json()["client_id"]

    # Missing code_challenge on public client -> rejected.
    no_pkce = await client.get(
        "/oauth/authorize",
        params={
            "client_id": pub_id,
            "redirect_uri": "http://localhost:4000/cb",
            "response_type": "code",
        },
        follow_redirects=False,
    )
    assert no_pkce.status_code == 400

    # Plain PKCE downgrade -> rejected.
    plain_pkce = await client.get(
        "/oauth/authorize",
        params={
            "client_id": pub_id,
            "redirect_uri": "http://localhost:4000/cb",
            "response_type": "code",
            "code_challenge": "a" * 43,
            "code_challenge_method": "plain",
        },
        follow_redirects=False,
    )
    assert plain_pkce.status_code == 400

    # Non-ASCII unicode code_verifier must return 400 invalid_grant, never 500.
    _, challenge = _pkce_pair()
    consent = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": pub_id,
            "redirect_uri": "http://localhost:4000/cb",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "approved": True,
        },
    )
    code = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]
    unicode_attempt = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:4000/cb",
            "client_id": pub_id,
            "code_verifier": "п" * 50,
        },
    )
    assert unicode_attempt.status_code == 400
    assert unicode_attempt.json()["error"] == "invalid_grant"


async def test_attack_concurrent_auth_code_double_spend(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as c:
        await c.post(
            "/api/v1/auth/register",
            json={"login": "racecode", "email": "rc@example.com", "password": "password123"},
        )
        verifier, challenge = _pkce_pair()
        consent = await c.post(
            "/api/v1/oauth/consent",
            json={
                "client_id": "keksauth-demo",
                "redirect_uri": "http://localhost:9000/callback",
                "scope": "openid profile",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "approved": True,
            },
        )
        code = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]

    async def exchange() -> int:
        async with AsyncClient(
            transport=ASGITransport(app=app_instance), base_url="http://testserver"
        ) as ac:
            r = await ac.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://localhost:9000/callback",
                    "client_id": "keksauth-demo",
                    "client_secret": "keksauth-demo-secret",
                    "code_verifier": verifier,
                },
            )
            return r.status_code

    statuses = await asyncio.gather(*(exchange() for _ in range(8)))
    assert statuses.count(200) == 1
    assert statuses.count(400) == 7


async def test_attack_concurrent_refresh_token_double_spend(app_instance) -> None:
    async with AsyncClient(
        transport=ASGITransport(app=app_instance),
        base_url="http://testserver",
        headers={"Origin": "http://testserver"},
    ) as c:
        tokens, _, _ = await _issue_demo_tokens(c, login="raceref", email="rr@example.com")
        refresh_token = tokens["refresh_token"]

    async def refresh() -> int:
        async with AsyncClient(
            transport=ASGITransport(app=app_instance), base_url="http://testserver"
        ) as ac:
            r = await ac.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": "keksauth-demo",
                    "client_secret": "keksauth-demo-secret",
                },
            )
            return r.status_code

    statuses = await asyncio.gather(*(refresh() for _ in range(6)))
    assert statuses.count(200) == 1
    assert statuses.count(400) == 5


async def test_attack_refresh_scope_escalation_and_cross_client_confusion(
    client: AsyncClient,
) -> None:
    # Admin creates a second confidential client.
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
    second = await client.post(
        "/api/v1/clients",
        json={
            "name": "Other Client",
            "redirect_uris": ["http://localhost:4100/cb"],
            "is_confidential": True,
            "is_trusted": True,
        },
    )
    second_id = second.json()["client_id"]
    second_secret = second.json()["client_secret"]
    await client.post("/api/v1/auth/logout")

    # Obtain limited tokens (no email scope) for Demo Site.
    tokens, _, _ = await _issue_demo_tokens(client, scope="openid profile offline_access")
    refresh_token = tokens["refresh_token"]

    # Scope escalation must fail.
    escalate = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "scope": "openid profile email",
        },
    )
    assert escalate.status_code == 400
    assert escalate.json()["error"] == "invalid_scope"

    # Minimal scope does not leak email claim in userinfo.
    userinfo = await client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert userinfo.status_code == 200
    assert "email" not in userinfo.json()

    # Cross-client refresh & revoke must fail/ignore.
    cross_refresh = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": second_id,
            "client_secret": second_secret,
        },
    )
    assert cross_refresh.status_code == 400

    await client.post(
        "/oauth/revoke",
        data={
            "token": refresh_token,
            "client_id": second_id,
            "client_secret": second_secret,
        },
    )
    # Original owner's refresh token must still work.
    still_valid = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
        },
    )
    assert still_valid.status_code == 200


async def test_attack_jwt_alg_none_hs256_confusion_and_id_token_as_bearer(
    client: AsyncClient, signing_keys
) -> None:
    tokens, _, _ = await _issue_demo_tokens(client, login="jwtuser", email="jwt@example.com")
    id_claims = jwt.decode(tokens["id_token"], options={"verify_signature": False})

    # 1. alg: none unsigned JWT
    header_b64 = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    payload_b64 = (
        base64.urlsafe_b64encode(
            json.dumps({**id_claims, "token_use": "access"}).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    none_jwt = f"{header_b64}.{payload_b64}."
    r_none = await client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {none_jwt}"})
    assert r_none.status_code == 401

    # 2. HS256 signed manually with server's public Ed25519 PEM key (algorithm confusion)
    now = datetime.now(UTC)
    hs_header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    hs_payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "iss": "http://testserver",
                    "sub": id_claims["sub"],
                    "token_use": "access",
                    "exp": int((now + timedelta(minutes=10)).timestamp()),
                }
            ).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    signing_input = f"{hs_header}.{hs_payload}".encode("ascii")
    hs_mac = hmac.new(signing_keys.public_pem, signing_input, hashlib.sha256).digest()
    hs_sig = base64.urlsafe_b64encode(hs_mac).rstrip(b"=").decode()
    hs_jwt = f"{hs_header}.{hs_payload}.{hs_sig}"
    r_hs = await client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {hs_jwt}"})
    assert r_hs.status_code == 401

    # 3. id_token cannot be used in place of access_token
    r_id = await client.get(
        "/oauth/userinfo", headers={"Authorization": f"Bearer {tokens['id_token']}"}
    )
    assert r_id.status_code == 401


async def test_attack_vertical_privilege_escalation_blocked(client: AsyncClient) -> None:
    # Unauthenticated -> 401
    assert (await client.get("/api/v1/clients")).status_code == 401
    assert (await client.get("/api/v1/admin/users")).status_code == 401

    # Regular user -> 403 on all admin routes
    await client.post(
        "/api/v1/auth/register",
        json={"login": "normal", "email": "n@example.com", "password": "password"},
    )
    assert (await client.get("/api/v1/clients")).status_code == 403
    assert (
        await client.post(
            "/api/v1/clients",
            json={"name": "Hack", "redirect_uris": ["http://localhost:5000/cb"]},
        )
    ).status_code == 403
    assert (await client.get("/api/v1/admin/users")).status_code == 403


async def test_attack_idor_session_revoke_and_blocked_user(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as victim,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as attacker,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as admin,
    ):
        victim_tokens, _, _ = await _issue_demo_tokens(
            victim, login="victim", email="v@example.com"
        )
        victim_sessions = (await victim.get("/api/v1/auth/sessions")).json()
        victim_sid = victim_sessions[0]["id"]
        victim_id = (await victim.get("/api/v1/auth/me")).json()["id"]

        await attacker.post(
            "/api/v1/auth/register",
            json={"login": "attacker", "email": "a@example.com", "password": "password"},
        )
        idor = await attacker.delete(f"/api/v1/auth/sessions/{victim_sid}")
        assert idor.status_code == 404
        assert (await victim.get("/api/v1/auth/me")).status_code == 200

        # Admin cannot self-lockout or self-demote.
        await admin.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
        admin_id = (await admin.get("/api/v1/auth/me")).json()["id"]
        assert (
            await admin.patch(f"/api/v1/admin/users/{admin_id}", json={"is_active": False})
        ).status_code == 409
        assert (
            await admin.patch(f"/api/v1/admin/users/{admin_id}", json={"is_admin": False})
        ).status_code == 409

        # Blocking victim kills SSO session, userinfo access, and refresh token.
        blocked = await admin.patch(
            f"/api/v1/admin/users/{victim_id}", json={"is_active": False}
        )
        assert blocked.status_code == 200
        assert (await victim.get("/api/v1/auth/me")).status_code == 401
        assert (
            await victim.get(
                "/oauth/userinfo",
                headers={"Authorization": f"Bearer {victim_tokens['access_token']}"},
            )
        ).status_code == 401
        assert (
            await victim.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": victim_tokens["refresh_token"],
                    "client_id": "keksauth-demo",
                    "client_secret": "keksauth-demo-secret",
                },
            )
        ).status_code == 400


async def test_attack_csrf_origin_guard_and_security_headers(client: AsyncClient) -> None:
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})

    evil_logout = await client.post(
        "/api/v1/auth/logout", headers={"Origin": "https://evil.example"}
    )
    assert evil_logout.status_code == 403

    # Even sibling localhost port (demo site :9000) is blocked from mutating center API.
    sibling_port = await client.post(
        "/api/v1/clients",
        json={"name": "CrossPort", "redirect_uris": ["http://localhost:9000/cb"]},
        headers={"Origin": "http://localhost:9000"},
    )
    assert sibling_port.status_code == 403

    # Verify hardening headers.
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.headers["x-content-type-options"] == "nosniff"
    assert me.headers["x-frame-options"] == "DENY"
    assert me.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in me.headers["content-security-policy"]
    assert "no-store" in me.headers["cache-control"]


async def test_attack_sqli_malformed_basic_auth_and_concurrent_register(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as c:
        sqli = await c.post(
            "/api/v1/auth/login",
            json={"login": "' OR '1'='1' --", "password": "' OR '1'='1"},
        )
        assert sqli.status_code == 401

        bad_basic = await c.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": "abc", "redirect_uri": "http://x/y"},
            headers={"Authorization": "Basic !!!not-base64!!!"},
        )
        assert bad_basic.status_code == 401
        assert bad_basic.json()["error"] == "invalid_client"

    async def reg() -> int:
        async with AsyncClient(
            transport=ASGITransport(app=app_instance),
            base_url="http://testserver",
            headers=hdrs,
        ) as ac:
            r = await ac.post(
                "/api/v1/auth/register",
                json={"login": "dup_race", "email": "d@example.com", "password": "password"},
            )
            return r.status_code

    statuses = await asyncio.gather(*(reg() for _ in range(5)))
    assert statuses.count(201) == 1
    assert statuses.count(409) == 4


async def test_attack_password_change_revokes_other_sessions(
    app_instance,
) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as sess_a,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as sess_b,
    ):
        await sess_a.post(
            "/api/v1/auth/register",
            json={"login": "pwuser", "email": "pw@example.com", "password": "oldpassword"},
        )
        await sess_b.post(
            "/api/v1/auth/login",
            json={"login": "pwuser", "password": "oldpassword"},
        )
        changed = await sess_a.post(
            "/api/v1/auth/change-password",
            json={"current_password": "oldpassword", "new_password": "newpassword"},
        )
        assert changed.status_code == 204
        assert (await sess_a.get("/api/v1/auth/me")).status_code == 200
        assert (await sess_b.get("/api/v1/auth/me")).status_code == 401


async def test_attack_spa_path_traversal_blocked(app_instance) -> None:
    from keksauth.main import _mount_spa_fallback

    _mount_spa_fallback(app_instance, app_instance.state.settings.frontend_dist_dir)
    async with AsyncClient(
        transport=ASGITransport(app=app_instance), base_url="http://testserver"
    ) as c:
        resp = await c.get("/%2e%2e/%2e%2e/.env")
        assert "DATABASE_URL" not in resp.text
        resp2 = await c.get("/%2e%2e/%2e%2e/keys/private.pem")
        assert "PRIVATE KEY" not in resp2.text


async def test_attack_password_change_revokes_all_refresh_tokens(client: AsyncClient) -> None:
    tokens, _, _ = await _issue_demo_tokens(
        client, login="pwrefuser", email="pwref@example.com", password="oldpassword"
    )
    refresh_token = tokens["refresh_token"]

    changed = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "oldpassword", "new_password": "newpassword"},
    )
    assert changed.status_code == 204
    # Current browser SSO session stays alive.
    assert (await client.get("/api/v1/auth/me")).status_code == 200
    # Issued refresh token is immediately revoked.
    stale_refresh = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
        },
    )
    assert stale_refresh.status_code == 400
    assert stale_refresh.json()["error"] == "invalid_grant"


async def test_attack_admin_block_revokes_refresh_tokens_even_after_unblock(
    app_instance,
) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as victim,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as admin,
    ):
        tokens, _, _ = await _issue_demo_tokens(victim, login="blockref", email="br@example.com")
        victim_id = (await victim.get("/api/v1/auth/me")).json()["id"]

        await admin.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
        assert (
            await admin.patch(f"/api/v1/admin/users/{victim_id}", json={"is_active": False})
        ).status_code == 200
        assert (
            await admin.patch(f"/api/v1/admin/users/{victim_id}", json={"is_active": True})
        ).status_code == 200

        old_refresh = await victim.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": "keksauth-demo",
                "client_secret": "keksauth-demo-secret",
            },
        )
        assert old_refresh.status_code == 400
        assert old_refresh.json()["error"] == "invalid_grant"


async def test_connected_apps_list_idor_and_revoke_forces_reconsent(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as user_a,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as user_b,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as admin,
    ):
        # Create a trusted app (no user_consents row) to ensure active refresh tokens also appear.
        await admin.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
        trusted = await admin.post(
            "/api/v1/clients",
            json={
                "name": "Trusted Internal",
                "redirect_uris": ["http://localhost:4200/cb"],
                "is_confidential": True,
                "is_trusted": True,
            },
        )
        trusted_id = trusted.json()["client_id"]
        trusted_secret = trusted.json()["client_secret"]

        # User A connects Demo Site (with consent) and Trusted Internal (without consent row).
        demo_tokens, _, _ = await _issue_demo_tokens(
            user_a, login="appuser_a", email="a@example.com"
        )
        verifier, challenge = _pkce_pair()
        auth_trusted = await user_a.get(
            "/oauth/authorize",
            params={
                "client_id": trusted_id,
                "redirect_uri": "http://localhost:4200/cb",
                "response_type": "code",
                "scope": "openid profile offline_access",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        trusted_code = parse_qs(urlparse(auth_trusted.headers["location"]).query)["code"][0]
        trusted_tok = await user_a.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": trusted_code,
                "redirect_uri": "http://localhost:4200/cb",
                "client_id": trusted_id,
                "client_secret": trusted_secret,
                "code_verifier": verifier,
            },
        )
        assert trusted_tok.status_code == 200

        apps = (await user_a.get("/api/v1/auth/connected-apps")).json()
        app_map = {item["client_id"]: item for item in apps}
        assert set(app_map.keys()) == {"keksauth-demo", trusted_id}
        assert app_map["keksauth-demo"]["active_refresh_tokens"] == 1
        assert "email" in app_map["keksauth-demo"]["scopes"]
        assert app_map[trusted_id]["active_refresh_tokens"] == 1

        # IDOR: User B cannot revoke User A's connected app.
        await user_b.post(
            "/api/v1/auth/register",
            json={"login": "appuser_b", "email": "b@example.com", "password": "password"},
        )
        idor = await user_b.delete("/api/v1/auth/connected-apps/keksauth-demo")
        assert idor.status_code == 404

        # User A revokes Demo Site access.
        revoked = await user_a.delete("/api/v1/auth/connected-apps/keksauth-demo")
        assert revoked.status_code == 204

        remaining = (await user_a.get("/api/v1/auth/connected-apps")).json()
        assert [item["client_id"] for item in remaining] == [trusted_id]

        # Old Demo Site refresh token is immediately dead.
        stale = await user_a.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": demo_tokens["refresh_token"],
                "client_id": "keksauth-demo",
                "client_secret": "keksauth-demo-secret",
            },
        )
        assert stale.status_code == 400
        assert stale.json()["error"] == "invalid_grant"

        # Next authorize for Demo Site forces /consent again.
        reauth = await user_a.get(
            "/oauth/authorize",
            params={
                "client_id": "keksauth-demo",
                "redirect_uri": "http://localhost:9000/callback",
                "response_type": "code",
                "scope": "openid profile email offline_access",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert reauth.status_code == 302
        assert reauth.headers["location"].startswith("/consent?")


async def test_attack_csrf_missing_origin_scheme_mismatch_and_content_type(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    async with AsyncClient(transport=transport, base_url="https://testserver") as https_c:
        # Missing Origin, Sec-Fetch-Site, Referer, and X-KeksAuth-CSRF -> 403 fail closed.
        no_hdr = await https_c.post(
            "/api/v1/auth/login", json={"login": "admin", "password": "wrong"}
        )
        assert no_hdr.status_code == 403

        # Scheme mismatch (http:// origin against https:// host) -> 403.
        scheme_mismatch = await https_c.post(
            "/api/v1/auth/login",
            json={"login": "admin", "password": "wrong"},
            headers={"Origin": "http://testserver"},
        )
        assert scheme_mismatch.status_code == 403

        # Origin: null -> 403.
        null_origin = await https_c.post(
            "/api/v1/auth/login",
            json={"login": "admin", "password": "wrong"},
            headers={"Origin": "null"},
        )
        assert null_origin.status_code == 403

        # Sec-Fetch-Site: cross-site -> 403.
        cross_site = await https_c.post(
            "/api/v1/auth/login",
            json={"login": "admin", "password": "wrong"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert cross_site.status_code == 403

        # Non-JSON Content-Type carrying JSON body -> 415.
        text_plain = await https_c.post(
            "/api/v1/auth/login",
            content='{"login":"admin","password":"wrong"}',
            headers={
                "Origin": "https://testserver",
                "Content-Type": "text/plain",
            },
        )
        assert text_plain.status_code == 415

        # Explicit X-KeksAuth-CSRF header succeeds when browser headers are absent.
        allowed = await https_c.post(
            "/api/v1/auth/login",
            json={"login": "admin", "password": "wrong"},
            headers={"X-KeksAuth-CSRF": "1"},
        )
        assert allowed.status_code == 401


async def test_attack_change_password_session_rotation(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    cookie_name = app_instance.state.settings.cookie_name
    async with AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as c:
        await c.post(
            "/api/v1/auth/register",
            json={"login": "rotuser", "email": "rot@example.com", "password": "oldpassword"},
        )
        old_token = c.cookies.get(cookie_name)
        assert old_token is not None

        changed = await c.post(
            "/api/v1/auth/change-password",
            json={"current_password": "oldpassword", "new_password": "newpassword1"},
        )
        assert changed.status_code == 204
        new_token = c.cookies.get(cookie_name)
        assert new_token is not None
        assert new_token != old_token
        assert (await c.get("/api/v1/auth/me")).status_code == 200

        # Replaying stolen pre-change session cookie must fail with 401.
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers=hdrs,
            cookies={cookie_name: old_token},
        ) as replay:
            assert (await replay.get("/api/v1/auth/me")).status_code == 401


async def test_attack_disabled_client_cannot_query_userinfo(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as admin,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as user,
    ):
        await admin.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
        created = await admin.post(
            "/api/v1/clients",
            json={
                "name": "Killable App",
                "redirect_uris": ["http://localhost:4300/cb"],
                "is_confidential": True,
                "is_trusted": True,
            },
        )
        pk = created.json()["id"]
        cid = created.json()["client_id"]
        secret = created.json()["client_secret"]

        await user.post(
            "/api/v1/auth/register",
            json={"login": "uikill", "email": "uk@example.com", "password": "strongpassword"},
        )
        verifier, challenge = _pkce_pair()
        auth_res = await user.get(
            "/oauth/authorize",
            params={
                "client_id": cid,
                "redirect_uri": "http://localhost:4300/cb",
                "response_type": "code",
                "scope": "openid profile email",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        code = parse_qs(urlparse(auth_res.headers["location"]).query)["code"][0]
        tok = (
            await user.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://localhost:4300/cb",
                    "client_id": cid,
                    "client_secret": secret,
                    "code_verifier": verifier,
                },
            )
        ).json()

        assert (
            await user.get(
                "/oauth/userinfo",
                headers={"Authorization": f"Bearer {tok['access_token']}"},
            )
        ).status_code == 200

        await admin.patch(f"/api/v1/clients/{pk}", json={"is_active": False})
        assert (
            await user.get(
                "/oauth/userinfo",
                headers={"Authorization": f"Bearer {tok['access_token']}"},
            )
        ).status_code == 401


async def test_attack_confidential_pkce_downgrade_rejected(client: AsyncClient) -> None:
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
    consent = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "scope": "openid profile",
            "approved": True,
        },
    )
    assert consent.status_code == 200
    code = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]

    # RFC 9700 §2.1.1: unexpected code_verifier on non-PKCE auth code must be rejected.
    verifier, _ = _pkce_pair()
    resp = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:9000/callback",
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "code_verifier": verifier,
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


async def test_attack_revoked_allowed_scopes_not_retained_on_refresh(app_instance) -> None:
    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with (
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as admin,
        AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as user,
    ):
        tokens, _, _ = await _issue_demo_tokens(
            user, login="scopeuser", email="sc@example.com", password="strongpassword"
        )
        await admin.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
        demo = next(
            c
            for c in (await admin.get("/api/v1/clients")).json()
            if c["client_id"] == "keksauth-demo"
        )
        # Narrow client allowed_scopes (remove email).
        patched = await admin.patch(
            f"/api/v1/clients/{demo['id']}",
            json={"allowed_scopes": "openid profile offline_access"},
        )
        assert patched.status_code == 200

        # Old refresh token must be immediately invalidated upon narrowing allowed_scopes.
        refreshed = await user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": "keksauth-demo",
                "client_secret": "keksauth-demo-secret",
            },
        )
        assert refreshed.status_code == 400
        assert refreshed.json()["error"] == "invalid_grant"


async def test_attack_refresh_preserves_original_auth_time(app_instance) -> None:
    from sqlalchemy import update

    from keksauth.models import AuthorizationCode

    transport = ASGITransport(app=app_instance)
    hdrs = {"Origin": "http://testserver"}
    async with AsyncClient(transport=transport, base_url="http://testserver", headers=hdrs) as c:
        await c.post(
            "/api/v1/auth/register",
            json={"login": "timeuser", "email": "tu@example.com", "password": "strongpassword"},
        )
        verifier, challenge = _pkce_pair()
        consent = await c.post(
            "/api/v1/oauth/consent",
            json={
                "client_id": "keksauth-demo",
                "redirect_uri": "http://localhost:9000/callback",
                "scope": "openid profile offline_access",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "approved": True,
            },
        )
        code = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]

        original_time = datetime.now(UTC) - timedelta(hours=3)
        async with app_instance.state.session_factory() as db:
            await db.execute(update(AuthorizationCode).values(auth_time=original_time))
            await db.commit()

        tok = (
            await c.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://localhost:9000/callback",
                    "client_id": "keksauth-demo",
                    "client_secret": "keksauth-demo-secret",
                    "code_verifier": verifier,
                },
            )
        ).json()
        refreshed = (
            await c.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok["refresh_token"],
                    "client_id": "keksauth-demo",
                    "client_secret": "keksauth-demo-secret",
                },
            )
        ).json()
        id_claims = jwt.decode(refreshed["id_token"], options={"verify_signature": False})
        assert id_claims["auth_time"] == int(original_time.timestamp())


async def test_attack_pending_auth_code_revoked_on_password_change_and_app_revoke(
    client: AsyncClient,
) -> None:
    await client.post(
        "/api/v1/auth/register",
        json={"login": "codekill", "email": "ck@example.com", "password": "oldpassword"},
    )
    verifier, challenge = _pkce_pair()
    consent = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "scope": "openid profile offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "approved": True,
        },
    )
    code1 = parse_qs(urlparse(consent.json()["redirect_to"]).query)["code"][0]

    # Password change must invalidate pending unused authorization code.
    assert (
        await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "oldpassword", "new_password": "newpassword1"},
        )
    ).status_code == 204
    ex1 = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code1,
            "redirect_uri": "http://localhost:9000/callback",
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "code_verifier": verifier,
        },
    )
    assert ex1.status_code == 400
    assert ex1.json()["error"] == "invalid_grant"

    # Mint another code, then revoke connected app -> code must also be invalidated.
    auth2 = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "response_type": "code",
            "scope": "openid profile offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    code2 = parse_qs(urlparse(auth2.headers["location"]).query)["code"][0]
    assert (await client.delete("/api/v1/auth/connected-apps/keksauth-demo")).status_code == 204
    ex2 = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code2,
            "redirect_uri": "http://localhost:9000/callback",
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "code_verifier": verifier,
        },
    )
    assert ex2.status_code == 400
    assert ex2.json()["error"] == "invalid_grant"


async def test_attack_hsts_header_when_cookie_secure_true(app_instance) -> None:
    from keksauth.main import create_app

    secure_settings = app_instance.state.settings.model_copy(update={"cookie_secure": True})
    secure_app = create_app(secure_settings, key_manager=app_instance.state.key_manager)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=secure_app),
            base_url="https://testserver",
        ) as c:
            resp = await c.get("/api/v1/health")
            assert resp.status_code == 200
            assert "max-age=31536000" in resp.headers.get("strict-transport-security", "")
    finally:
        await secure_app.state.engine.dispose()
