"""End-to-end integration tests for auth, admin clients, OAuth2/OIDC, PKCE, and SSO."""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import jwt
from httpx import AsyncClient


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


async def test_bootstrap_admin_exists_and_can_login(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"login": "admin", "password": "admin"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["login"] == "admin"
    assert data["email"] == "admin@admin.com"
    assert data["is_admin"] is True
    assert data["email_verified"] is False


async def test_register_unique_login_and_unverified_email_duplicates_allowed(
    client: AsyncClient,
) -> None:
    first = await client.post(
        "/api/v1/auth/register",
        json={"login": "Alice", "email": "shared@example.com", "password": "secret123"},
    )
    assert first.status_code == 201
    assert first.json()["login"] == "Alice"
    assert first.json()["is_admin"] is False
    assert first.json()["email_verified"] is False

    dup_login = await client.post(
        "/api/v1/auth/register",
        json={"login": "alice", "email": "other@example.com", "password": "secret123"},
    )
    assert dup_login.status_code == 409

    # Email is intentionally not unique because it is unverified.
    same_email = await client.post(
        "/api/v1/auth/register",
        json={"login": "Bob", "email": "shared@example.com", "password": "secret123"},
    )
    assert same_email.status_code == 201


async def test_full_oidc_authorization_code_pkce_and_jwks_flow(client: AsyncClient) -> None:
    discovery = await client.get("/.well-known/openid-configuration")
    assert discovery.status_code == 200
    assert discovery.json()["issuer"] == "http://testserver"
    assert discovery.json()["id_token_signing_alg_values_supported"] == ["EdDSA"]

    reg = await client.post(
        "/api/v1/auth/register",
        json={"login": "keksuser", "email": "keks@example.com", "password": "password123"},
    )
    assert reg.status_code == 201

    verifier, challenge = _pkce_pair()
    state = "xyz-state-123"
    nonce = "nonce-456"

    # Demo Site is untrusted by default -> redirects to /consent screen first.
    consent_redirect = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert consent_redirect.status_code == 302
    assert consent_redirect.headers["location"].startswith("/consent?")

    consent_ok = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "approved": True,
        },
    )
    assert consent_ok.status_code == 200
    parsed = urlparse(consent_ok.json()["redirect_to"])
    params = parse_qs(parsed.query)
    assert parsed.netloc == "localhost:9000"
    assert params["state"] == [state]
    code = params["code"][0]

    # Wrong PKCE verifier fails AND burns the one-time authorization code.
    bad_pkce = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:9000/callback",
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
            "code_verifier": "x" * 50,
        },
    )
    assert bad_pkce.status_code == 400
    assert bad_pkce.json()["error"] == "invalid_grant"

    # Replaying the burned code must fail.
    replay = await client.post(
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
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"

    # Issue a fresh code via existing SSO session without re-logging in.
    auth_resp2 = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    code2 = parse_qs(urlparse(auth_resp2.headers["location"]).query)["code"][0]

    token_resp = await client.post(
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
    assert token_resp.status_code == 200
    assert token_resp.headers["cache-control"] == "no-store"
    tokens = token_resp.json()

    jwks_data = (await client.get("/.well-known/jwks.json")).json()
    assert len(jwks_data["keys"]) == 1
    assert jwks_data["keys"][0]["kty"] == "OKP"
    assert jwks_data["keys"][0]["crv"] == "Ed25519"
    assert jwks_data["keys"][0]["alg"] == "EdDSA"
    key_set = jwt.PyJWKSet.from_dict(jwks_data)
    access_header = jwt.get_unverified_header(tokens["access_token"])
    assert access_header["typ"] == "at+jwt"
    assert access_header["alg"] == "EdDSA"
    id_header = jwt.get_unverified_header(tokens["id_token"])
    assert id_header.get("typ") == "JWT"
    assert id_header["alg"] == "EdDSA"
    kid = id_header["kid"]
    signing_key = next(k for k in key_set.keys if k.key_id == kid)
    id_claims = jwt.decode(
        tokens["id_token"],
        signing_key.key,
        algorithms=["EdDSA"],
        audience="keksauth-demo",
        issuer="http://testserver",
    )
    assert id_claims["preferred_username"] == "keksuser"
    assert id_claims["email"] == "keks@example.com"
    assert id_claims["email_verified"] is False
    assert id_claims["nonce"] == nonce

    userinfo = await client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert userinfo.status_code == 200
    assert userinfo.json()["preferred_username"] == "keksuser"

    # Refresh token rotation + replay revokes family.
    old_refresh = tokens["refresh_token"]
    refreshed = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": old_refresh,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
        },
    )
    assert refreshed.status_code == 200
    new_refresh = refreshed.json()["refresh_token"]
    assert new_refresh != old_refresh

    reused_old = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": old_refresh,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
        },
    )
    assert reused_old.status_code == 400

    after_family_revoke = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": new_refresh,
            "client_id": "keksauth-demo",
            "client_secret": "keksauth-demo-secret",
        },
    )
    assert after_family_revoke.status_code == 400


async def test_redirect_uri_allowlist_and_unauthenticated_redirect_to_login(
    client: AsyncClient,
) -> None:
    bad_redirect = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": "https://evil.example/steal",
            "response_type": "code",
        },
        follow_redirects=False,
    )
    assert bad_redirect.status_code == 400
    assert bad_redirect.json()["error"] == "invalid_request"

    unauth = await client.get(
        "/oauth/authorize",
        params={
            "client_id": "keksauth-demo",
            "redirect_uri": "http://localhost:9000/callback",
            "response_type": "code",
            "state": "abc",
        },
        follow_redirects=False,
    )
    assert unauth.status_code == 302
    assert unauth.headers["location"].startswith("/login?")
    assert "state=abc" in unauth.headers["location"]


async def test_admin_creates_second_app_and_sso_plus_consent_work(client: AsyncClient) -> None:
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})

    created = await client.post(
        "/api/v1/clients",
        json={
            "name": "Second App",
            "redirect_uris": ["http://localhost:3001/callback"],
            "is_confidential": False,
            "is_trusted": False,
        },
    )
    assert created.status_code == 201
    second_id = created.json()["client_id"]
    assert created.json()["client_secret"] is None

    _, challenge = _pkce_pair()
    consent_redir = await client.get(
        "/oauth/authorize",
        params={
            "client_id": second_id,
            "redirect_uri": "http://localhost:3001/callback",
            "response_type": "code",
            "scope": "openid profile",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert consent_redir.status_code == 302
    assert consent_redir.headers["location"].startswith("/consent?")

    approved = await client.post(
        "/api/v1/oauth/consent",
        json={
            "client_id": second_id,
            "redirect_uri": "http://localhost:3001/callback",
            "scope": "openid profile",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "approved": True,
        },
    )
    assert approved.status_code == 200
    assert "code=" in approved.json()["redirect_to"]

    # After consent is remembered, subsequent authorize redirects straight back with code (SSO).
    sso_redir = await client.get(
        "/oauth/authorize",
        params={
            "client_id": second_id,
            "redirect_uri": "http://localhost:3001/callback",
            "response_type": "code",
            "scope": "openid profile",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert sso_redir.status_code == 302
    assert sso_redir.headers["location"].startswith("http://localhost:3001/callback?code=")


async def test_relogin_in_same_browser_replaces_previous_sso_session(
    client: AsyncClient,
) -> None:
    first = await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
    assert first.status_code == 200
    sessions_after_first = (await client.get("/api/v1/auth/sessions")).json()
    assert len(sessions_after_first) == 1

    second = await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})
    assert second.status_code == 200
    sessions_after_second = (await client.get("/api/v1/auth/sessions")).json()
    assert len(sessions_after_second) == 1
    assert sessions_after_second[0]["id"] != sessions_after_first[0]["id"]
    assert sessions_after_second[0]["is_current"] is True


async def test_rp_logout_endpoints_removed(client: AsyncClient) -> None:
    await client.post("/api/v1/auth/login", json={"login": "admin", "password": "admin"})

    assert (await client.get("/oauth/logout", follow_redirects=False)).status_code == 404
    assert (await client.get("/api/v1/oauth/logout-info")).status_code == 404
    assert (
        await client.post("/api/v1/oauth/logout-confirm", json={"confirmed": True})
    ).status_code == 404
    # Center SSO session remains completely intact.
    assert (await client.get("/api/v1/auth/me")).status_code == 200
    # Discovery metadata no longer advertises end_session_endpoint.
    discovery = (await client.get("/.well-known/openid-configuration")).json()
    assert "end_session_endpoint" not in discovery
