"""JWT (EdDSA / Ed25519) issuing/validation, opaque token generation, and PKCE S256."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from keksauth.security.keys import Ed25519KeyManager

_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


class TokenPayloadError(Exception):
    """Raised when a JWT fails signature, expiry, or claim validation."""


def generate_opaque_token(num_bytes: int = 32) -> str:
    """Generate a URL-safe cryptographically secure random token."""
    return secrets.token_urlsafe(num_bytes)


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify RFC 7636 PKCE verifier against an S256 challenge."""
    if not _PKCE_VERIFIER_RE.match(code_verifier):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)


def issue_access_token(
    *,
    key_manager: Ed25519KeyManager,
    issuer: str,
    subject: str,
    client_id: str,
    scope: str,
    ttl_minutes: int,
    login: str,
    email: str,
    is_admin: bool,
) -> tuple[str, int]:
    """Sign an EdDSA (Ed25519) OAuth2 access token and return (jwt_str, expires_in_seconds)."""
    now = datetime.now(UTC)
    expires_in = ttl_minutes * 60
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": client_id,
        "client_id": client_id,
        "scope": scope,
        "token_use": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    scopes = set(scope.split())
    if "profile" in scopes:
        claims["preferred_username"] = login
        claims["name"] = login
        claims["is_admin"] = is_admin
    if "email" in scopes:
        claims["email"] = email
        claims["email_verified"] = False

    token = jwt.encode(
        claims,
        key_manager.private_pem,
        algorithm="EdDSA",
        headers={"kid": key_manager.kid, "typ": "at+jwt"},
    )
    return token, expires_in


def issue_id_token(
    *,
    key_manager: Ed25519KeyManager,
    issuer: str,
    subject: str,
    client_id: str,
    scope: str,
    ttl_minutes: int,
    auth_time: datetime,
    login: str,
    email: str,
    is_admin: bool,
    nonce: str | None = None,
) -> str:
    """Sign an EdDSA (Ed25519) OpenID Connect ID token."""
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": client_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
        "auth_time": int(auth_time.timestamp()),
    }
    if nonce:
        claims["nonce"] = nonce

    scopes = set(scope.split())
    if "profile" in scopes:
        claims["preferred_username"] = login
        claims["name"] = login
        claims["is_admin"] = is_admin
    if "email" in scopes:
        claims["email"] = email
        claims["email_verified"] = False

    return jwt.encode(
        claims,
        key_manager.private_pem,
        algorithm="EdDSA",
        headers={"kid": key_manager.kid},
    )


def decode_access_token(
    *,
    token: str,
    key_manager: Ed25519KeyManager,
    issuer: str,
) -> dict[str, Any]:
    """Decode and validate an EdDSA (Ed25519) RFC 9068 access token issued by KeksAuth."""
    try:
        header = jwt.get_unverified_header(token)
        if header.get("typ") != "at+jwt":
            raise TokenPayloadError("Invalid JWT typ header")
        payload = jwt.decode(
            token,
            key_manager.public_pem,
            algorithms=["EdDSA"],
            issuer=issuer,
            options={"verify_aud": False},
        )
    except jwt.PyJWTError as exc:
        raise TokenPayloadError(str(exc)) from exc

    if payload.get("token_use") != "access":
        raise TokenPayloadError("Invalid token_use claim")
    if not payload.get("sub"):
        raise TokenPayloadError("Missing sub claim")
    return payload


__all__ = [
    "TokenPayloadError",
    "decode_access_token",
    "generate_opaque_token",
    "issue_access_token",
    "issue_id_token",
    "verify_pkce_s256",
]
