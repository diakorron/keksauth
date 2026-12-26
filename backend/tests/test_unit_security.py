"""Unit tests for cryptographic helpers and input validation."""

from __future__ import annotations

import base64
import hashlib
import secrets
from pathlib import Path

import jwt
import pytest
from pydantic import ValidationError

from keksauth.config import Settings
from keksauth.schemas import (
    ChangePasswordRequest,
    ClientCreateRequest,
    ConsentDecisionRequest,
    RegisterRequest,
)
from keksauth.security import (
    Ed25519KeyManager,
    TokenPayloadError,
    decode_access_token,
    hash_password,
    issue_id_token,
    verify_password,
    verify_pkce_s256,
)


def test_argon2id_hash_uses_random_salt_and_rejects_wrong_password() -> None:
    # Arrange & Act
    first = hash_password("CorrectHorseBattery")
    second = hash_password("CorrectHorseBattery")

    # Assert
    assert first != second
    assert first.startswith("$argon2id$v=19$m=8,t=1,p=1$")
    assert verify_password("CorrectHorseBattery", first) is True
    assert verify_password("WrongPassword", first) is False


@pytest.mark.parametrize(
    "bad_verifier",
    [
        "",
        "short",
        "a" * 42,
        "a" * 129,
        "п" * 50,  # non-ASCII unicode must return False, not UnicodeEncodeError
        ("valid_chars_" * 4) + " bad space",
        ("valid_chars_" * 4) + "@symbol!",
    ],
)
def test_verify_pkce_s256_rejects_malformed_verifiers(bad_verifier: str) -> None:
    dummy_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert verify_pkce_s256(bad_verifier, dummy_challenge) is False


def test_verify_pkce_s256_accepts_valid_pair() -> None:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert verify_pkce_s256(verifier, challenge) is True
    assert verify_pkce_s256(verifier, challenge + "x") is False


@pytest.mark.parametrize(
    ("login", "email", "password"),
    [
        ("<script>alert(1)</script>", "ok@example.com", "secret123"),
        ("' OR '1'='1' --", "ok@example.com", "secret123"),
        ("ab", "ok@example.com", "secret123"),
        ("valid_user", "not-an-email", "secret123"),
        ("valid_user", "ok@example.com", "1234567"),
        ("valid_user", "ok@example.com", "        "),
        ("valid_user", "ok@example.com", "x" * 129),
    ],
)
def test_register_schema_rejects_invalid_or_malicious_inputs(
    login: str, email: str, password: str
) -> None:
    with pytest.raises(ValidationError):
        RegisterRequest(login=login, email=email, password=password)


def test_change_password_schema_rejects_short_and_blank_passwords() -> None:
    with pytest.raises(ValidationError):
        ChangePasswordRequest(current_password="oldpassword", new_password="short")
    with pytest.raises(ValidationError):
        ChangePasswordRequest(current_password="oldpassword", new_password="        ")


def test_consent_decision_schema_bounds_code_challenge_and_scope() -> None:
    with pytest.raises(ValidationError):
        ConsentDecisionRequest(
            client_id="demo",
            redirect_uri="http://localhost:9000/callback",
            scope="openid",
            code_challenge="a" * 5000,
            approved=True,
        )
    with pytest.raises(ValidationError):
        ConsentDecisionRequest(
            client_id="demo",
            redirect_uri="http://localhost:9000/callback",
            scope="openid " * 100,
            approved=True,
        )
    valid = ConsentDecisionRequest(
        client_id="demo",
        redirect_uri="http://localhost:9000/callback",
        scope="openid profile",
        code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method="S256",
        approved=True,
    )
    assert valid.code_challenge is not None


def test_settings_safe_defaults_and_samesite_none_validation() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.cookie_secure is True
    assert cfg.cors_origins == []
    assert cfg.forwarded_allow_ips == "127.0.0.1"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cookie_samesite="none", cookie_secure=False)


def test_ed25519_key_manager_atomic_write_and_jwks(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key_path = tmp_path / "keys" / "ed25519_private.pem"
    manager = Ed25519KeyManager(key_path)
    assert key_path.exists()
    assert isinstance(manager._private_key, ed25519.Ed25519PrivateKey)
    assert list(key_path.parent.glob("*.tmp")) == []

    # Reloading existing Ed25519 key produces identical kid and JWKS.
    reloaded = Ed25519KeyManager(key_path)
    assert reloaded.kid == manager.kid
    jwk = manager.jwks()["keys"][0]
    assert jwk["kty"] == "OKP"
    assert jwk["crv"] == "Ed25519"
    assert jwk["alg"] == "EdDSA"
    assert jwk["use"] == "sig"
    assert len(base64.urlsafe_b64decode(jwk["x"] + "==")) == 32


def test_decode_access_token_requires_at_jwt_typ_header() -> None:
    from datetime import UTC, datetime

    keys = Ed25519KeyManager.ephemeral()
    forged = jwt.encode(
        {
            "iss": "http://testserver",
            "sub": "user-1",
            "token_use": "access",
            "exp": int(datetime.now(UTC).timestamp()) + 60,
        },
        keys.private_pem,
        algorithm="EdDSA",
        headers={"kid": keys.kid, "typ": "JWT"},
    )
    with pytest.raises(TokenPayloadError, match="typ"):
        decode_access_token(token=forged, key_manager=keys, issuer="http://testserver")

    id_tok = issue_id_token(
        key_manager=keys,
        issuer="http://testserver",
        subject="user-1",
        client_id="demo",
        scope="openid",
        ttl_minutes=5,
        auth_time=datetime.now(UTC),
        login="u",
        email="u@example.com",
        is_admin=False,
    )
    with pytest.raises(TokenPayloadError, match="typ"):
        decode_access_token(token=id_tok, key_manager=keys, issuer="http://testserver")


@pytest.mark.parametrize(
    ("client_id", "redirect_uri"),
    [
        ("valid-id", "javascript:alert(1)"),
        ("valid-id", "data:text/html,<script>alert(1)</script>"),
        ("valid-id", "ftp://example.com/cb"),
        ("valid-id", "https://example.com/cb#fragment"),
        ("valid-id", "/relative/callback"),
        ("../evil", "http://localhost:3000/cb"),
        ("<script>", "http://localhost:3000/cb"),
    ],
)
def test_client_schema_rejects_unsafe_uris_and_client_ids(
    client_id: str, redirect_uri: str
) -> None:
    with pytest.raises(ValidationError):
        ClientCreateRequest(
            name="Test App",
            client_id=client_id,
            redirect_uris=[redirect_uri],
        )
