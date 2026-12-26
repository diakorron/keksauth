"""Security utilities: password hashing, Ed25519/JWKS key management, JWT & PKCE."""

from .keys import Ed25519KeyManager
from .passwords import hash_opaque_token, hash_password, verify_opaque_token, verify_password
from .tokens import (
    TokenPayloadError,
    decode_access_token,
    generate_opaque_token,
    issue_access_token,
    issue_id_token,
    verify_pkce_s256,
)

__all__ = [
    "Ed25519KeyManager",
    "TokenPayloadError",
    "decode_access_token",
    "generate_opaque_token",
    "hash_opaque_token",
    "hash_password",
    "issue_access_token",
    "issue_id_token",
    "verify_opaque_token",
    "verify_password",
    "verify_pkce_s256",
]
