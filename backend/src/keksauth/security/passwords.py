"""Password hashing (Argon2id) and opaque token hashing (SHA-256)."""

from __future__ import annotations

import hashlib
import hmac

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

# Absolute RFC 9106 minimum (8 KiB, 1 iteration, 1 thread) for low-RAM hosting.
# Weakens GPU/ASIC brute-force resistance if DB leaks (OWASP floor: m=19456, t=2, p=1).
_password_hasher = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=8, parallelism=1),))


def hash_password(password: str) -> str:
    """Hash a plaintext user password with Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    return _password_hasher.verify(password, password_hash)


def hash_opaque_token(token: str) -> str:
    """Return hex SHA-256 digest for high-entropy opaque secrets/tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_opaque_token(token: str, expected_hash: str) -> bool:
    """Constant-time verification of a high-entropy opaque token."""
    return hmac.compare_digest(hash_opaque_token(token), expected_hash)


__all__ = [
    "hash_opaque_token",
    "hash_password",
    "verify_opaque_token",
    "verify_password",
]
