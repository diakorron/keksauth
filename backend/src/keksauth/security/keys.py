"""Ed25519 key management and RFC 7517 / RFC 8037 JWKS export for EdDSA JWTs."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def _b64url_bytes(value: bytes) -> str:
    """Encode raw bytes as base64url without padding (RFC 8037)."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _write_private_key_atomic(path: Path, pem: bytes) -> None:
    """Atomically write unencrypted private key bytes with mode 0o600."""
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


class Ed25519KeyManager:
    """Loads or generates an Ed25519 signing keypair and builds its JWKS document."""

    def __init__(self, private_key_path: Path) -> None:
        self._private_key_path = private_key_path
        self._private_key = self._load_or_generate(private_key_path)
        self._init_derived()

    def _init_derived(self) -> None:
        self._public_key = self._private_key.public_key()
        self._public_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._private_pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self._public_raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._kid = hashlib.sha256(self._public_pem).hexdigest()[:16]

    @staticmethod
    def _load_or_generate(path: Path) -> ed25519.Ed25519PrivateKey:
        if path.exists():
            raw = path.read_bytes()
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, ed25519.Ed25519PrivateKey):
                raise TypeError(f"Expected Ed25519 private key in {path}")
            return key

        path.parent.mkdir(parents=True, exist_ok=True)
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _write_private_key_atomic(path, pem)
        return key

    @classmethod
    def ephemeral(cls) -> Ed25519KeyManager:
        """Create an in-memory Ed25519 key manager for tests."""
        instance = cls.__new__(cls)
        instance._private_key_path = Path("<memory>")
        instance._private_key = ed25519.Ed25519PrivateKey.generate()
        instance._init_derived()
        return instance

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def private_pem(self) -> bytes:
        return self._private_pem

    @property
    def public_pem(self) -> bytes:
        return self._public_pem

    def jwks(self) -> dict[str, Any]:
        """Return JWKS payload containing the active Ed25519 public key (RFC 8037)."""
        return {
            "keys": [
                {
                    "kty": "OKP",
                    "use": "sig",
                    "alg": "EdDSA",
                    "crv": "Ed25519",
                    "kid": self._kid,
                    "x": _b64url_bytes(self._public_raw),
                }
            ]
        }


__all__ = ["Ed25519KeyManager"]
