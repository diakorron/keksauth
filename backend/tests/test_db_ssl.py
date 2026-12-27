"""Unit tests for PostgreSQL TLS mode (`DB_SSL_MODE`) translation."""

from __future__ import annotations

import ssl

import pytest
from pydantic import ValidationError

from keksauth.config import Settings
from keksauth.database import build_asyncpg_connect_args


def test_settings_db_ssl_mode_default_and_validation() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.db_ssl_mode == "prefer"

    for mode in ("prefer", "require", "verify-ca", "verify-full", "disable"):
        assert Settings(_env_file=None, db_ssl_mode=mode).db_ssl_mode == mode

    with pytest.raises(ValidationError):
        Settings(_env_file=None, db_ssl_mode="invalid")


def test_build_asyncpg_connect_args_modes() -> None:
    assert build_asyncpg_connect_args("prefer") == {}
    assert build_asyncpg_connect_args("disable") == {"ssl": False}
    assert build_asyncpg_connect_args("require") == {"ssl": "require"}

    verify_ca = build_asyncpg_connect_args("verify-ca")["ssl"]
    assert isinstance(verify_ca, ssl.SSLContext)
    assert verify_ca.verify_mode == ssl.CERT_REQUIRED
    assert verify_ca.check_hostname is False

    verify_full = build_asyncpg_connect_args("verify-full")["ssl"]
    assert isinstance(verify_full, ssl.SSLContext)
    assert verify_full.verify_mode == ssl.CERT_REQUIRED
    assert verify_full.check_hostname is True

    with pytest.raises(ValueError, match="Unsupported DB_SSL_MODE"):
        build_asyncpg_connect_args("allow-insecure")
