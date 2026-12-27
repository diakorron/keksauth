"""Async SQLAlchemy engine and session management."""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def build_asyncpg_connect_args(ssl_mode: str = "prefer") -> dict[str, Any]:
    """Translate `DB_SSL_MODE` into `connect_args` for `asyncpg`."""
    mode = ssl_mode.strip().lower()
    if mode == "prefer":
        return {}
    if mode == "disable":
        return {"ssl": False}
    if mode == "require":
        return {"ssl": "require"}
    if mode in {"verify-ca", "verify-full"}:
        ctx = ssl.create_default_context()
        ctx.check_hostname = mode == "verify-full"
        ctx.verify_mode = ssl.CERT_REQUIRED
        return {"ssl": ctx}
    raise ValueError(f"Unsupported DB_SSL_MODE: {ssl_mode!r}")


def create_engine_and_sessionmaker(
    database_url: str,
    *,
    pool_size: int = 5,
    max_overflow: int = 10,
    ssl_mode: str = "prefer",
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Build async SQLAlchemy engine and session factory for PostgreSQL."""
    engine = create_async_engine(
        database_url,
        echo=False,
        pool_pre_ping=True,
        pool_size=pool_size,
        max_overflow=max_overflow,
        connect_args=build_asyncpg_connect_args(ssl_mode),
    )
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    return engine, session_factory


async def yield_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Yield a managed AsyncSession."""
    async with session_factory() as session:
        yield session


__all__ = ["Base", "build_asyncpg_connect_args", "create_engine_and_sessionmaker", "yield_session"]
