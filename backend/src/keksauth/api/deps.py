"""FastAPI dependency helpers for settings, DB sessions, keys, and authentication."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.config import Settings
from keksauth.models import SSOSession, User
from keksauth.repositories import ClientRepository, UserRepository
from keksauth.security import Ed25519KeyManager, TokenPayloadError, decode_access_token
from keksauth.services import AuthService


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_key_manager(request: Request) -> Ed25519KeyManager:
    return request.app.state.key_manager


def get_http_client(request: Request) -> httpx.AsyncClient:
    client = getattr(request.app.state, "http_client", None)
    if client is None:
        client = httpx.AsyncClient(timeout=httpx.Timeout(5.0))
        request.app.state.http_client = client
    return client


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.session_factory() as session:
        yield session


@dataclass(frozen=True)
class AuthenticatedSession:
    user: User
    sso_session: SSOSession


async def get_optional_sso_session(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthenticatedSession | None:
    raw_token = request.cookies.get(settings.cookie_name)
    if not raw_token:
        return None
    result = await AuthService(db, settings).resolve_sso_session(raw_token)
    if result is None:
        return None
    user, sso_session = result
    return AuthenticatedSession(user=user, sso_session=sso_session)


async def require_sso_session(
    auth_session: AuthenticatedSession | None = Depends(get_optional_sso_session),
) -> AuthenticatedSession:
    if auth_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Требуется вход в аккаунт",
        )
    return auth_session


async def require_admin(
    auth_session: AuthenticatedSession = Depends(require_sso_session),
) -> AuthenticatedSession:
    if not auth_session.user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Доступ разрешён только администратору",
        )
    return auth_session


@dataclass(frozen=True)
class BearerUser:
    user: User
    scope: str
    client_id: str


async def require_bearer_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> BearerUser:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = header[7:].strip()
    try:
        payload = decode_access_token(
            token=token,
            key_manager=keys,
            issuer=settings.normalized_issuer,
        )
    except TokenPayloadError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid access token: {exc}",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid sub claim",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc

    user = await UserRepository(db).get_by_id(user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    client_id = str(payload.get("client_id", "")).strip()
    if not client_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing client_id claim",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    client = await ClientRepository(db).get_by_client_id(client_id)
    if client is None or not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Client not found or inactive",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    return BearerUser(
        user=user,
        scope=str(payload.get("scope", "openid")),
        client_id=client_id,
    )


def set_sso_cookie(response, settings: Settings, raw_token: str) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=raw_token,
        max_age=settings.sso_session_ttl_days * 86400,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


def clear_sso_cookie(response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


__all__ = [
    "AuthenticatedSession",
    "BearerUser",
    "clear_sso_cookie",
    "get_app_settings",
    "get_db",
    "get_http_client",
    "get_key_manager",
    "get_optional_sso_session",
    "require_admin",
    "require_bearer_user",
    "require_sso_session",
    "set_sso_cookie",
]
