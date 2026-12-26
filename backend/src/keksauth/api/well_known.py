"""OIDC Discovery, JWKS, and health endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.api.deps import get_app_settings, get_db, get_key_manager
from keksauth.config import Settings
from keksauth.security import Ed25519KeyManager
from keksauth.services import OAuthService

router = APIRouter(tags=["discovery"])


@router.get(
    "/.well-known/openid-configuration",
    summary="Конфигурация OpenID Connect Discovery",
    description=(
        "Возвращает метаданные OIDC-провайдера (issuer, endpoints, поддерживаемые алгоритмы, "
        "scope и методы аутентификации клиентов) для автоматической настройки клиентских библиотек."
    ),
    response_description="JSON-документ OpenID Provider Configuration.",
)
async def openid_configuration(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> dict:
    return OAuthService(db, settings, keys).build_discovery_metadata()


@router.get(
    "/.well-known/jwks.json",
    summary="Публичные ключи подписи (JWKS)",
    description=(
        "Возвращает набор публичных ключей Ed25519 (OKP) в формате RFC 7517 / RFC 8037. "
        "Внешние сайты используют их для локальной проверки подписи `EdDSA`: "
        "`id_token` имеет заголовок `typ: JWT`, `access_token` — `typ: at+jwt` (RFC 9068) "
        "и claim `token_use: access`."
    ),
    response_description="JWKS с активным публичным ключом подписи.",
)
async def jwks(
    response: Response,
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> dict:
    response.headers["Cache-Control"] = "public, max-age=3600"
    return keys.jwks()


@router.get(
    "/api/v1/health",
    summary="Проверка готовности сервиса",
    description="Проверяет доступность API и соединение с базой данных PostgreSQL (`SELECT 1`).",
    response_description="Статус сервиса и подключения к БД.",
)
async def health(db: AsyncSession = Depends(get_db)) -> dict:
    await db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected"}


__all__ = ["router"]
