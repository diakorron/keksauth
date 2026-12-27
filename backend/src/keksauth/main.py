"""FastAPI application factory, exception handlers, CORS, and SPA static serving."""

from __future__ import annotations

import hmac
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from keksauth.api import auth, clients, oauth, well_known
from keksauth.config import Settings, get_settings
from keksauth.database import create_engine_and_sessionmaker
from keksauth.security import Ed25519KeyManager
from keksauth.services import OAuthError, ServiceError, seed_initial_data

logger = logging.getLogger(__name__)


def _parse_origin(raw: str) -> str | None:
    """Extract normalized `scheme://netloc` from an Origin/Referer header value."""
    parsed = urlparse(raw.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _is_valid_csrf_origin(
    request: Request,
    *,
    allowed_origins: set[str],
) -> bool:
    request_scheme = request.url.scheme.lower()
    request_host = request.headers.get("Host", "").lower()
    expected_origin = (
        f"{request_scheme}://{request_host}"
        if request_scheme in {"http", "https"} and request_host
        else ""
    )

    origin = request.headers.get("Origin")
    if origin is not None:
        parsed_origin = _parse_origin(origin)
        if parsed_origin is None:
            return False
        if urlparse(origin.strip()).path not in ("", "/"):
            return False
        return parsed_origin in allowed_origins or (
            bool(expected_origin) and parsed_origin == expected_origin
        )

    sec_fetch_site = request.headers.get("Sec-Fetch-Site")
    if sec_fetch_site is not None:
        return sec_fetch_site.strip().lower() == "same-origin"

    referer = request.headers.get("Referer")
    if referer is not None:
        parsed_referer = _parse_origin(referer)
        if parsed_referer is None:
            return False
        return parsed_referer in allowed_origins or (
            bool(expected_origin) and parsed_referer == expected_origin
        )

    # Fail closed when Origin, Sec-Fetch-Site, and Referer are all absent unless an explicit
    # non-simple header is sent (triggers CORS preflight and cannot be forged via HTML forms).
    return request.headers.get("X-KeksAuth-CSRF") == "1"


def _has_disallowed_content_type(request: Request) -> bool:
    raw_ct = request.headers.get("Content-Type", "").strip()
    if raw_ct:
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        return media_type != "application/json"

    transfer_encoding = request.headers.get("Transfer-Encoding", "").strip()
    if transfer_encoding:
        return True
    raw_length = request.headers.get("Content-Length", "0").strip()
    try:
        return int(raw_length) > 0
    except ValueError:
        return True


def _mount_spa_fallback(app: FastAPI, dist_dir: Path) -> None:
    """Serve built Vue SPA assets from `frontend/dist` with history-mode fallback."""
    index_file = dist_dir / "index.html"
    if not index_file.exists():
        return

    resolved_dist = dist_dir.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str):
        if full_path.startswith(("api/", "oauth/", ".well-known/")):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        candidate = (resolved_dist / full_path).resolve()
        if (
            full_path
            and candidate.is_file()
            and resolved_dist in candidate.parents
        ):
            return FileResponse(candidate)
        return FileResponse(index_file)


OPENAPI_TAGS = [
    {
        "name": "discovery",
        "description": (
            "Метаданные OpenID Connect Discovery, публичные ключи JWKS "
            "и проверка состояния сервиса."
        ),
    },
    {
        "name": "oauth",
        "description": (
            "Стандартные эндпоинты OAuth 2.0 и OpenID Connect (Authorization Code + PKCE)."
        ),
    },
    {
        "name": "auth",
        "description": (
            "Регистрация, вход/выход по SSO-cookie, профиль текущего пользователя "
            "и управление его сессиями."
        ),
    },
    {
        "name": "admin-users",
        "description": (
            "Администрирование учётных записей (только для пользователей с ролью администратора)."
        ),
    },
    {
        "name": "clients",
        "description": (
            "CRUD-управление подключёнными сайтами/приложениями "
            "(OAuth-клиентами, только для администратора)."
        ),
    },
]


def create_app(
    settings: Settings | None = None,
    *,
    key_manager: Ed25519KeyManager | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    engine, session_factory = create_engine_and_sessionmaker(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        ssl_mode=cfg.db_ssl_mode,
    )
    signing_keys = key_manager or Ed25519KeyManager(cfg.resolved_private_key_path)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        http_client = httpx.AsyncClient(timeout=httpx.Timeout(5.0))
        application.state.http_client = http_client
        try:
            async with session_factory() as session:
                await seed_initial_data(session, cfg)
            yield
        finally:
            await http_client.aclose()
            await engine.dispose()

    app = FastAPI(
        title="KeksAuth API",
        summary="Централизованный сервер аутентификации и SSO (OAuth 2.0 + OpenID Connect)",
        description=(
            "Self-hosted Identity Provider на FastAPI и PostgreSQL.\n\n"
            "- Регистрация по `login` (уникальный), `email` (без подтверждения) и `password`.\n"
            "- Единая браузерная `HttpOnly` SSO-сессия (`keksauth_sso_session`).\n"
            "- Стандартный поток **Authorization Code + PKCE (S256)** "
            "с подписью JWT алгоритмом **EdDSA (Ed25519)**.\n"
            "- Ротация `refresh_token` с обнаружением повторного использования."
        ),
        version="0.1.0",
        openapi_tags=OPENAPI_TAGS,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.key_manager = signing_keys
    app.state.http_client = None

    if cfg.forwarded_allow_ips.strip() == "*":
        logger.warning(
            "FORWARDED_ALLOW_IPS is set to '*' — untrusted clients may spoof X-Forwarded-For "
            "unless an upstream firewall guarantees only the reverse proxy can reach this app."
        )

    allowed_origins = {
        parsed
        for origin in cfg.cors_origins
        if (parsed := _parse_origin(origin)) is not None
    }

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "Authorization", "X-KeksAuth-CSRF"],
        )

    expected_origin_secret = cfg.origin_secret.strip().encode("utf-8")

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next):
        path = request.url.path
        if expected_origin_secret and not path.startswith("/.well-known/acme-challenge/"):
            provided_secret = request.headers.get("X-Origin-Secret", "").encode("utf-8")
            if not hmac.compare_digest(provided_secret, expected_origin_secret):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Forbidden"},
                    headers={"X-Content-Type-Options": "nosniff"},
                )
        protected_prefix = path.startswith(
            ("/api/v1/auth", "/api/v1/admin", "/api/v1/clients", "/api/v1/oauth")
        )
        if protected_prefix and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not _is_valid_csrf_origin(request, allowed_origins=allowed_origins):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-origin request blocked"},
                )
            if _has_disallowed_content_type(request):
                return JSONResponse(
                    status_code=415,
                    content={"detail": "Content-Type must be application/json"},
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
        if cfg.cookie_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        if protected_prefix:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(OAuthError)
    async def handle_oauth_error(_: Request, exc: OAuthError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error, "error_description": exc.description},
        )

    @app.exception_handler(ServiceError)
    async def handle_service_error(_: Request, exc: ServiceError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    app.include_router(well_known.router)
    app.include_router(oauth.router)
    app.include_router(auth.router)
    app.include_router(clients.router)

    if cfg.serve_frontend_dist:
        _mount_spa_fallback(app, cfg.frontend_dist_dir)

    return app


app = create_app()

__all__ = ["app", "create_app"]
