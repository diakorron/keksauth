"""Standard OAuth 2.0 / OIDC endpoints and consent/preview helpers for the UI."""

from __future__ import annotations

import base64
from urllib.parse import unquote_plus, urlencode

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.api.deps import (
    AuthenticatedSession,
    BearerUser,
    get_app_settings,
    get_db,
    get_key_manager,
    get_optional_sso_session,
    require_bearer_user,
    require_sso_session,
)
from keksauth.config import Settings
from keksauth.schemas import (
    ClientPublicPreview,
    ConsentDecisionRequest,
    ConsentInfoResponse,
)
from keksauth.security import Ed25519KeyManager
from keksauth.services import ClientService, OAuthError, OAuthService
from keksauth.services.oauth_service import append_query_params

router = APIRouter(tags=["oauth"])


def _extract_basic_credentials(auth_header: str | None) -> tuple[str | None, str | None]:
    if not auth_header or not auth_header.startswith("Basic "):
        return None, None
    try:
        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
        client_id, client_secret = decoded.split(":", 1)
        return unquote_plus(client_id), unquote_plus(client_secret)
    except Exception:
        return None, None


def _no_store_json(content: dict, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        content=content,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
        },
    )


@router.get(
    "/oauth/authorize",
    summary="Инициация входа OAuth 2.0 / OIDC",
    description=(
        "Точка входа для внешних сайтов. Проверяет `client_id`, точное совпадение `redirect_uri`, "
        "`response_type=code`, `scope` и PKCE (`S256`).\n\n"
        "- Если нет активной SSO-сессии (или `prompt=login`) — редирект на `/login` "
        "с сохранением параметров.\n"
        "- Если приложение не `is_trusted` и согласие не выдано — редирект на `/consent`.\n"
        "- Иначе выдаёт одноразовый `code` (TTL 60 сек) и делает `302` "
        "на `redirect_uri?code=...&state=...`."
    ),
    responses={
        302: {"description": "Редирект на страницу входа, экран согласия или callback сайта."},
        400: {"description": "Неверный `client_id`, `redirect_uri`, `scope` или параметры PKCE."},
    },
)
async def authorize(
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    response_type: str = Query("code"),
    scope: str | None = Query("openid profile email"),
    state: str | None = Query(None),
    nonce: str | None = Query(None),
    code_challenge: str | None = Query(None),
    code_challenge_method: str | None = Query(None),
    prompt: str | None = Query(None),
    auth_session: AuthenticatedSession | None = Depends(get_optional_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> Response:
    service = OAuthService(db, settings, keys)
    validated = await service.validate_authorize_request(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )

    forward_params = {
        "client_id": validated.client.client_id,
        "redirect_uri": validated.redirect_uri,
        "response_type": "code",
        "scope": validated.scope,
        **({"state": validated.state} if validated.state is not None else {}),
        **({"nonce": validated.nonce} if validated.nonce is not None else {}),
        **(
            {"code_challenge": validated.code_challenge}
            if validated.code_challenge is not None
            else {}
        ),
        **(
            {"code_challenge_method": validated.code_challenge_method}
            if validated.code_challenge_method is not None
            else {}
        ),
    }

    if auth_session is None or prompt == "login":
        if prompt == "none":
            target = append_query_params(
                validated.redirect_uri,
                {"error": "login_required", "state": validated.state},
            )
            return RedirectResponse(url=target, status_code=302)
        return RedirectResponse(url=f"/login?{urlencode(forward_params)}", status_code=302)

    if await service.needs_consent(auth_session.user.id, validated):
        if prompt == "none":
            target = append_query_params(
                validated.redirect_uri,
                {"error": "consent_required", "state": validated.state},
            )
            return RedirectResponse(url=target, status_code=302)
        return RedirectResponse(url=f"/consent?{urlencode(forward_params)}", status_code=302)

    raw_code = await service.issue_authorization_code(
        user=auth_session.user,
        req=validated,
        auth_time=auth_session.sso_session.created_at,
    )
    target = append_query_params(
        validated.redirect_uri,
        {"code": raw_code, "state": validated.state},
    )
    return RedirectResponse(url=target, status_code=302)


@router.post(
    "/oauth/token",
    summary="Обмен authorization code или refresh token на JWT",
    description=(
        "Серверный endpoint стандарта RFC 6749 (`application/x-www-form-urlencoded`). "
        "Поддерживает `grant_type=authorization_code` и `grant_type=refresh_token`. "
        "Аутентификация клиента через `Authorization: Basic` (`client_secret_basic`), поля формы "
        "(`client_secret_post`) или PKCE (`none` для публичных SPA)."
    ),
    response_description="Пара токенов (`access_token`, `id_token`, `refresh_token`).",
    responses={
        200: {"description": "Токены успешно выданы (`Cache-Control: no-store`)."},
        400: {
            "description": (
                "Ошибка OAuth (`invalid_request`, `invalid_grant`, `unsupported_grant_type`)."
            )
        },
        401: {"description": "Неверные учётные данные клиента (`invalid_client`)."},
    },
)
async def token(
    request: Request,
    grant_type: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    code_verifier: str | None = Form(None),
    refresh_token: str | None = Form(None),
    scope: str | None = Form(None),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> JSONResponse:
    basic_id, basic_secret = _extract_basic_credentials(request.headers.get("Authorization"))
    eff_client_id = basic_id or client_id
    eff_client_secret = basic_secret or client_secret

    service = OAuthService(db, settings, keys)
    try:
        if grant_type == "authorization_code":
            token_resp = await service.exchange_authorization_code(
                code=code,
                redirect_uri=redirect_uri,
                client_id=eff_client_id,
                client_secret=eff_client_secret,
                code_verifier=code_verifier,
            )
        elif grant_type == "refresh_token":
            token_resp = await service.exchange_refresh_token(
                refresh_token=refresh_token,
                client_id=eff_client_id,
                client_secret=eff_client_secret,
                scope=scope,
            )
        else:
            raise OAuthError("unsupported_grant_type", f"Неподдерживаемый grant_type: {grant_type}")
    except OAuthError as exc:
        return _no_store_json(
            {"error": exc.error, "error_description": exc.description},
            status_code=exc.status_code,
        )

    return _no_store_json(token_resp.model_dump(exclude_none=True), status_code=200)


@router.get(
    "/oauth/userinfo",
    summary="Профиль пользователя по Bearer access_token",
    description=(
        "Стандартный OpenID Connect UserInfo endpoint. Проверяет `EdDSA` (Ed25519) подпись токена "
        "и возвращает поля по выданному `scope` (`sub`, `preferred_username`, `email`, "
        "`email_verified`, `is_admin`)."
    ),
    response_description="JSON-объект с claim'ами пользователя.",
    responses={401: {"description": "Токен отсутствует, просрочен или имеет неверную подпись."}},
)
async def userinfo(
    bearer: BearerUser = Depends(require_bearer_user),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> dict:
    return await OAuthService(db, settings, keys).build_userinfo(bearer.user, bearer.scope)


@router.post(
    "/oauth/revoke",
    summary="Отзыв refresh token (RFC 7009)",
    description=(
        "Отзывает всю цепочку ротации (`family_id`), к которой принадлежит переданный `token`."
    ),
    response_description=(
        "Пустой JSON `{}` (по стандарту RFC 7009 возвращает 200 даже если токен не найден)."
    ),
    responses={
        401: {"description": "Ошибка аутентификации клиента."},
    },
)
async def revoke(
    request: Request,
    token_value: str = Form(..., alias="token"),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> JSONResponse:
    basic_id, basic_secret = _extract_basic_credentials(request.headers.get("Authorization"))
    eff_client_id = basic_id or client_id
    eff_client_secret = basic_secret or client_secret
    try:
        await OAuthService(db, settings, keys).revoke_token(
            token=token_value,
            client_id=eff_client_id,
            client_secret=eff_client_secret,
        )
    except OAuthError as exc:
        return _no_store_json(
            {"error": exc.error, "error_description": exc.description},
            status_code=exc.status_code,
        )
    return _no_store_json({}, status_code=200)


@router.get(
    "/api/v1/oauth/client-preview",
    response_model=ClientPublicPreview,
    summary="Публичная карточка приложения",
    description=(
        "Возвращает безопасную публичную информацию о клиенте (`name`, `description`) "
        "для экранов входа и регистрации."
    ),
    responses={404: {"description": "Приложение не найдено или отключено."}},
)
async def client_preview(
    client_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
) -> ClientPublicPreview:
    client = await ClientService(db).get_active_by_client_id(client_id)
    return ClientPublicPreview(
        client_id=client.client_id,
        name=client.name,
        description=client.description,
        is_trusted=client.is_trusted,
    )


@router.get(
    "/api/v1/oauth/consent-info",
    response_model=ConsentInfoResponse,
    summary="Данные для экрана подтверждения доступа",
    description=(
        "Валидирует OAuth-запрос и возвращает список запрашиваемых `scope` "
        "для отображения пользователю."
    ),
    responses={
        400: {"description": "Некорректный OAuth-запрос."},
        401: {"description": "Требуется вход в аккаунт."},
    },
)
async def consent_info(
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    response_type: str = Query("code"),
    scope: str | None = Query("openid profile email"),
    state: str | None = Query(None),
    nonce: str | None = Query(None),
    code_challenge: str | None = Query(None),
    code_challenge_method: str | None = Query(None),
    _: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> ConsentInfoResponse:
    validated = await OAuthService(db, settings, keys).validate_authorize_request(
        client_id=client_id,
        redirect_uri=redirect_uri,
        response_type=response_type,
        scope=scope,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    return ConsentInfoResponse(
        client=ClientPublicPreview(
            client_id=validated.client.client_id,
            name=validated.client.name,
            description=validated.client.description,
            is_trusted=validated.client.is_trusted,
        ),
        scopes=validated.scope.split(),
        redirect_uri=validated.redirect_uri,
    )


@router.post(
    "/api/v1/oauth/consent",
    summary="Отправить решение пользователя (разрешить / отказать)",
    description=(
        "Сохраняет согласие пользователя в `user_consents` и выдаёт URL редиректа обратно "
        "на внешний сайт (с `code` при одобрении или `error=access_denied` при отказе)."
    ),
    responses={
        200: {"description": "JSON с полем `redirect_to`."},
        400: {"description": "Некорректный OAuth-запрос."},
        401: {"description": "Требуется вход в аккаунт."},
    },
)
async def submit_consent(
    payload: ConsentDecisionRequest,
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    keys: Ed25519KeyManager = Depends(get_key_manager),
) -> dict[str, str]:
    service = OAuthService(db, settings, keys)
    validated = await service.validate_authorize_request(
        client_id=payload.client_id,
        redirect_uri=payload.redirect_uri,
        response_type="code",
        scope=payload.scope,
        state=payload.state,
        nonce=payload.nonce,
        code_challenge=payload.code_challenge,
        code_challenge_method=payload.code_challenge_method,
    )
    if not payload.approved:
        return {
            "redirect_to": append_query_params(
                validated.redirect_uri,
                {"error": "access_denied", "state": validated.state},
            )
        }

    await service.record_consent(auth_session.user.id, validated.client.client_id, validated.scope)
    raw_code = await service.issue_authorization_code(
        user=auth_session.user,
        req=validated,
        auth_time=auth_session.sso_session.created_at,
    )
    return {
        "redirect_to": append_query_params(
            validated.redirect_uri,
            {"code": raw_code, "state": validated.state},
        )
    }


__all__ = ["router"]
