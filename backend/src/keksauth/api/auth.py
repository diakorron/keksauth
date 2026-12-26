"""Account authentication, profile, active sessions, and admin user routes."""

from __future__ import annotations

import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.api.deps import (
    AuthenticatedSession,
    clear_sso_cookie,
    get_app_settings,
    get_db,
    get_http_client,
    require_admin,
    require_sso_session,
    set_sso_cookie,
)
from keksauth.config import Settings
from keksauth.schemas import (
    AdminUserUpdateRequest,
    AuthPublicConfigResponse,
    ChangePasswordRequest,
    ConnectedAppResponse,
    LoginRequest,
    RegisterRequest,
    SessionResponse,
    UpdateProfileRequest,
    UserResponse,
)
from keksauth.security import verify_turnstile_token
from keksauth.services import AuthService

router = APIRouter(prefix="/api/v1", tags=["auth"])


async def _enforce_turnstile(
    request: Request,
    token: str | None,
    settings: Settings,
    http_client: httpx.AsyncClient,
) -> None:
    if not settings.turnstile_enabled:
        return
    remote_ip = (
        request.headers.get("CF-Connecting-IP", "").strip()
        or (request.client.host if request.client else None)
    )
    ok = await verify_turnstile_token(
        http_client,
        secret=settings.turnstile_secret_key,
        token=token,
        remote_ip=remote_ip,
        expected_hostnames=set(settings.turnstile_expected_hostnames),
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Проверка безопасности не пройдена. Повторите попытку.",
        )


@router.get(
    "/auth/config",
    response_model=AuthPublicConfigResponse,
    summary="Публичная конфигурация формы входа",
    description=(
        "Возвращает параметры отображения формы входа и регистрации "
        "(например, включён ли Cloudflare Turnstile и его публичный `site_key`)."
    ),
)
async def get_auth_config(
    settings: Settings = Depends(get_app_settings),
) -> AuthPublicConfigResponse:
    return AuthPublicConfigResponse(
        turnstile_enabled=settings.turnstile_enabled,
        turnstile_site_key=settings.turnstile_site_key.strip()
        if settings.turnstile_enabled and settings.turnstile_site_key.strip()
        else None,
    )


@router.post(
    "/auth/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Регистрация нового пользователя",
    description=(
        "Создаёт учётную запись с уникальным `login` (без учёта регистра), обязательным `email` "
        "(без подтверждения письмом) и `password` (хэшируется Argon2id). "
        "Сразу открывает `HttpOnly` SSO-сессию в cookie; если в браузере уже была "
        "старая сессия, она удаляется."
    ),
    response_description="Данные созданного пользователя.",
    responses={
        409: {"description": "Пользователь с таким логином уже существует."},
        422: {"description": "Некорректный формат login, email или password."},
    },
)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    http_client: httpx.AsyncClient = Depends(get_http_client),
) -> UserResponse:
    await _enforce_turnstile(request, payload.turnstile_token, settings, http_client)
    user, raw_token, _ = await AuthService(db, settings).register(
        payload,
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.client.host if request.client else None,
        previous_token=request.cookies.get(settings.cookie_name),
    )
    set_sso_cookie(response, settings, raw_token)
    return UserResponse.model_validate(user)


@router.post(
    "/auth/login",
    response_model=UserResponse,
    summary="Вход по логину и паролю",
    description=(
        "Проверяет пару `login` + `password`, создаёт новую запись в `sso_sessions` и выставляет "
        "`HttpOnly` SSO-cookie. Предыдущая сессия из cookie того же браузера отзывается."
    ),
    response_description="Профиль авторизованного пользователя.",
    responses={
        401: {"description": "Неверный логин или пароль, либо аккаунт заблокирован."},
    },
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    http_client: httpx.AsyncClient = Depends(get_http_client),
) -> UserResponse:
    await _enforce_turnstile(request, payload.turnstile_token, settings, http_client)
    user, raw_token, _ = await AuthService(db, settings).login(
        login=payload.login,
        password=payload.password,
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.client.host if request.client else None,
        previous_token=request.cookies.get(settings.cookie_name),
    )
    set_sso_cookie(response, settings, raw_token)
    return UserResponse.model_validate(user)


@router.post(
    "/auth/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Выход из текущей SSO-сессии",
    description=(
        "Удаляет текущую SSO-сессию из таблицы `sso_sessions` в PostgreSQL и очищает "
        "браузерную cookie `keksauth_sso_session`."
    ),
    response_description="Сессия завершена, cookie очищена.",
)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    await AuthService(db, settings).logout(request.cookies.get(settings.cookie_name))
    out = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_sso_cookie(out, settings)
    return out


@router.get(
    "/auth/me",
    response_model=UserResponse,
    summary="Получить профиль текущего пользователя",
    description="Возвращает данные пользователя по активной `HttpOnly` SSO-cookie.",
    response_description="Профиль текущего пользователя.",
    responses={401: {"description": "Пользователь не авторизован или сессия истекла/отозвана."}},
)
async def get_me(
    auth_session: AuthenticatedSession = Depends(require_sso_session),
) -> UserResponse:
    return UserResponse.model_validate(auth_session.user)


@router.patch(
    "/auth/me",
    response_model=UserResponse,
    summary="Обновить email текущего пользователя",
    description=(
        "Изменяет `email` профиля (формат проверяется, подтверждение письмом не требуется)."
    ),
    response_description="Обновлённый профиль пользователя.",
    responses={401: {"description": "Требуется вход в аккаунт."}},
)
async def update_me(
    payload: UpdateProfileRequest,
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UserResponse:
    updated = await AuthService(db, settings).update_email(auth_session.user, str(payload.email))
    return UserResponse.model_validate(updated)


@router.post(
    "/auth/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Сменить пароль",
    description=(
        "Проверяет текущий пароль, сохраняет новый Argon2id-хэш, отзывает все старые SSO-сессии "
        "(перевыпуская новую cookie для текущего браузера), гасит неиспользованные "
        "`authorization_codes` и отзывает все выданные `refresh_token`."
    ),
    response_description="Пароль обновлён, старые сессии, коды и refresh-токены отозваны.",
    responses={
        401: {"description": "Неверный текущий пароль или отсутствует авторизация."},
    },
)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    new_raw_token, _ = await AuthService(db, settings).change_password(
        auth_session.user,
        current_password=payload.current_password,
        new_password=payload.new_password,
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.client.host if request.client else None,
    )
    out = Response(status_code=status.HTTP_204_NO_CONTENT)
    set_sso_cookie(out, settings, new_raw_token)
    return out


@router.get(
    "/auth/sessions",
    response_model=list[SessionResponse],
    summary="Список активных SSO-сессий",
    description=(
        "Возвращает все неистёкшие браузерные SSO-сессии текущего пользователя "
        "с флагом `is_current`."
    ),
    response_description="Массив активных сессий.",
    responses={401: {"description": "Требуется вход в аккаунт."}},
)
async def list_sessions(
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> list[SessionResponse]:
    sessions = await AuthService(db, settings).list_sessions(auth_session.user.id)
    return [
        SessionResponse(
            id=s.id,
            user_agent=s.user_agent,
            ip_address=s.ip_address,
            created_at=s.created_at,
            last_used_at=s.last_used_at,
            expires_at=s.expires_at,
            is_current=s.id == auth_session.sso_session.id,
        )
        for s in sessions
    ]


@router.delete(
    "/auth/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Завершить выбранную SSO-сессию",
    description=(
        "Удаляет указанную сессию пользователя по `session_id` "
        "(немедленно отзывает доступ с того устройства)."
    ),
    response_description="Сессия завершена.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        404: {"description": "Сессия не найдена или принадлежит другому пользователю."},
    },
)
async def revoke_session(
    session_id: uuid.UUID,
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    await AuthService(db, settings).revoke_session(auth_session.user.id, session_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/auth/connected-apps",
    response_model=list[ConnectedAppResponse],
    summary="Список подключённых приложений",
    description=(
        "Возвращает все внешние приложения, которым пользователь выдавал согласие "
        "или у которых есть активные `refresh_token`."
    ),
    response_description="Массив подключённых приложений с выданными `scope`.",
    responses={401: {"description": "Требуется вход в аккаунт."}},
)
async def list_connected_apps(
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> list[ConnectedAppResponse]:
    return await AuthService(db, settings).list_connected_apps(auth_session.user.id)


@router.delete(
    "/auth/connected-apps/{client_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Отозвать доступ у внешнего приложения",
    description=(
        "Удаляет запомненное согласие (`user_consents`) и отзывает все активные `refresh_token` "
        "пользователя для указанного `client_id`."
    ),
    response_description="Доступ приложения отозван.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        404: {"description": "Активное подключение для этого приложения не найдено."},
    },
)
async def revoke_connected_app(
    client_id: str,
    auth_session: AuthenticatedSession = Depends(require_sso_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    await AuthService(db, settings).revoke_connected_app(auth_session.user.id, client_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/admin/users",
    response_model=list[UserResponse],
    tags=["admin-users"],
    summary="Список всех пользователей",
    description=(
        "Возвращает полный список зарегистрированных пользователей. "
        "Доступно только администраторам."
    ),
    response_description="Список пользователей.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Недостаточно прав (требуется роль администратора)."},
    },
)
async def admin_list_users(
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> list[UserResponse]:
    users = await AuthService(db, settings).list_users_admin()
    return [UserResponse.model_validate(u) for u in users]


@router.patch(
    "/admin/users/{user_id}",
    response_model=UserResponse,
    tags=["admin-users"],
    summary="Изменить статус или роль пользователя",
    description=(
        "Позволяет заблокировать/разблокировать пользователя (`is_active`) или выдать/снять права "
        "администратора (`is_admin`). При блокировке удаляются все активные SSO-сессии "
        "и отзываются все `refresh_token` пользователя."
    ),
    response_description="Обновлённые данные пользователя.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Недостаточно прав."},
        404: {"description": "Пользователь не найден."},
        409: {"description": "Нельзя заблокировать или снять права администратора с самого себя."},
    },
)
async def admin_update_user(
    user_id: uuid.UUID,
    payload: AdminUserUpdateRequest,
    auth_session: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UserResponse:
    updated = await AuthService(db, settings).update_user_admin(
        user_id,
        payload,
        actor_id=auth_session.user.id,
    )
    return UserResponse.model_validate(updated)


__all__ = ["router"]
