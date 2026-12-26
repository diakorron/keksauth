"""Admin CRUD API for OAuth 2.0 / OIDC client applications."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.api.deps import AuthenticatedSession, get_db, require_admin
from keksauth.schemas import (
    ClientCreatedResponse,
    ClientCreateRequest,
    ClientResponse,
    ClientUpdateRequest,
)
from keksauth.services import ClientService

router = APIRouter(prefix="/api/v1/clients", tags=["clients"])


@router.get(
    "",
    response_model=list[ClientResponse],
    summary="Список OAuth-клиентов",
    description=(
        "Возвращает все зарегистрированные сайты и приложения. "
        "`client_secret` никогда не возвращается."
    ),
    response_description="Список клиентов.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
    },
)
async def list_clients(
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[ClientResponse]:
    clients = await ClientService(db).list_clients()
    return [ClientResponse.model_validate(c) for c in clients]


@router.post(
    "",
    response_model=ClientCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Создать OAuth-клиент",
    description=(
        "Регистрирует новый сайт/приложение. Для конфиденциальных клиентов "
        "(`is_confidential=true`) генерирует и **один раз** возвращает открытый `client_secret`."
    ),
    response_description=(
        "Созданный клиент (с однократным `client_secret` для серверных приложений)."
    ),
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
        409: {"description": "Клиент с таким `client_id` уже существует."},
    },
)
async def create_client(
    payload: ClientCreateRequest,
    auth_session: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ClientCreatedResponse:
    client, plaintext_secret = await ClientService(db).create_client(
        payload,
        created_by_id=auth_session.user.id,
    )
    data = ClientResponse.model_validate(client).model_dump()
    return ClientCreatedResponse(**data, client_secret=plaintext_secret)


@router.get(
    "/{client_pk}",
    response_model=ClientResponse,
    summary="Получить OAuth-клиент по ID",
    description="Возвращает настройки приложения по его внутреннему UUID.",
    response_description="Метаданные клиента.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
        404: {"description": "Приложение не найдено."},
    },
)
async def get_client(
    client_pk: uuid.UUID,
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ClientResponse:
    client = await ClientService(db).get_client_by_pk(client_pk)
    return ClientResponse.model_validate(client)


@router.patch(
    "/{client_pk}",
    response_model=ClientResponse,
    summary="Обновить OAuth-клиент",
    description=(
        "Частично обновляет название, список `redirect_uris`, "
        "флаги `is_trusted` / `is_active` и scope."
    ),
    response_description="Обновлённые метаданные клиента.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
        404: {"description": "Приложение не найдено."},
    },
)
async def update_client(
    client_pk: uuid.UUID,
    payload: ClientUpdateRequest,
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ClientResponse:
    client = await ClientService(db).update_client(client_pk, payload)
    return ClientResponse.model_validate(client)


@router.post(
    "/{client_pk}/rotate-secret",
    response_model=ClientCreatedResponse,
    summary="Перевыпустить client_secret",
    description=(
        "Генерирует новый `client_secret` для конфиденциального приложения и сразу делает старый "
        "недействительным. Новый секрет возвращается один раз."
    ),
    response_description="Клиент с новым однократным `client_secret`.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
        404: {"description": "Приложение не найдено."},
        409: {"description": "У публичного клиента (SPA/PKCE) нет `client_secret`."},
    },
)
async def rotate_client_secret(
    client_pk: uuid.UUID,
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> ClientCreatedResponse:
    client, plaintext_secret = await ClientService(db).rotate_secret(client_pk)
    data = ClientResponse.model_validate(client).model_dump()
    return ClientCreatedResponse(**data, client_secret=plaintext_secret)


@router.delete(
    "/{client_pk}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Удалить OAuth-клиент",
    description=(
        "Удаляет приложение и каскадно аннулирует связанные с ним коды авторизации, "
        "refresh-токены и согласия."
    ),
    response_description="Приложение удалено.",
    responses={
        401: {"description": "Требуется вход в аккаунт."},
        403: {"description": "Доступ разрешён только администратору."},
        404: {"description": "Приложение не найдено."},
    },
)
async def delete_client(
    client_pk: uuid.UUID,
    _: AuthenticatedSession = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    await ClientService(db).delete_client(client_pk)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
