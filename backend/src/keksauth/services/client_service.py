"""OAuth 2.0 client registration and management service."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.models import OAuthClient
from keksauth.repositories import ClientRepository, OAuthArtifactRepository
from keksauth.schemas import ClientCreateRequest, ClientUpdateRequest
from keksauth.security import generate_opaque_token, hash_opaque_token
from keksauth.services.exceptions import ConflictError, NotFoundError

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify_client_id(name: str) -> str:
    base = _SLUG_RE.sub("-", name.strip().lower()).strip("-")[:32] or "app"
    suffix = generate_opaque_token(6).lower().replace("_", "").replace("-", "")[:8]
    return f"{base}-{suffix}"


class ClientService:
    def __init__(self, session: AsyncSession) -> None:
        self._db = session
        self._clients = ClientRepository(session)
        self._artifacts = OAuthArtifactRepository(session)

    async def list_clients(self) -> list[OAuthClient]:
        return await self._clients.list_all()

    async def get_client_by_pk(self, pk: uuid.UUID) -> OAuthClient:
        client = await self._clients.get_by_id(pk)
        if client is None:
            raise NotFoundError("Приложение не найдено")
        return client

    async def get_active_by_client_id(self, client_id: str) -> OAuthClient:
        client = await self._clients.get_by_client_id(client_id)
        if client is None or not client.is_active:
            raise NotFoundError("Приложение не найдено или отключено")
        return client

    async def create_client(
        self,
        payload: ClientCreateRequest,
        *,
        created_by_id: uuid.UUID | None,
    ) -> tuple[OAuthClient, str | None]:
        client_id = (payload.client_id or "").strip() or _slugify_client_id(payload.name)
        if await self._clients.get_by_client_id(client_id) is not None:
            raise ConflictError("Приложение с таким client_id уже существует")

        plaintext_secret: str | None = None
        secret_hash: str | None = None
        if payload.is_confidential:
            plaintext_secret = generate_opaque_token(32)
            secret_hash = hash_opaque_token(plaintext_secret)

        client = OAuthClient(
            client_id=client_id,
            client_secret_hash=secret_hash,
            name=payload.name.strip(),
            description=payload.description.strip(),
            redirect_uris=payload.redirect_uris,
            allowed_scopes=" ".join(sorted(set(payload.allowed_scopes.split()) | {"openid"})),
            is_confidential=payload.is_confidential,
            is_trusted=payload.is_trusted,
            is_active=True,
            created_by_id=created_by_id,
        )
        try:
            await self._clients.create(client)
            await self._db.commit()
        except IntegrityError as exc:
            await self._db.rollback()
            raise ConflictError("Приложение с таким client_id уже существует") from exc
        await self._db.refresh(client)
        return client, plaintext_secret

    async def update_client(
        self,
        pk: uuid.UUID,
        payload: ClientUpdateRequest,
    ) -> OAuthClient:
        client = await self.get_client_by_pk(pk)
        old_scopes = set(client.allowed_scopes.split())
        old_confidential = client.is_confidential
        old_active = client.is_active

        if payload.name is not None:
            client.name = payload.name.strip()
        if payload.description is not None:
            client.description = payload.description.strip()
        if payload.redirect_uris is not None:
            client.redirect_uris = payload.redirect_uris
        if payload.allowed_scopes is not None:
            client.allowed_scopes = " ".join(
                sorted(set(payload.allowed_scopes.split()) | {"openid"})
            )
        if payload.is_confidential is not None:
            client.is_confidential = payload.is_confidential
            if not payload.is_confidential:
                client.client_secret_hash = None
        if payload.is_trusted is not None:
            client.is_trusted = payload.is_trusted
        if payload.is_active is not None:
            client.is_active = payload.is_active

        scopes_narrowed = payload.allowed_scopes is not None and not old_scopes.issubset(
            set(client.allowed_scopes.split())
        )
        deactivated = old_active and not client.is_active
        confidentiality_changed = old_confidential != client.is_confidential
        if deactivated or confidentiality_changed or scopes_narrowed:
            await self._artifacts.revoke_all_refresh_tokens_for_client(client.client_id)
            await self._artifacts.revoke_unused_codes_for_client(client.client_id)

        client.updated_at = datetime.now(UTC)
        await self._db.commit()
        await self._db.refresh(client)
        return client

    async def rotate_secret(self, pk: uuid.UUID) -> tuple[OAuthClient, str]:
        client = await self.get_client_by_pk(pk)
        if not client.is_confidential:
            raise ConflictError("У публичного клиента (SPA/PKCE) нет client_secret")
        plaintext_secret = generate_opaque_token(32)
        client.client_secret_hash = hash_opaque_token(plaintext_secret)
        client.updated_at = datetime.now(UTC)
        await self._db.commit()
        await self._db.refresh(client)
        return client, plaintext_secret

    async def delete_client(self, pk: uuid.UUID) -> None:
        client = await self.get_client_by_pk(pk)
        await self._clients.delete(client)
        await self._db.commit()


__all__ = ["ClientService"]
