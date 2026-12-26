"""Authentication, SSO session, profile, and admin user management service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.config import Settings
from keksauth.models import SSOSession, User
from keksauth.repositories import (
    ClientRepository,
    OAuthArtifactRepository,
    SessionRepository,
    UserRepository,
)
from keksauth.schemas import AdminUserUpdateRequest, ConnectedAppResponse, RegisterRequest
from keksauth.security import (
    generate_opaque_token,
    hash_opaque_token,
    hash_password,
    verify_password,
)
from keksauth.services.exceptions import ConflictError, NotFoundError, UnauthorizedError

# Precomputed Argon2id hash used to equalize login response time when a user does not exist.
_DUMMY_PASSWORD_HASH = hash_password("keksauth-timing-equalization-dummy")


class AuthService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._db = session
        self._settings = settings
        self._users = UserRepository(session)
        self._sessions = SessionRepository(session)
        self._clients = ClientRepository(session)
        self._artifacts = OAuthArtifactRepository(session)

    async def register(
        self,
        payload: RegisterRequest,
        *,
        user_agent: str | None = None,
        ip_address: str | None = None,
        previous_token: str | None = None,
    ) -> tuple[User, str, SSOSession]:
        existing = await self._users.get_by_login(payload.login)
        if existing is not None:
            raise ConflictError("Пользователь с таким логином уже существует")

        if previous_token:
            await self._sessions.delete_by_hash(hash_opaque_token(previous_token))

        try:
            user = await self._users.create(
                login=payload.login,
                email=payload.email,
                password_hash=hash_password(payload.password),
                is_admin=False,
                is_active=True,
            )
            raw_token, sso_session = await self._create_session(
                user_id=user.id, user_agent=user_agent, ip_address=ip_address
            )
            await self._db.commit()
        except IntegrityError as exc:
            await self._db.rollback()
            raise ConflictError("Пользователь с таким логином уже существует") from exc
        await self._db.refresh(user)
        return user, raw_token, sso_session

    async def login(
        self,
        *,
        login: str,
        password: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
        previous_token: str | None = None,
    ) -> tuple[User, str, SSOSession]:
        user = await self._users.get_by_login(login)
        if user is None:
            verify_password(password, _DUMMY_PASSWORD_HASH)
            raise UnauthorizedError("Неверный логин или пароль")
        if not verify_password(password, user.password_hash):
            raise UnauthorizedError("Неверный логин или пароль")
        if not user.is_active:
            raise UnauthorizedError("Аккаунт заблокирован")

        if previous_token:
            await self._sessions.delete_by_hash(hash_opaque_token(previous_token))

        raw_token, sso_session = await self._create_session(
            user_id=user.id, user_agent=user_agent, ip_address=ip_address
        )
        await self._db.commit()
        return user, raw_token, sso_session

    async def _create_session(
        self,
        *,
        user_id: uuid.UUID,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[str, SSOSession]:
        raw_token = generate_opaque_token(32)
        expires_at = datetime.now(UTC) + timedelta(days=self._settings.sso_session_ttl_days)
        sso_session = await self._sessions.create(
            user_id=user_id,
            token_hash=hash_opaque_token(raw_token),
            user_agent=(user_agent or "")[:500] or None,
            ip_address=ip_address,
            expires_at=expires_at,
        )
        return raw_token, sso_session

    async def resolve_sso_session(self, raw_token: str | None) -> tuple[User, SSOSession] | None:
        if not raw_token:
            return None
        sso_session = await self._sessions.get_active_by_hash(hash_opaque_token(raw_token))
        if sso_session is None:
            return None
        user = await self._users.get_by_id(sso_session.user_id)
        if user is None or not user.is_active:
            return None
        sso_session.last_used_at = datetime.now(UTC)
        await self._db.commit()
        return user, sso_session

    async def logout(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        await self._sessions.delete_by_hash(hash_opaque_token(raw_token))
        await self._db.commit()

    async def list_sessions(self, user_id: uuid.UUID) -> list[SSOSession]:
        return await self._sessions.list_active_for_user(user_id)

    async def revoke_session(self, user_id: uuid.UUID, session_id: uuid.UUID) -> None:
        deleted = await self._sessions.delete_for_user_by_id(user_id, session_id)
        if not deleted:
            raise NotFoundError("Сессия не найдена")
        await self._db.commit()

    async def update_email(self, user: User, email: str) -> User:
        user.email = str(email).strip()
        user.updated_at = datetime.now(UTC)
        await self._db.commit()
        await self._db.refresh(user)
        return user

    async def change_password(
        self,
        user: User,
        *,
        current_password: str,
        new_password: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[str, SSOSession]:
        if not verify_password(current_password, user.password_hash):
            raise UnauthorizedError("Текущий пароль указан неверно")
        user.password_hash = hash_password(new_password)
        user.updated_at = datetime.now(UTC)
        await self._sessions.delete_all_for_user(user.id)
        await self._artifacts.revoke_all_refresh_tokens_for_user(user.id)
        await self._artifacts.revoke_unused_codes_for_user(user.id)
        raw_token, sso_session = await self._create_session(
            user_id=user.id,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        await self._db.commit()
        return raw_token, sso_session

    async def list_connected_apps(self, user_id: uuid.UUID) -> list[ConnectedAppResponse]:
        consents = await self._artifacts.list_consents_for_user(user_id)
        active_tokens = await self._artifacts.list_active_refresh_tokens_for_user(user_id)

        entries: dict[str, dict] = {}
        for consent in consents:
            entries[consent.client_id] = {
                "scopes": set(consent.scope.split()),
                "active_refresh_tokens": 0,
                "connected_at": consent.updated_at,
            }

        for token in active_tokens:
            entry = entries.setdefault(
                token.client_id,
                {
                    "scopes": set(),
                    "active_refresh_tokens": 0,
                    "connected_at": token.created_at,
                },
            )
            entry["scopes"].update(token.scope.split())
            entry["active_refresh_tokens"] += 1
            if token.created_at > entry["connected_at"]:
                entry["connected_at"] = token.created_at

        if not entries:
            return []

        all_clients = {c.client_id: c for c in await self._clients.list_all()}
        result: list[ConnectedAppResponse] = []
        for client_id, meta in entries.items():
            client = all_clients.get(client_id)
            if client is None:
                continue
            result.append(
                ConnectedAppResponse(
                    client_id=client.client_id,
                    name=client.name,
                    description=client.description,
                    scopes=sorted(meta["scopes"]),
                    active_refresh_tokens=meta["active_refresh_tokens"],
                    connected_at=meta["connected_at"],
                )
            )
        result.sort(key=lambda item: item.connected_at, reverse=True)
        return result

    async def revoke_connected_app(self, user_id: uuid.UUID, client_id: str) -> None:
        deleted_consent = await self._artifacts.delete_consent(user_id, client_id)
        revoked_count = await self._artifacts.revoke_all_refresh_tokens_for_user(
            user_id, client_id=client_id
        )
        revoked_codes = await self._artifacts.revoke_unused_codes_for_user(
            user_id, client_id=client_id
        )
        if not deleted_consent and revoked_count == 0 and revoked_codes == 0:
            raise NotFoundError("Подключённое приложение не найдено")
        await self._db.commit()

    async def list_users_admin(self) -> list[User]:
        return await self._users.list_all()

    async def update_user_admin(
        self,
        target_user_id: uuid.UUID,
        payload: AdminUserUpdateRequest,
        *,
        actor_id: uuid.UUID,
    ) -> User:
        user = await self._users.get_by_id(target_user_id)
        if user is None:
            raise NotFoundError("Пользователь не найден")

        if payload.is_active is not None:
            if user.id == actor_id and not payload.is_active:
                raise ConflictError("Нельзя заблокировать собственный аккаунт")
            user.is_active = payload.is_active
            if not payload.is_active:
                await self._sessions.delete_all_for_user(user.id)
                await self._artifacts.revoke_all_refresh_tokens_for_user(user.id)
                await self._artifacts.revoke_unused_codes_for_user(user.id)

        if payload.is_admin is not None:
            if user.id == actor_id and not payload.is_admin:
                raise ConflictError("Нельзя снять права администратора с самого себя")
            user.is_admin = payload.is_admin

        user.updated_at = datetime.now(UTC)
        await self._db.commit()
        await self._db.refresh(user)
        return user


__all__ = ["AuthService"]
