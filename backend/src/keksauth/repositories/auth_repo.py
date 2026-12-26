"""Data access layer for users, clients, SSO sessions, codes, refresh tokens, and consents."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.models import (
    AuthorizationCode,
    OAuthClient,
    RefreshToken,
    SSOSession,
    User,
    UserConsent,
)


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        result = await self._session.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def get_by_login(self, login: str) -> User | None:
        result = await self._session.execute(
            select(User).where(User.login_lower == login.strip().lower())
        )
        return result.scalar_one_or_none()

    async def list_all(self) -> list[User]:
        result = await self._session.execute(select(User).order_by(User.created_at.desc()))
        return list(result.scalars().all())

    async def create(
        self,
        *,
        login: str,
        email: str,
        password_hash: str,
        is_admin: bool = False,
        is_active: bool = True,
    ) -> User:
        user = User(
            login=login,
            login_lower=login.lower(),
            email=email,
            password_hash=password_hash,
            is_admin=is_admin,
            is_active=is_active,
        )
        self._session.add(user)
        await self._session.flush()
        return user


class ClientRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, pk: uuid.UUID) -> OAuthClient | None:
        result = await self._session.execute(select(OAuthClient).where(OAuthClient.id == pk))
        return result.scalar_one_or_none()

    async def get_by_client_id(self, client_id: str) -> OAuthClient | None:
        result = await self._session.execute(
            select(OAuthClient).where(OAuthClient.client_id == client_id)
        )
        return result.scalar_one_or_none()

    async def list_all(self) -> list[OAuthClient]:
        result = await self._session.execute(
            select(OAuthClient).order_by(OAuthClient.created_at.desc())
        )
        return list(result.scalars().all())

    async def create(self, client: OAuthClient) -> OAuthClient:
        self._session.add(client)
        await self._session.flush()
        return client

    async def delete(self, client: OAuthClient) -> None:
        await self._session.delete(client)
        await self._session.flush()


class SessionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        token_hash: str,
        user_agent: str | None,
        ip_address: str | None,
        expires_at: datetime,
    ) -> SSOSession:
        now = datetime.now(UTC)
        sso_session = SSOSession(
            user_id=user_id,
            token_hash=token_hash,
            user_agent=user_agent,
            ip_address=ip_address,
            created_at=now,
            last_used_at=now,
            expires_at=expires_at,
        )
        self._session.add(sso_session)
        await self._session.flush()
        return sso_session

    async def get_active_by_hash(self, token_hash: str) -> SSOSession | None:
        now = datetime.now(UTC)
        result = await self._session.execute(
            select(SSOSession).where(
                SSOSession.token_hash == token_hash,
                SSOSession.expires_at > now,
            )
        )
        return result.scalar_one_or_none()

    async def list_active_for_user(self, user_id: uuid.UUID) -> list[SSOSession]:
        now = datetime.now(UTC)
        result = await self._session.execute(
            select(SSOSession)
            .where(SSOSession.user_id == user_id, SSOSession.expires_at > now)
            .order_by(SSOSession.last_used_at.desc())
        )
        return list(result.scalars().all())

    async def delete_by_hash(self, token_hash: str) -> None:
        await self._session.execute(delete(SSOSession).where(SSOSession.token_hash == token_hash))
        await self._session.flush()

    async def delete_for_user_by_id(self, user_id: uuid.UUID, session_id: uuid.UUID) -> bool:
        result = await self._session.execute(
            delete(SSOSession).where(
                SSOSession.id == session_id,
                SSOSession.user_id == user_id,
            )
        )
        await self._session.flush()
        return (result.rowcount or 0) > 0

    async def delete_all_for_user(
        self, user_id: uuid.UUID, *, except_session_id: uuid.UUID | None = None
    ) -> None:
        stmt = delete(SSOSession).where(SSOSession.user_id == user_id)
        if except_session_id is not None:
            stmt = stmt.where(SSOSession.id != except_session_id)
        await self._session.execute(stmt)
        await self._session.flush()


class OAuthArtifactRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_code(self, code: AuthorizationCode) -> AuthorizationCode:
        self._session.add(code)
        await self._session.flush()
        return code

    async def consume_code(self, code_hash: str) -> AuthorizationCode | None:
        """Atomically mark an unused authorization code as used and return it."""
        now = datetime.now(UTC)
        result = await self._session.execute(
            update(AuthorizationCode)
            .where(AuthorizationCode.code_hash == code_hash, AuthorizationCode.used_at.is_(None))
            .values(used_at=now)
            .returning(AuthorizationCode)
        )
        return result.scalar_one_or_none()

    async def get_code_by_hash(self, code_hash: str) -> AuthorizationCode | None:
        result = await self._session.execute(
            select(AuthorizationCode).where(AuthorizationCode.code_hash == code_hash)
        )
        return result.scalar_one_or_none()

    async def create_refresh_token(self, token: RefreshToken) -> RefreshToken:
        self._session.add(token)
        await self._session.flush()
        return token

    async def get_refresh_token_by_hash(self, token_hash: str) -> RefreshToken | None:
        result = await self._session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    async def consume_refresh_token(
        self, token_hash: str, client_id: str
    ) -> RefreshToken | None:
        """Atomically revoke an active refresh token to prevent concurrent rotation replay."""
        now = datetime.now(UTC)
        result = await self._session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.client_id == client_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
            .returning(RefreshToken)
        )
        return result.scalar_one_or_none()

    async def revoke_refresh_family(self, family_id: uuid.UUID) -> None:
        now = datetime.now(UTC)
        await self._session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await self._session.flush()

    async def revoke_all_refresh_tokens_for_user(
        self, user_id: uuid.UUID, *, client_id: str | None = None
    ) -> int:
        now = datetime.now(UTC)
        stmt = update(RefreshToken).where(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None),
        )
        if client_id is not None:
            stmt = stmt.where(RefreshToken.client_id == client_id)
        result = await self._session.execute(stmt.values(revoked_at=now))
        await self._session.flush()
        return result.rowcount or 0

    async def revoke_all_refresh_tokens_for_client(self, client_id: str) -> int:
        now = datetime.now(UTC)
        result = await self._session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.client_id == client_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await self._session.flush()
        return result.rowcount or 0

    async def revoke_unused_codes_for_user(
        self, user_id: uuid.UUID, *, client_id: str | None = None
    ) -> int:
        now = datetime.now(UTC)
        stmt = update(AuthorizationCode).where(
            AuthorizationCode.user_id == user_id,
            AuthorizationCode.used_at.is_(None),
        )
        if client_id is not None:
            stmt = stmt.where(AuthorizationCode.client_id == client_id)
        result = await self._session.execute(stmt.values(used_at=now))
        await self._session.flush()
        return result.rowcount or 0

    async def revoke_unused_codes_for_client(self, client_id: str) -> int:
        now = datetime.now(UTC)
        result = await self._session.execute(
            update(AuthorizationCode)
            .where(
                AuthorizationCode.client_id == client_id,
                AuthorizationCode.used_at.is_(None),
            )
            .values(used_at=now)
        )
        await self._session.flush()
        return result.rowcount or 0

    async def list_active_refresh_tokens_for_user(self, user_id: uuid.UUID) -> list[RefreshToken]:
        now = datetime.now(UTC)
        result = await self._session.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
        )
        return list(result.scalars().all())

    async def list_consents_for_user(self, user_id: uuid.UUID) -> list[UserConsent]:
        result = await self._session.execute(
            select(UserConsent)
            .where(UserConsent.user_id == user_id)
            .order_by(UserConsent.updated_at.desc())
        )
        return list(result.scalars().all())

    async def delete_consent(self, user_id: uuid.UUID, client_id: str) -> bool:
        result = await self._session.execute(
            delete(UserConsent).where(
                UserConsent.user_id == user_id,
                UserConsent.client_id == client_id,
            )
        )
        await self._session.flush()
        return (result.rowcount or 0) > 0

    async def get_consent(self, user_id: uuid.UUID, client_id: str) -> UserConsent | None:
        result = await self._session.execute(
            select(UserConsent).where(
                UserConsent.user_id == user_id,
                UserConsent.client_id == client_id,
            )
        )
        return result.scalar_one_or_none()

    async def upsert_consent(self, user_id: uuid.UUID, client_id: str, scope: str) -> UserConsent:
        existing = await self.get_consent(user_id, client_id)
        now = datetime.now(UTC)
        if existing is not None:
            merged = " ".join(sorted(set(existing.scope.split()) | set(scope.split())))
            existing.scope = merged
            existing.updated_at = now
            await self._session.flush()
            return existing

        consent = UserConsent(
            user_id=user_id,
            client_id=client_id,
            scope=" ".join(sorted(set(scope.split()))),
            created_at=now,
            updated_at=now,
        )
        self._session.add(consent)
        await self._session.flush()
        return consent


__all__ = [
    "ClientRepository",
    "OAuthArtifactRepository",
    "SessionRepository",
    "UserRepository",
]
