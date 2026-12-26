"""Idempotent startup seed for bootstrap admin account and optional demo client."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.config import Settings
from keksauth.models import OAuthClient
from keksauth.repositories import ClientRepository, UserRepository
from keksauth.security import hash_opaque_token, hash_password


async def seed_initial_data(session: AsyncSession, settings: Settings) -> None:
    """Create configured bootstrap admin user and optional demo client if missing."""
    users = UserRepository(session)
    clients = ClientRepository(session)
    changed = False

    admin_user = None
    if (
        settings.bootstrap_admin_login
        and settings.bootstrap_admin_password
        and settings.bootstrap_admin_email
    ):
        existing_admin = await users.get_by_login(settings.bootstrap_admin_login)
        if existing_admin is None:
            admin_user = await users.create(
                login=settings.bootstrap_admin_login.strip(),
                email=settings.bootstrap_admin_email.strip(),
                password_hash=hash_password(settings.bootstrap_admin_password),
                is_admin=True,
                is_active=True,
            )
            changed = True
        else:
            admin_user = existing_admin

    if settings.seed_demo_client:
        if not settings.demo_client_secret:
            raise ValueError("DEMO_CLIENT_SECRET must be set when SEED_DEMO_CLIENT=true")
        existing_demo = await clients.get_by_client_id(settings.demo_client_id)
        if existing_demo is None:
            await clients.create(
                OAuthClient(
                    client_id=settings.demo_client_id,
                    client_secret_hash=hash_opaque_token(settings.demo_client_secret),
                    name=settings.demo_client_name,
                    description="Тестовый сайт для проверки редиректа OAuth 2.0 + OIDC + PKCE",
                    redirect_uris=list(settings.demo_redirect_uris),
                    allowed_scopes="openid profile email offline_access",
                    is_confidential=True,
                    is_trusted=False,
                    is_active=True,
                    created_by_id=admin_user.id if admin_user is not None else None,
                )
            )
            changed = True

    if changed:
        await session.commit()


__all__ = ["seed_initial_data"]
