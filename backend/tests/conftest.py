"""Shared pytest fixtures running against PostgreSQL."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from keksauth.config import Settings, get_settings
from keksauth.database import Base
from keksauth.main import create_app
from keksauth.security import Ed25519KeyManager
from keksauth.services import seed_initial_data


@pytest.fixture(scope="session")
def test_settings() -> Settings:
    base = get_settings()
    db_url = os.getenv("TEST_DATABASE_URL", base.database_url)
    return Settings(
        database_url=db_url,
        issuer_url="http://testserver",
        cookie_secure=False,
        cookie_samesite="lax",
        bootstrap_admin_login="admin",
        bootstrap_admin_password="admin",
        bootstrap_admin_email="admin@admin.com",
        seed_demo_client=True,
        demo_client_id="keksauth-demo",
        demo_client_secret="keksauth-demo-secret",
        demo_client_name="Demo Site",
        demo_redirect_uris=["http://localhost:9000/callback"],
        serve_frontend_dist=False,
    )


@pytest.fixture(scope="session")
def signing_keys() -> Ed25519KeyManager:
    return Ed25519KeyManager.ephemeral()


@pytest.fixture
async def app_instance(test_settings: Settings, signing_keys: Ed25519KeyManager):
    app = create_app(test_settings, key_manager=signing_keys)
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(
            text(
                "TRUNCATE TABLE user_consents, refresh_tokens, authorization_codes, "
                "sso_sessions, oauth_clients, users RESTART IDENTITY CASCADE"
            )
        )
    async with app.state.session_factory() as session:
        await seed_initial_data(session, test_settings)

    yield app
    await app.state.engine.dispose()


@pytest.fixture
async def client(app_instance) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app_instance)
    async with AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"Origin": "http://testserver"},
    ) as http_client:
        yield http_client
