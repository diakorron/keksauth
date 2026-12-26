"""OAuth 2.0 & OpenID Connect (Authorization Code + PKCE) core protocol service."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

from sqlalchemy.ext.asyncio import AsyncSession

from keksauth.config import Settings
from keksauth.models import AuthorizationCode, OAuthClient, RefreshToken, User
from keksauth.repositories import (
    ClientRepository,
    OAuthArtifactRepository,
    UserRepository,
)
from keksauth.schemas import TokenResponse
from keksauth.security import (
    Ed25519KeyManager,
    generate_opaque_token,
    hash_opaque_token,
    issue_access_token,
    issue_id_token,
    verify_opaque_token,
    verify_pkce_s256,
)
from keksauth.services.exceptions import OAuthError

# RFC 7636 S256 code_challenge is base64url(SHA-256) without padding (always 43 chars).
_PKCE_CHALLENGE_S256_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")


def append_query_params(url: str, params: dict[str, str | None]) -> str:
    """Safely append query parameters to an exact redirect URI."""
    parsed = urlparse(url)
    filtered = {k: v for k, v in params.items() if v is not None}
    extra = urlencode(filtered)
    query = f"{parsed.query}&{extra}" if parsed.query and extra else (parsed.query or extra)
    return urlunparse(parsed._replace(query=query))


@dataclass(frozen=True)
class ValidatedAuthorizeRequest:
    client: OAuthClient
    redirect_uri: str
    scope: str
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None


class OAuthService:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        key_manager: Ed25519KeyManager,
    ) -> None:
        self._db = session
        self._settings = settings
        self._keys = key_manager
        self._clients = ClientRepository(session)
        self._users = UserRepository(session)
        self._artifacts = OAuthArtifactRepository(session)

    def build_discovery_metadata(self, issuer: str | None = None) -> dict[str, Any]:
        iss = (issuer or self._settings.normalized_issuer).rstrip("/")
        return {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/oauth/authorize",
            "token_endpoint": f"{iss}/oauth/token",
            "userinfo_endpoint": f"{iss}/oauth/userinfo",
            "revocation_endpoint": f"{iss}/oauth/revoke",
            "jwks_uri": f"{iss}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "preferred_username",
                "name",
                "email",
                "email_verified",
                "is_admin",
            ],
        }

    async def validate_authorize_request(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        scope: str | None,
        state: str | None,
        nonce: str | None,
        code_challenge: str | None,
        code_challenge_method: str | None,
    ) -> ValidatedAuthorizeRequest:
        if len(client_id) > 80:
            raise OAuthError("invalid_client", "Недействительный client_id")
        if len(redirect_uri) > 2048:
            raise OAuthError("invalid_request", "Слишком длинный параметр redirect_uri")
        if scope and len(scope) > 255:
            raise OAuthError("invalid_scope", "Слишком длинный параметр scope")

        client = await self._clients.get_by_client_id(client_id)
        if client is None or not client.is_active:
            raise OAuthError("invalid_client", "Неизвестное или отключённое приложение")

        # Strict exact-match allowlist prevents Open Redirect & code theft.
        if redirect_uri not in client.redirect_uris:
            raise OAuthError("invalid_request", "Недопустимый redirect_uri для этого приложения")

        if response_type != "code":
            raise OAuthError(
                "unsupported_response_type",
                "Поддерживается только response_type=code",
            )

        if code_challenge_method and code_challenge_method != "S256":
            raise OAuthError(
                "invalid_request",
                "Поддерживается только code_challenge_method=S256",
            )
        if code_challenge_method and not code_challenge:
            raise OAuthError(
                "invalid_request",
                "Параметр code_challenge_method передан без code_challenge",
            )
        if code_challenge:
            if not _PKCE_CHALLENGE_S256_RE.match(code_challenge):
                raise OAuthError(
                    "invalid_request",
                    "Некорректный формат code_challenge (ожидается S256 base64url, 43 символа)",
                )
            if not code_challenge_method:
                code_challenge_method = "S256"
        if not client.is_confidential and not code_challenge:
            raise OAuthError(
                "invalid_request",
                "Для публичного клиента (SPA/PKCE) обязателен параметр code_challenge (S256)",
            )

        if state and len(state) > 512:
            raise OAuthError("invalid_request", "Слишком длинный параметр state")
        if nonce and len(nonce) > 512:
            raise OAuthError("invalid_request", "Слишком длинный параметр nonce")

        requested_scopes = ((scope or "").strip() or "openid profile email").split()
        allowed = set(client.allowed_scopes.split())
        invalid_scopes = [s for s in requested_scopes if s not in allowed]
        if invalid_scopes:
            raise OAuthError(
                "invalid_scope",
                f"Недопустимые scope для приложения: {' '.join(invalid_scopes)}",
            )
        normalized_scope = " ".join(dict.fromkeys(requested_scopes))

        return ValidatedAuthorizeRequest(
            client=client,
            redirect_uri=redirect_uri,
            scope=normalized_scope,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )

    async def needs_consent(self, user_id: uuid.UUID, req: ValidatedAuthorizeRequest) -> bool:
        if req.client.is_trusted:
            return False
        existing = await self._artifacts.get_consent(user_id, req.client.client_id)
        if existing is None:
            return True
        granted = set(existing.scope.split())
        return not set(req.scope.split()).issubset(granted)

    async def record_consent(self, user_id: uuid.UUID, client_id: str, scope: str) -> None:
        await self._artifacts.upsert_consent(user_id, client_id, scope)
        await self._db.commit()

    async def issue_authorization_code(
        self,
        *,
        user: User,
        req: ValidatedAuthorizeRequest,
        auth_time: datetime,
    ) -> str:
        raw_code = generate_opaque_token(32)
        now = datetime.now(UTC)
        code = AuthorizationCode(
            code_hash=hash_opaque_token(raw_code),
            client_id=req.client.client_id,
            user_id=user.id,
            redirect_uri=req.redirect_uri,
            scope=req.scope,
            code_challenge=req.code_challenge,
            code_challenge_method=req.code_challenge_method,
            nonce=req.nonce,
            auth_time=auth_time,
            expires_at=now + timedelta(seconds=self._settings.auth_code_ttl_seconds),
            created_at=now,
        )
        await self._artifacts.create_code(code)
        await self._db.commit()
        return raw_code

    async def _authenticate_client(
        self,
        client_id: str | None,
        client_secret: str | None,
    ) -> OAuthClient:
        if not client_id:
            raise OAuthError("invalid_client", "Неверные учётные данные клиента", status_code=401)
        client = await self._clients.get_by_client_id(client_id)
        if client is None or not client.is_active:
            raise OAuthError("invalid_client", "Неверные учётные данные клиента", status_code=401)

        if client.is_confidential:
            if not client_secret or not client.client_secret_hash:
                raise OAuthError(
                    "invalid_client", "Неверные учётные данные клиента", status_code=401
                )
            if not verify_opaque_token(client_secret, client.client_secret_hash):
                raise OAuthError(
                    "invalid_client", "Неверные учётные данные клиента", status_code=401
                )
        return client

    async def _issue_tokens_for_user(
        self,
        *,
        user: User,
        client: OAuthClient,
        scope: str,
        auth_time: datetime,
        nonce: str | None = None,
        family_id: uuid.UUID | None = None,
    ) -> tuple[TokenResponse, RefreshToken | None]:
        issuer = self._settings.normalized_issuer
        access_token, expires_in = issue_access_token(
            key_manager=self._keys,
            issuer=issuer,
            subject=str(user.id),
            client_id=client.client_id,
            scope=scope,
            ttl_minutes=self._settings.access_token_ttl_minutes,
            login=user.login,
            email=user.email,
            is_admin=user.is_admin,
        )

        scopes = set(scope.split())
        id_token: str | None = None
        if "openid" in scopes:
            id_token = issue_id_token(
                key_manager=self._keys,
                issuer=issuer,
                subject=str(user.id),
                client_id=client.client_id,
                scope=scope,
                ttl_minutes=self._settings.id_token_ttl_minutes,
                auth_time=auth_time,
                login=user.login,
                email=user.email,
                is_admin=user.is_admin,
                nonce=nonce,
            )

        raw_refresh: str | None = None
        refresh_entity: RefreshToken | None = None
        if "offline_access" in scopes:
            raw_refresh = generate_opaque_token(32)
            now = datetime.now(UTC)
            refresh_entity = RefreshToken(
                token_hash=hash_opaque_token(raw_refresh),
                client_id=client.client_id,
                user_id=user.id,
                scope=scope,
                auth_time=auth_time,
                family_id=family_id or uuid.uuid4(),
                expires_at=now + timedelta(days=self._settings.refresh_token_ttl_days),
                created_at=now,
            )
            await self._artifacts.create_refresh_token(refresh_entity)

        return (
            TokenResponse(
                access_token=access_token,
                token_type="Bearer",
                expires_in=expires_in,
                scope=scope,
                id_token=id_token,
                refresh_token=raw_refresh,
            ),
            refresh_entity,
        )

    async def exchange_authorization_code(
        self,
        *,
        code: str | None,
        redirect_uri: str | None,
        client_id: str | None,
        client_secret: str | None,
        code_verifier: str | None,
    ) -> TokenResponse:
        client = await self._authenticate_client(client_id, client_secret)
        if not code:
            raise OAuthError("invalid_request", "Не передан authorization code")
        if not redirect_uri:
            raise OAuthError("invalid_request", "Не передан redirect_uri")

        code_hash = hash_opaque_token(code)
        auth_code = await self._artifacts.consume_code(code_hash)
        if auth_code is None:
            # Either unknown code or already used (atomic check blocks race replay).
            existing = await self._artifacts.get_code_by_hash(code_hash)
            if existing is not None:
                raise OAuthError("invalid_grant", "Authorization code уже был использован")
            raise OAuthError("invalid_grant", "Недействительный authorization code")

        # Commit consumption immediately so subsequent invalid checks never resurrect the code.
        await self._db.commit()

        if auth_code.client_id != client.client_id:
            raise OAuthError("invalid_grant", "Code выдан для другого приложения")
        if auth_code.redirect_uri != redirect_uri:
            raise OAuthError("invalid_grant", "Несовпадение redirect_uri")
        if auth_code.expires_at <= datetime.now(UTC):
            raise OAuthError("invalid_grant", "Срок действия authorization code истёк")

        if auth_code.code_challenge:
            if not code_verifier or not verify_pkce_s256(code_verifier, auth_code.code_challenge):
                raise OAuthError("invalid_grant", "Ошибка проверки PKCE (code_verifier)")
        elif code_verifier:
            # RFC 9700 Section 2.1.1: reject unexpected code_verifier on non-PKCE auth code.
            raise OAuthError(
                "invalid_grant",
                "Передан code_verifier для authorization code без code_challenge",
            )
        elif not client.is_confidential:
            raise OAuthError("invalid_grant", "Для публичного клиента обязателен PKCE")

        currently_allowed = set(client.allowed_scopes.split())
        if not set(auth_code.scope.split()).issubset(currently_allowed):
            raise OAuthError("invalid_scope", "Часть запрошенных scope больше не разрешена")

        user = await self._users.get_by_id(auth_code.user_id)
        if user is None or not user.is_active:
            raise OAuthError("invalid_grant", "Пользователь не найден или заблокирован")

        response, _ = await self._issue_tokens_for_user(
            user=user,
            client=client,
            scope=auth_code.scope,
            auth_time=auth_code.auth_time,
            nonce=auth_code.nonce,
        )
        await self._db.commit()
        return response

    async def exchange_refresh_token(
        self,
        *,
        refresh_token: str | None,
        client_id: str | None,
        client_secret: str | None,
        scope: str | None,
    ) -> TokenResponse:
        client = await self._authenticate_client(client_id, client_secret)
        if not refresh_token:
            raise OAuthError("invalid_request", "Не передан refresh_token")

        token_hash = hash_opaque_token(refresh_token)
        stored = await self._artifacts.consume_refresh_token(token_hash, client.client_id)
        if stored is None:
            existing = await self._artifacts.get_refresh_token_by_hash(token_hash)
            if existing is None or existing.client_id != client.client_id:
                raise OAuthError("invalid_grant", "Недействительный refresh_token")
            # Replay detected (already revoked or concurrent double-spend): revoke whole family.
            await self._artifacts.revoke_refresh_family(existing.family_id)
            await self._db.commit()
            raise OAuthError(
                "invalid_grant",
                "Refresh token уже отозван — вся цепочка сессий аннулирована",
            )

        now = datetime.now(UTC)
        if stored.expires_at <= now:
            await self._db.commit()
            raise OAuthError("invalid_grant", "Срок действия refresh_token истёк")

        currently_allowed = set(client.allowed_scopes.split())
        if "offline_access" not in currently_allowed:
            await self._db.commit()
            raise OAuthError("invalid_scope", "Для приложения отозван scope offline_access")

        granted_scopes = set(stored.scope.split()) & currently_allowed
        if not granted_scopes:
            await self._db.commit()
            raise OAuthError("invalid_scope", "Для приложения не осталось разрешённых scope")

        if scope:
            requested = scope.split()
            if not set(requested).issubset(granted_scopes):
                await self._db.rollback()
                raise OAuthError(
                    "invalid_scope",
                    "Нельзя расширить или использовать отозванный scope при обновлении токена",
                )
            effective_scope = " ".join(dict.fromkeys(requested))
        else:
            effective_scope = " ".join(
                dict.fromkeys(s for s in stored.scope.split() if s in granted_scopes)
            )

        user = await self._users.get_by_id(stored.user_id)
        if user is None or not user.is_active:
            await self._db.commit()
            raise OAuthError("invalid_grant", "Пользователь не найден или заблокирован")

        response, next_refresh = await self._issue_tokens_for_user(
            user=user,
            client=client,
            scope=effective_scope,
            auth_time=stored.auth_time,
            family_id=stored.family_id,
        )
        if next_refresh is not None:
            stored.replaced_by_id = next_refresh.id
        await self._db.commit()
        return response

    async def revoke_token(
        self,
        *,
        token: str,
        client_id: str | None,
        client_secret: str | None,
    ) -> None:
        client = await self._authenticate_client(client_id, client_secret)
        stored = await self._artifacts.get_refresh_token_by_hash(hash_opaque_token(token))
        if stored is not None and stored.client_id == client.client_id:
            await self._artifacts.revoke_refresh_family(stored.family_id)
            await self._db.commit()

    async def build_userinfo(self, user: User, scope: str) -> dict[str, Any]:
        scopes = set(scope.split())
        data: dict[str, Any] = {"sub": str(user.id)}
        if "profile" in scopes:
            data["preferred_username"] = user.login
            data["name"] = user.login
            data["is_admin"] = user.is_admin
        if "email" in scopes:
            data["email"] = user.email
            data["email_verified"] = False
        return data


__all__ = ["OAuthService", "ValidatedAuthorizeRequest", "append_query_params"]
