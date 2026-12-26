"""OAuth 2.0 client registration and management schemas."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CLIENT_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def _validate_uri_list(uris: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in uris:
        uri = raw.strip()
        if not uri:
            continue
        parsed = urlparse(uri)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid redirect URI (must be http/https with host): {uri}")
        if parsed.fragment:
            raise ValueError(f"Redirect URI must not contain a fragment (#): {uri}")
        if uri not in seen:
            seen.add(uri)
            cleaned.append(uri)
    if not cleaned:
        raise ValueError("At least one valid redirect URI is required")
    return cleaned


class ClientCreateRequest(BaseModel):
    """Create a new OAuth 2.0 / OIDC client application."""

    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    client_id: str | None = Field(default=None, min_length=3, max_length=80)
    redirect_uris: list[str] = Field(min_length=1)
    allowed_scopes: str = Field(default="openid profile email offline_access", max_length=255)
    is_confidential: bool = True
    is_trusted: bool = False

    @field_validator("client_id")
    @classmethod
    def check_client_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _CLIENT_ID_RE.match(cleaned):
            raise ValueError(
                "client_id may only contain letters, digits, dots, underscores, hyphens"
            )
        return cleaned

    @field_validator("redirect_uris")
    @classmethod
    def check_redirect_uris(cls, value: list[str]) -> list[str]:
        return _validate_uri_list(value)


class ClientUpdateRequest(BaseModel):
    """Update an existing OAuth 2.0 / OIDC client application."""

    name: str | None = Field(default=None, min_length=2, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    redirect_uris: list[str] | None = None
    allowed_scopes: str | None = Field(default=None, max_length=255)
    is_confidential: bool | None = None
    is_trusted: bool | None = None
    is_active: bool | None = None

    @field_validator("redirect_uris")
    @classmethod
    def check_redirect_uris(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _validate_uri_list(value)


class ClientResponse(BaseModel):
    """Client metadata returned to administrators (never exposes secret)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    client_id: str
    name: str
    description: str
    redirect_uris: list[str]
    allowed_scopes: str
    is_confidential: bool
    is_trusted: bool
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ClientCreatedResponse(ClientResponse):
    """Returned once on client creation or secret rotation with plaintext client_secret."""

    client_secret: str | None = None


class ClientPublicPreview(BaseModel):
    """Minimal safe metadata shown on login/register/consent screens."""

    client_id: str
    name: str
    description: str
    is_trusted: bool


__all__ = [
    "ClientCreateRequest",
    "ClientCreatedResponse",
    "ClientPublicPreview",
    "ClientResponse",
    "ClientUpdateRequest",
]
