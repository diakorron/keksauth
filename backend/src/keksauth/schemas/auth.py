"""Authentication, profile, session, and admin user schemas."""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_LOGIN_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def _validate_new_password(value: str) -> str:
    if not value.strip():
        raise ValueError("Password must not be blank or whitespace-only")
    return value


class RegisterRequest(BaseModel):
    """Registration payload: unique login, required unverified email, password."""

    login: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    turnstile_token: str | None = Field(default=None, max_length=2048)

    @field_validator("login")
    @classmethod
    def validate_login(cls, value: str) -> str:
        cleaned = value.strip()
        if not (3 <= len(cleaned) <= 64):
            raise ValueError("Login must be between 3 and 64 characters")
        if not _LOGIN_RE.match(cleaned):
            raise ValueError("Login may only contain letters, digits, dots, underscores, hyphens")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_new_password(value)


class LoginRequest(BaseModel):
    """Login payload (strictly by login + password)."""

    login: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    turnstile_token: str | None = Field(default=None, max_length=2048)

    @field_validator("login")
    @classmethod
    def strip_login(cls, value: str) -> str:
        return value.strip()


class UpdateProfileRequest(BaseModel):
    """Self-service profile update."""

    email: EmailStr


class ChangePasswordRequest(BaseModel):
    """Password change request."""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return _validate_new_password(value)


class UserResponse(BaseModel):
    """Public representation of a user account."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    login: str
    email: str
    email_verified: bool = False
    is_admin: bool
    is_active: bool
    created_at: datetime


class SessionResponse(BaseModel):
    """Active SSO session metadata."""

    id: uuid.UUID
    user_agent: str | None
    ip_address: str | None
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    is_current: bool


class ConnectedAppResponse(BaseModel):
    """External application connected to the user's KeksAuth account."""

    client_id: str
    name: str
    description: str
    scopes: list[str]
    active_refresh_tokens: int
    connected_at: datetime


class AdminUserUpdateRequest(BaseModel):
    """Admin controls for toggling user status or admin role."""

    is_active: bool | None = None
    is_admin: bool | None = None


class AuthPublicConfigResponse(BaseModel):
    """Public auth UI configuration (contains no secrets)."""

    turnstile_enabled: bool = False
    turnstile_site_key: str | None = None


__all__ = [
    "AdminUserUpdateRequest",
    "AuthPublicConfigResponse",
    "ChangePasswordRequest",
    "ConnectedAppResponse",
    "LoginRequest",
    "RegisterRequest",
    "SessionResponse",
    "UpdateProfileRequest",
    "UserResponse",
]
