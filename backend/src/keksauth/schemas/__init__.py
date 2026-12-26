"""Pydantic schemas for KeksAuth APIs."""

from .auth import (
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
from .clients import (
    ClientCreatedResponse,
    ClientCreateRequest,
    ClientPublicPreview,
    ClientResponse,
    ClientUpdateRequest,
)
from .oauth import ConsentDecisionRequest, ConsentInfoResponse, TokenResponse

__all__ = [
    "AdminUserUpdateRequest",
    "AuthPublicConfigResponse",
    "ChangePasswordRequest",
    "ClientCreateRequest",
    "ClientCreatedResponse",
    "ClientPublicPreview",
    "ClientResponse",
    "ClientUpdateRequest",
    "ConnectedAppResponse",
    "ConsentDecisionRequest",
    "ConsentInfoResponse",
    "LoginRequest",
    "RegisterRequest",
    "SessionResponse",
    "TokenResponse",
    "UpdateProfileRequest",
    "UserResponse",
]
