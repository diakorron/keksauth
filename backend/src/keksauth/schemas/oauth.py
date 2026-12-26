"""OAuth 2.0 / OIDC token and consent schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field

from keksauth.schemas.clients import ClientPublicPreview


class TokenResponse(BaseModel):
    """RFC 6749 / OIDC token response payload."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str
    id_token: str | None = None
    refresh_token: str | None = None


class ConsentInfoResponse(BaseModel):
    """Details displayed on the consent screen."""

    client: ClientPublicPreview
    scopes: list[str]
    redirect_uri: str


class ConsentDecisionRequest(BaseModel):
    """User allow/deny decision for an OAuth authorization request."""

    client_id: str = Field(min_length=1, max_length=80)
    redirect_uri: str = Field(min_length=1, max_length=2048)
    scope: str = Field(min_length=1, max_length=255)
    state: str | None = Field(default=None, max_length=512)
    nonce: str | None = Field(default=None, max_length=512)
    code_challenge: str | None = Field(
        default=None,
        min_length=43,
        max_length=43,
        pattern=r"^[A-Za-z0-9\-_]{43}$",
    )
    code_challenge_method: str | None = Field(default=None, max_length=16)
    approved: bool


__all__ = [
    "ConsentDecisionRequest",
    "ConsentInfoResponse",
    "TokenResponse",
]
