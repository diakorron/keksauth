"""Domain exception hierarchy mapped cleanly to HTTP responses in the API layer."""

from __future__ import annotations


class ServiceError(Exception):
    """Base error raised by domain services."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class UnauthorizedError(ServiceError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message, status_code=401)


class ForbiddenError(ServiceError):
    def __init__(self, message: str = "Access denied") -> None:
        super().__init__(message, status_code=403)


class NotFoundError(ServiceError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message, status_code=404)


class ConflictError(ServiceError):
    def __init__(self, message: str = "Resource already exists") -> None:
        super().__init__(message, status_code=409)


class OAuthError(ServiceError):
    """RFC 6749 structured error (`error` + `error_description`)."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status_code: int = 400,
    ) -> None:
        super().__init__(description, status_code=status_code)
        self.error = error
        self.description = description


__all__ = [
    "ConflictError",
    "ForbiddenError",
    "NotFoundError",
    "OAuthError",
    "ServiceError",
    "UnauthorizedError",
]
