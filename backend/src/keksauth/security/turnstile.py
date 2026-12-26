"""Server-side Cloudflare Turnstile token verification."""

from __future__ import annotations

import logging

import httpx

logger = logging.getLogger(__name__)

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
MAX_TURNSTILE_TOKEN_LENGTH = 2048


async def verify_turnstile_token(
    client: httpx.AsyncClient,
    *,
    secret: str,
    token: str | None,
    remote_ip: str | None = None,
    expected_hostnames: set[str] | None = None,
) -> bool:
    """Verify a Cloudflare Turnstile response token, failing closed on any error."""
    cleaned_secret = secret.strip()
    if not cleaned_secret:
        logger.warning("Turnstile verification rejected: missing secret key")
        return False

    cleaned_token = (token or "").strip()
    if not cleaned_token or len(cleaned_token) > MAX_TURNSTILE_TOKEN_LENGTH:
        return False

    payload: dict[str, str] = {
        "secret": cleaned_secret,
        "response": cleaned_token,
    }
    if remote_ip and remote_ip.strip():
        payload["remoteip"] = remote_ip.strip()

    try:
        response = await client.post(TURNSTILE_VERIFY_URL, data=payload)
        if response.status_code != 200:
            logger.warning("Turnstile siteverify returned HTTP %s", response.status_code)
            return False
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Turnstile siteverify request failed: %s", type(exc).__name__)
        return False

    if not isinstance(data, dict) or data.get("success") is not True:
        return False

    if expected_hostnames:
        normalized_expected = {h.strip().lower() for h in expected_hostnames if h.strip()}
        if normalized_expected:
            actual_hostname = str(data.get("hostname", "")).strip().lower()
            if actual_hostname not in normalized_expected:
                logger.warning(
                    "Turnstile hostname mismatch: got %r",
                    actual_hostname,
                )
                return False

    return True


__all__ = ["TURNSTILE_VERIFY_URL", "verify_turnstile_token"]
