"""
OmniBridge – Google OAuth 2.0 (Login with Google)

Adds Gemini accounts WITHOUT pasting cookies, via the standard Google
OAuth 2.0 authorization-code flow with PKCE:

    1. Admin clicks "Login with Google" -> redirected to accounts.google.com
    2. User signs in with Google and consents to the
       generative-language scope
    3. Google redirects back to /auth/google/callback with an auth code
    4. The server exchanges the code for access_token + refresh_token
    5. The account is saved in the pool (provider=gemini, auth_type=oauth)
       and chat requests for it go through the OFFICIAL Generative
       Language API (generativelanguage.googleapis.com) with
       "Authorization: Bearer <access_token>".

Why the official API and not the web session?
---------------------------------------------
The Gemini web engine needs the __Secure-1PSID browser cookie, and an
OAuth access_token cannot be turned into that cookie (the browser will
not let a server read google.com cookies — same-origin policy). The
official API is the only Google endpoint that accepts an OAuth token
directly, so OAuth accounts are honestly a different path from cookie
accounts: same /v1/chat/completions interface, but the upstream models
are the official ones (gemini-2.5-pro / gemini-2.5-flash / ...). Web-only
model ids (gemini-3.x, gemini-4-argon, orchestrator, ...) are mapped to
the closest official model — see _map_official_model_id() in the
Gemini engine.

Setup required (one time, by the server owner):
------------------------------------------------
Google Cloud Console -> create a project -> enable the "Generative
Language API" -> OAuth consent screen -> Credentials -> Create
Credentials -> OAuth client ID (Web application) -> add the authorized
redirect URI (default https://<your-host>/auth/google/callback).
Then set the three env vars / Fly secrets:
    GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI
With no client configured the login button shows setup instructions
instead of a broken redirect.

Storage note: tokens are stored in the same local SQLite accounts table
as the cookie credentials are (JSON blob). There is no extra encryption
layer in this codebase — the DB file itself is the trust boundary,
exactly as it is for __Secure-1PSID cookies.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import time
from typing import Any, Dict, Optional
from urllib.parse import urlencode

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_MODELS_URL = "https://generativelanguage.googleapis.com/v1beta/models"

# generative-language is the scope that lets an OAuth token call the
# Gemini API. openid/email/profile identify the Google account.
OAUTH_SCOPES = [
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/generative-language",
]

DEFAULT_REDIRECT_PATH = "/auth/google/callback"


def is_oauth_configured() -> bool:
    return bool(settings.google_client_id and settings.google_client_secret)


def get_redirect_uri(request_base_url: Optional[str] = None) -> str:
    """Configured redirect URI, or one derived from the request host."""
    if settings.google_redirect_uri:
        return settings.google_redirect_uri
    if request_base_url:
        return str(request_base_url).rstrip("/") + DEFAULT_REDIRECT_PATH
    return DEFAULT_REDIRECT_PATH


def _code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def build_auth_url(redirect_uri: str) -> tuple[str, str, str]:
    """Return (auth_url, state, code_verifier). Caller stores state+verifier
    in the admin session until the callback arrives."""
    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)  # 64 chars, within PKCE 43-128
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(OAUTH_SCOPES),
        "access_type": "offline",  # ask Google for a refresh_token
        "prompt": "consent",  # force consent so a refresh_token is issued
        "state": state,
        "code_challenge": _code_challenge(verifier),
        "code_challenge_method": "S256",
    }
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}", state, verifier


async def exchange_code(
    code: str, redirect_uri: str, code_verifier: str
) -> Dict[str, Any]:
    """Exchange an authorization code for access + refresh tokens."""
    data = {
        "client_id": settings.google_client_id,
        "client_secret": settings.google_client_secret,
        "code": code,
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.post(GOOGLE_TOKEN_URL, data=data)
    if resp.status_code != 200:
        raise ValueError(f"Google token exchange failed ({resp.status_code}): {resp.text[:300]}")
    return resp.json()


async def fetch_userinfo(access_token: str) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    if resp.status_code != 200:
        raise ValueError(f"Google userinfo failed ({resp.status_code}): {resp.text[:200]}")
    return resp.json()


async def refresh_access_token(refresh_token: str) -> Dict[str, Any]:
    """Exchange a refresh_token for a fresh access_token."""
    data = {
        "client_id": settings.google_client_id,
        "client_secret": settings.google_client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.post(GOOGLE_TOKEN_URL, data=data)
    if resp.status_code != 200:
        raise ValueError(f"Google token refresh failed ({resp.status_code}): {resp.text[:300]}")
    return resp.json()


def build_oauth_credentials(token_data: Dict[str, Any], email: str = "") -> Dict[str, Any]:
    """Shape stored credentials for an OAuth Gemini account."""
    creds: Dict[str, Any] = {
        "auth_type": "oauth",
        "oauth_access_token": token_data.get("access_token", ""),
        "oauth_refresh_token": token_data.get("refresh_token", ""),
        "oauth_token_expires_at": time.time() + int(token_data.get("expires_in", 3600)),
        "oauth_scope": token_data.get("scope", " ".join(OAUTH_SCOPES)),
    }
    if email:
        creds["oauth_email"] = email
    return creds


def is_oauth_credentials(credentials: Dict[str, Any]) -> bool:
    return bool(
        isinstance(credentials, dict)
        and (
            credentials.get("auth_type") == "oauth"
            or credentials.get("oauth_access_token")
            or credentials.get("oauth_refresh_token")
        )
    )


async def get_valid_access_token(
    credentials: Dict[str, Any], account_id: int = 0
) -> str:
    """Return a non-expired access token, refreshing it when needed.

    Mutates `credentials` in place with the new token/expiry and, when
    account_id is given, persists the refreshed credentials to the DB.
    Raises ValueError if there is no usable token.
    """
    token = (credentials.get("oauth_access_token") or "").strip()
    expires_at = float(credentials.get("oauth_token_expires_at") or 0)
    if token and expires_at > time.time() + 60:
        return token

    refresh_token = (credentials.get("oauth_refresh_token") or "").strip()
    if not refresh_token:
        raise ValueError("OAuth account has no refresh token. Please log in with Google again.")
    if not is_oauth_configured():
        raise ValueError("Google OAuth is not configured on this server (missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).")

    data = await refresh_access_token(refresh_token)
    new_token = data.get("access_token", "")
    if not new_token:
        raise ValueError("Google did not return a new access token.")
    credentials["oauth_access_token"] = new_token
    credentials["oauth_token_expires_at"] = time.time() + int(data.get("expires_in", 3600))
    # Google may rotate the refresh token; keep the new one if given.
    if data.get("refresh_token"):
        credentials["oauth_refresh_token"] = data["refresh_token"]
    if account_id > 0:
        from app.database import update_account_credentials

        await update_account_credentials(account_id, credentials)
        logger.info("Refreshed Google OAuth access token for account #%d.", account_id)
    return new_token


async def validate_oauth_credentials(credentials: Dict[str, Any], account_id: int = 0) -> bool:
    """True when the OAuth token can list models on the official API."""
    try:
        token = await get_valid_access_token(credentials, account_id)
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(
                GOOGLE_MODELS_URL,
                headers={"Authorization": f"Bearer {token}"},
                params={"pageSize": 1},
            )
        return resp.status_code == 200
    except Exception as e:
        logger.warning("OAuth validation failed: %s", e)
        return False
