"""
OmniBridge – Google OAuth routes (Login with Google)

GET  /auth/google/login            – start the OAuth flow (admin only)
GET  /auth/google/callback         – Google redirects here with ?code&state
GET  /admin/api/oauth/google/status – is OAuth configured? (admin only)

The callback saves the Google account into the normal Gemini account
pool (provider=gemini, auth_type=oauth), so it is listed, tested,
enabled/disabled and deleted exactly like a cookie account, and the
pool picks it up for /v1/chat/completions automatically.
"""
from __future__ import annotations

import logging
import urllib.parse

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.config import settings
from app.database import add_account, list_accounts, update_account
from app.oauth_google import (
    build_auth_url,
    build_oauth_credentials,
    exchange_code,
    fetch_userinfo,
    get_redirect_uri,
    is_oauth_configured,
)

logger = logging.getLogger(__name__)
router = APIRouter()

_SETUP_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Google OAuth not configured — OmniBridge</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:3rem auto;line-height:1.6">
<h1>Google OAuth is not configured yet</h1>
<p>To enable <b>Login with Google</b>, create an OAuth client in Google Cloud Console:</p>
<ol>
<li>Go to <a href="https://console.cloud.google.com/apis/credentials">Google Cloud Console &rarr; Credentials</a> and create/select a project.</li>
<li>Enable the <b>Generative Language API</b> (<a href="https://console.cloud.google.com/apis/library/generativelanguage.googleapis.com">library link</a>).</li>
<li>Configure the OAuth consent screen (External, add your Google email as a test user).</li>
<li>Create Credentials &rarr; <b>OAuth client ID</b> &rarr; <b>Web application</b>, and add this authorized redirect URI:<br><code>{redirect_uri}</code></li>
<li>Set the Fly secrets and redeploy (or restart):<br><code>fly secrets set GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=... GOOGLE_REDIRECT_URI={redirect_uri} -a omnibridge-bibo2222</code></li>
</ol>
<p><a href="/admin">Back to the admin panel</a> — paste-cookie accounts keep working without any of this.</p>
</body></html>"""


def _is_admin(request: Request) -> bool:
    return bool(request.session.get("admin_authenticated", False))


@router.get("/admin/api/oauth/google/status")
async def oauth_status(request: Request):
    if not _is_admin(request):
        from fastapi import HTTPException

        raise HTTPException(status_code=401, detail="Admin login required.")
    redirect_uri = get_redirect_uri(str(request.base_url))
    return {
        "configured": is_oauth_configured(),
        "redirect_uri": redirect_uri,
        "scopes": [
            "openid",
            "email",
            "profile",
            "https://www.googleapis.com/auth/generative-language",
        ],
        "setup_url": "https://console.cloud.google.com/apis/credentials",
        "note": (
            "OAuth accounts call Gemini through the official Generative "
            "Language API. Web-only models (gemini-3.x, gemini-4-argon, "
            "orchestrator) are mapped to gemini-2.5-pro / gemini-2.5-flash."
            if is_oauth_configured()
            else "Create a Google Cloud OAuth client (Web application) and set GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_REDIRECT_URI, then redeploy."
        ),
    }


@router.get("/auth/google/login")
async def google_login(request: Request):
    if not _is_admin(request):
        from fastapi import HTTPException

        raise HTTPException(status_code=401, detail="Admin login required.")
    redirect_uri = get_redirect_uri(str(request.base_url))
    if not is_oauth_configured():
        return HTMLResponse(_SETUP_HTML.format(redirect_uri=redirect_uri), status_code=400)
    auth_url, state, verifier = build_auth_url(redirect_uri)
    request.session["google_oauth"] = {
        "state": state,
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
    }
    return RedirectResponse(auth_url, status_code=302)


@router.get("/auth/google/callback")
async def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        return RedirectResponse(
            "/admin?oauth=error&message=" + urllib.parse.quote(f"Google sign-in failed: {error}"),
            status_code=302,
        )
    if not _is_admin(request):
        return RedirectResponse(
            "/admin?oauth=error&message=" + urllib.parse.quote("Admin session expired. Log in to the admin panel and try again."),
            status_code=302,
        )
    saved = request.session.pop("google_oauth", None) or {}
    if not code or not state or state != saved.get("state"):
        return RedirectResponse(
            "/admin?oauth=error&message=" + urllib.parse.quote("Invalid OAuth state. Please click 'Login with Google' again."),
            status_code=302,
        )
    redirect_uri = saved.get("redirect_uri") or get_redirect_uri(str(request.base_url))
    try:
        token_data = await exchange_code(code, redirect_uri, saved.get("code_verifier", ""))
        email = ""
        try:
            userinfo = await fetch_userinfo(token_data.get("access_token", ""))
            email = userinfo.get("email", "")
        except Exception as e:
            logger.warning("Could not fetch Google userinfo: %s", e)
        creds = build_oauth_credentials(token_data, email=email)
        label = f"Google OAuth ({email})" if email else "Google OAuth account"

        existing = await list_accounts("gemini")
        target = None
        for acct in existing:
            c = acct.get("credentials") or {}
            if isinstance(c, dict) and c.get("auth_type") == "oauth" and email and c.get("oauth_email") == email:
                target = acct
                break
        if target is not None:
            await update_account(target["id"], label, creds)
            logger.info("Refreshed Google OAuth account #%d (%s).", target["id"], email)
            account_id = target["id"]
        else:
            account_id = await add_account("gemini", label, creds)
            logger.info("Added Google OAuth account #%d (%s).", account_id, email)
    except Exception as e:
        logger.warning("Google OAuth callback failed: %s", e)
        return RedirectResponse(
            "/admin?oauth=error&message=" + urllib.parse.quote(f"Google sign-in failed: {e}"),
            status_code=302,
        )
    msg = f"Google account {email or account_id} added. It uses the official Gemini API."
    return RedirectResponse(
        "/admin?oauth=success&message=" + urllib.parse.quote(msg),
        status_code=302,
    )
