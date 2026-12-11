

# ── Google OAuth (Login with Google) Tests ──────────────────────────────────
import asyncio
import base64

from fastapi.testclient import TestClient

from app.main import create_app


def test_oauth_pkce_challenge_is_sha256_base64url():
    import hashlib

    from app.oauth_google import _code_challenge

    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    assert _code_challenge(verifier) == expected
    assert "=" not in _code_challenge(verifier)


def test_oauth_model_mapping_official_only():
    from app.providers.gemini.engine import _map_official_model_id

    # Real official models pass through unchanged
    assert _map_official_model_id("gemini-2.5-pro") == "gemini-2.5-pro"
    assert _map_official_model_id("gemini-2.5-flash") == "gemini-2.5-flash"
    assert _map_official_model_id("gemini-1.5-flash") == "gemini-1.5-flash"
    # Web-only ids are mapped to the closest official model, never sent verbatim
    assert _map_official_model_id("gemini-3.6-flash") == "gemini-2.5-flash"
    assert _map_official_model_id("gemini-3.1-pro") == "gemini-2.5-pro"
    assert _map_official_model_id("gemini-4-argon") == "gemini-2.5-pro"
    assert _map_official_model_id("gemini-argon-orchestrator") == "gemini-2.5-pro"
    assert _map_official_model_id("gemini-pro-extended") == "gemini-2.5-pro"
    assert _map_official_model_id("gemini-3.5-flash-lite") == "gemini-1.5-flash-8b"


def test_oauth_credentials_detection():
    from app.oauth_google import is_oauth_credentials
    from app.providers.gemini.engine import _is_oauth_credentials

    assert is_oauth_credentials({"auth_type": "oauth", "oauth_refresh_token": "r"}) is True
    assert is_oauth_credentials({"oauth_access_token": "a"}) is True
    assert is_oauth_credentials({"secure_1psid": "p"}) is False
    assert is_oauth_credentials({}) is False
    assert _is_oauth_credentials({"auth_type": "oauth"}) is True
    assert _is_oauth_credentials({"secure_1psid": "p"}) is False


def test_oauth_status_requires_admin():
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/admin/api/oauth/google/status").status_code == 401


def test_oauth_status_when_not_configured(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "google_client_id", "")
    monkeypatch.setattr(settings, "google_client_secret", "")
    app = create_app()
    with TestClient(app) as client:
        login_res = client.post("/admin/api/login", json={"username": "admin", "password": "changeme"})
        assert login_res.status_code == 200
        r = client.get("/admin/api/oauth/google/status")
        assert r.status_code == 200
        data = r.json()
        assert data["configured"] is False
        assert data["redirect_uri"].endswith("/auth/google/callback")


def test_oauth_login_requires_admin_and_shows_setup_when_unconfigured(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "google_client_id", "")
    monkeypatch.setattr(settings, "google_client_secret", "")
    app = create_app()
    with TestClient(app) as client:
        # No admin session at all
        assert client.get("/auth/google/login").status_code == 401
        # Logged in but no OAuth client configured: setup page, not a Google redirect
        client.post("/admin/api/login", json={"username": "admin", "password": "changeme"})
        r = client.get("/auth/google/login")
        assert r.status_code == 400
        assert "not configured" in r.text.lower()
        assert "accounts.google.com" not in r.text


def test_oauth_login_redirects_to_google_when_configured(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "google_client_id", "test-client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "test-secret")
    monkeypatch.setattr(settings, "google_redirect_uri", "https://example.test/auth/google/callback")
    app = create_app()
    with TestClient(app, follow_redirects=False) as client:
        client.post("/admin/api/login", json={"username": "admin", "password": "changeme"})
        r = client.get("/auth/google/login")
        assert r.status_code == 302
        loc = r.headers["location"]
        assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth")
        assert "client_id=test-client-id.apps.googleusercontent.com" in loc
        assert "code_challenge_method=S256" in loc
        assert "generative-language" in loc


def test_oauth_callback_rejects_bad_state():
    app = create_app()
    with TestClient(app, follow_redirects=False) as client:
        client.post("/admin/api/login", json={"username": "admin", "password": "changeme"})
        # No login flow was started, so there is no state in the session.
        r = client.get("/auth/google/callback?code=fake-code&state=fake-state")
        assert r.status_code == 302
        assert "oauth=error" in r.headers["location"]
        assert "Invalid%20OAuth%20state" in r.headers["location"]


def test_oauth_callback_rejects_google_error():
    app = create_app()
    with TestClient(app, follow_redirects=False) as client:
        client.post("/admin/api/login", json={"username": "admin", "password": "changeme"})
        r = client.get("/auth/google/callback?error=access_denied")
        assert r.status_code == 302
        assert "oauth=error" in r.headers["location"]


def test_oauth_account_validate_fails_cleanly_without_tokens():
    from app.providers.gemini.engine import GeminiEngine

    async def _test():
        engine = GeminiEngine()
        # No access token and no refresh token: must return False, not raise.
        assert await engine.validate({"auth_type": "oauth"}) is False

    asyncio.run(_test())
