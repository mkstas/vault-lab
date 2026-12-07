import base64
import hashlib
import os
import secrets
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from fastapi.staticfiles import StaticFiles

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jose import jwt, jwk

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    pass


ISSUER = os.getenv("DEMO_RP_ISSUER", "http://127.0.0.1:8000").rstrip("/")
INTERNAL_ISSUER = os.getenv("DEMO_RP_INTERNAL_ISSUER", ISSUER).rstrip("/")
CLIENT_ID = os.getenv("DEMO_RP_CLIENT_ID", "")
CLIENT_SECRET = os.getenv("DEMO_RP_CLIENT_SECRET", "")
REDIRECT_URI = os.getenv("DEMO_RP_REDIRECT_URI", "http://127.0.0.1:8001/callback")
SCOPE = os.getenv("DEMO_RP_SCOPE", "openid profile email")

AUTHORIZE_URL = f"{ISSUER}/oauth/authorize"
TOKEN_URL = f"{INTERNAL_ISSUER}/oauth/token"
USERINFO_URL = f"{INTERNAL_ISSUER}/oauth/userinfo"
REVOKE_URL = f"{INTERNAL_ISSUER}/oauth/revoke"
JWKS_URL = f"{INTERNAL_ISSUER}/.well-known/jwks.json"
DISCOVERY_URL = f"{INTERNAL_ISSUER}/.well-known/openid-configuration"

_discovery_cache: dict | None = None


async def _get_discovery() -> dict:
    """Читает OIDC discovery, как это делает обычная клиентская библиотека."""
    global _discovery_cache
    if _discovery_cache is None:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(DISCOVERY_URL)
                response.raise_for_status()
                _discovery_cache = response.json()
        except httpx.HTTPError:
            _discovery_cache = {}
    return _discovery_cache


def _server_endpoint(discovery: dict, name: str, default: str) -> str:
    """Endpoint из discovery, но с внутренним хостом для server-to-server вызовов."""
    url = discovery.get(name)
    if not url:
        return default

    parts = urlsplit(url)
    path = parts.path or urlsplit(default).path
    query = f"?{parts.query}" if parts.query else ""
    return f"{INTERNAL_ISSUER}{path}{query}"


COOKIE_STATE = "rp_state"
COOKIE_VERIFIER = "rp_verifier"
COOKIE_NONCE = "rp_nonce"
COOKIE_ACCESS = "rp_access"
COOKIE_REFRESH = "rp_refresh"
COOKIE_EMAIL = "rp_email"

app = FastAPI(title="Vault Demo RP")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

_shared_static_dir = Path(__file__).resolve().parents[1] / "app" / "web" / "static"
if _shared_static_dir.exists():
    app.mount("/rp", StaticFiles(directory=_shared_static_dir), name="rp_static")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def _set_cookie(response, name: str, value: str, max_age: int = 600) -> None:
    response.set_cookie(
        name,
        value,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=False,
    )


def _clear_cookie(response, name: str) -> None:
    response.delete_cookie(name)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    email = request.cookies.get(COOKIE_EMAIL)
    logged_in = bool(request.cookies.get(COOKIE_ACCESS))
    return templates.TemplateResponse(
        request,
        "index.html",
        {"email": email, "logged_in": logged_in, "issuer": ISSUER},
    )


@app.get("/login")
async def login():
    if not CLIENT_ID:
        return HTMLResponse(
            "<h1>DEMO_RP_CLIENT_ID не настроен</h1>"
            "<p>Создайте клиента в Vault и заполните .env.</p>",
            status_code=500,
        )

    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(16)

    discovery = await _get_discovery()
    authorize_url = discovery.get("authorization_endpoint", AUTHORIZE_URL)

    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPE,
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce_challenge(verifier),
        "code_challenge_method": "S256",
    }

    response = RedirectResponse(f"{authorize_url}?{urlencode(params)}")
    _set_cookie(response, COOKIE_STATE, state)
    _set_cookie(response, COOKIE_VERIFIER, verifier)
    _set_cookie(response, COOKIE_NONCE, nonce)
    return response


async def _verify_id_token(id_token: str, expected_nonce: str | None) -> dict:
    discovery = await _get_discovery()
    jwks_url = _server_endpoint(discovery, "jwks_uri", JWKS_URL)

    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(jwks_url)
        response.raise_for_status()
        jwks = response.json()

    header = jwt.get_unverified_header(id_token)
    kid = header.get("kid")
    candidates = [key for key in jwks.get("keys", []) if not kid or key.get("kid") == kid]

    last_error: Exception | None = None
    for jwk_dict in candidates:
        try:
            key = jwk.construct(jwk_dict, algorithm="RS256")
            claims = jwt.decode(
                id_token,
                key,
                algorithms=["RS256"],
                audience=CLIENT_ID,
                issuer=ISSUER,
            )
            if expected_nonce and claims.get("nonce") != expected_nonce:
                raise ValueError("Nonce mismatch")
            return claims
        except Exception as ex:
            last_error = ex

    raise ValueError(f"ID token verification failed: {last_error}")


@app.get("/callback")
async def callback(request: Request):
    error = request.query_params.get("error")
    if error:
        return HTMLResponse(
            f"<h1>Ошибка авторизации</h1><p>{error}</p>",
            status_code=400,
        )

    code = request.query_params.get("code")
    state = request.query_params.get("state")
    expected_state = request.cookies.get(COOKIE_STATE)
    verifier = request.cookies.get(COOKIE_VERIFIER)
    expected_nonce = request.cookies.get(COOKIE_NONCE)

    if not code or not state or not expected_state or state != expected_state:
        return HTMLResponse("<h1>Invalid state</h1>", status_code=400)

    if not verifier:
        return HTMLResponse("<h1>Missing PKCE verifier</h1>", status_code=400)

    payload = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    }
    if CLIENT_SECRET:
        payload["client_secret"] = CLIENT_SECRET

    discovery = await _get_discovery()
    token_url = _server_endpoint(discovery, "token_endpoint", TOKEN_URL)

    async with httpx.AsyncClient(timeout=10) as client:
        token_response = await client.post(token_url, data=payload)

    if token_response.status_code != 200:
        return HTMLResponse(
            f"<h1>Token exchange failed</h1><pre>{token_response.text}</pre>",
            status_code=400,
        )

    tokens = token_response.json()
    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    id_token = tokens.get("id_token")

    email = None
    if id_token:
        try:
            claims = await _verify_id_token(id_token, expected_nonce)
            email = claims.get("email")
        except Exception as ex:
            return HTMLResponse(
                f"<h1>ID token verification failed</h1><pre>{ex}</pre>",
                status_code=400,
            )
    else:
        userinfo_url = _server_endpoint(discovery, "userinfo_endpoint", USERINFO_URL)
        async with httpx.AsyncClient(timeout=10) as client:
            ui = await client.get(
                userinfo_url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if ui.status_code == 200:
                email = ui.json().get("email")

    response = RedirectResponse("/", status_code=302)
    if access_token:
        _set_cookie(response, COOKIE_ACCESS, access_token)
    if refresh_token:
        _set_cookie(response, COOKIE_REFRESH, refresh_token, max_age=30 * 24 * 3600)
    if email:
        _set_cookie(response, COOKIE_EMAIL, email, max_age=30 * 24 * 3600)

    for cookie in (COOKIE_STATE, COOKIE_VERIFIER, COOKIE_NONCE):
        _clear_cookie(response, cookie)

    return response


@app.post("/logout")
async def logout(request: Request):
    refresh_token = request.cookies.get(COOKIE_REFRESH)

    if refresh_token and CLIENT_ID:
        discovery = await _get_discovery()
        revoke_url = _server_endpoint(discovery, "revocation_endpoint", REVOKE_URL)
        data = {"token": refresh_token, "token_type_hint": "refresh_token", "client_id": CLIENT_ID}
        if CLIENT_SECRET:
            data["client_secret"] = CLIENT_SECRET
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(revoke_url, data=data)
        except httpx.HTTPError:
            pass

    response = RedirectResponse("/", status_code=302)
    for cookie in (COOKIE_ACCESS, COOKIE_REFRESH, COOKIE_EMAIL, COOKIE_STATE, COOKIE_VERIFIER, COOKIE_NONCE):
        _clear_cookie(response, cookie)
    return response
