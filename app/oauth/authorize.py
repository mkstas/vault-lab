import html
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.config import Settings
from app.core.jwt import create_access_token
from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, verify_token
from app.core.security.passwords import verify_password
from app.core.security.tokens import create_auth_code
from app.db.db import get_session
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.oauth.clients import find_client
from app.oauth.errors import OAuthError
from app.oauth.utils import add_query_params, request_meta, resolve_scopes
from app.redis_client import is_blacklisted


router = APIRouter(prefix="/oauth")
COOKIE_ACCESS = "vault_access_token"


def _redirect_error(
    db: Session,
    request: Request,
    client: OAuthClient,
    redirect_uri: str,
    state: str | None,
    error: str,
    description: str,
    user: User | None,
) -> RedirectResponse:
    ip, user_agent = request_meta(request)
    write_event(
        db,
        "oauth.authorize.failure",
        actor_id=user.id if user else None,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "scope": None,
            "reason": error,
            "error_description": description,
        },
    )

    params = {"error": error, "error_description": description}
    if state:
        params["state"] = state

    return RedirectResponse(add_query_params(redirect_uri, params), status_code=302)


async def _resolve_user(request: Request, db: Session) -> User | None:
    tokens: list[str] = []

    authorization = request.headers.get("authorization")
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token:
            tokens.append(token)

    cookie_token = request.cookies.get(COOKIE_ACCESS)
    if cookie_token:
        tokens.append(cookie_token)

    for token in tokens:
        try:
            payload = verify_token(token)
            if payload.get("typ") != ACCESS_TOKEN_TYPE:
                continue
            if await is_blacklisted(payload.get("jti", "")):
                continue
            user = db.get(User, int(payload["sub"]))
        except (ValueError, KeyError, TypeError):
            continue
        if user is not None and user.is_active:
            return user

    return None


def _login_page(params: dict[str, str], error: str | None = None) -> HTMLResponse:
    hidden = "\n".join(
        f'<input type="hidden" name="{html.escape(key)}" value="{html.escape(value)}" />'
        for key, value in params.items()
    )
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""

    return HTMLResponse(
        f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Вход в Vault</title>
  <link rel="stylesheet" href="/admin/app.css" />
</head>
<body>
  <section class="auth">
    <div class="auth-card">
      <div class="card-header">
        <h1>Вход в Vault</h1>
        <p class="subtitle">Подтвердите вход для продолжения авторизации</p>
      </div>
      {error_html}
      <form method="post" action="/oauth/authorize/login" class="form">
        {hidden}
        <label class="field">
          <span>Email</span>
          <input type="email" name="email" autocomplete="username" required />
        </label>
        <label class="field">
          <span>Пароль</span>
          <input type="password" name="password" autocomplete="current-password" required />
        </label>
        <button type="submit" class="btn-primary">Войти и продолжить</button>
      </form>
    </div>
  </section>
</body>
</html>""",
        status_code=200 if not error else 401,
    )


@router.get("/authorize")
async def authorize(
    request: Request,
    response_type: str | None = None,
    client_id: str | None = None,
    redirect_uri: str | None = None,
    scope: str | None = None,
    state: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str | None = None,
    nonce: str | None = None,
    db: Session = Depends(get_session),
):
    settings = Settings()

    client = find_client(db, client_id)
    if client is None or not client.is_active:
        raise OAuthError("invalid_client", "Unknown or disabled client", status_code=401)

    allowed_redirects = list(client.redirect_uris or [])
    if not redirect_uri or redirect_uri not in allowed_redirects:
        raise OAuthError("invalid_request", "redirect_uri is not registered for this client")

    if not state:
        return _redirect_error(
            db, request, client, redirect_uri, state,
            "invalid_request", "state is required", None,
        )

    if response_type != "code":
        return _redirect_error(
            db, request, client, redirect_uri, state,
            "unsupported_response_type", "Only response_type=code is supported", None,
        )

    try:
        scopes = resolve_scopes(client, scope)
    except OAuthError as ex:
        return _redirect_error(
            db, request, client, redirect_uri, state, ex.error, ex.description, None,
        )

    if code_challenge:
        method = code_challenge_method or "plain"
        if method not in ("S256", "plain"):
            return _redirect_error(
                db, request, client, redirect_uri, state,
                "invalid_request", "Unsupported code_challenge_method", None,
            )
        if not client.is_confidential and settings.pkce_required_for_public and method != "S256":
            return _redirect_error(
                db, request, client, redirect_uri, state,
                "invalid_request", "Public clients must use S256 PKCE", None,
            )
    else:
        method = None
        if settings.pkce_required_for_public and not client.is_confidential:
            return _redirect_error(
                db, request, client, redirect_uri, state,
                "invalid_request", "code_challenge is required for public clients", None,
            )

    user = await _resolve_user(request, db)
    if user is None:
        params = {
            "response_type": response_type,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope or "",
            "state": state,
            "nonce": nonce or "",
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = method or "S256"
        return _login_page({key: value for key, value in params.items() if value})

    code = create_auth_code(
        db,
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=" ".join(scopes),
        code_challenge=code_challenge,
        code_challenge_method=method,
        nonce=nonce,
        settings=settings,
    )

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "oauth.authorize.success",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "client_id": client.client_id,
            "user_id": user.id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "pkce": bool(code_challenge),
        },
    )

    return RedirectResponse(
        add_query_params(redirect_uri, {"code": code, "state": state}),
        status_code=302,
    )


@router.post("/authorize/login")
async def authorize_login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    response_type: str | None = Form(None),
    client_id: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    scope: str | None = Form(None),
    state: str | None = Form(None),
    code_challenge: str | None = Form(None),
    code_challenge_method: str | None = Form(None),
    nonce: str | None = Form(None),
    db: Session = Depends(get_session),
):
    params = {
        "response_type": response_type,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
    }
    if code_challenge:
        params["code_challenge"] = code_challenge
        params["code_challenge_method"] = code_challenge_method
    params = {key: value for key, value in params.items() if value}

    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        return _login_page(params, "Неверный email или пароль")

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "user.login.success",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={"email": user.email},
    )

    response = RedirectResponse(
        f"{request.url_for('authorize')}?{urlencode(params)}",
        status_code=302,
    )
    response.set_cookie(
        COOKIE_ACCESS,
        create_access_token(sub=user.id),
        max_age=Settings().access_token_ttl_sec,
        httponly=True,
        samesite="lax",
    )
    return response
