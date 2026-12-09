import json
import secrets
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.config import Settings
from app.db.db import get_session
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.oauth.authorization import complete_authorization
from app.oauth.clients import find_client
from app.oauth.consents import consent_covers, get_active_consent
from app.oauth.errors import OAuthError
from app.oauth.utils import add_query_params, request_meta, resolve_scopes
from app.redis_client import get_redis
from app.web.deps import get_current_web_user

router = APIRouter(prefix="/oauth")
CONSENT_TTL_SEC = 300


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

    user = await get_current_web_user(request, db)
    query_params: dict[str, str] = {
        "response_type": response_type,
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
    }
    if nonce:
        query_params["nonce"] = nonce
    if code_challenge:
        query_params["code_challenge"] = code_challenge
        query_params["code_challenge_method"] = method or "S256"

    if user is None:
        next_target = f"/oauth/authorize?{urlencode(query_params)}"
        return RedirectResponse(
            url=f"/web/login?next={quote(next_target, safe='/?=&')}",
            status_code=302,
        )

    consent = get_active_consent(db, user_id=user.id, client_id=client.client_id)
    if consent_covers(consent, scopes):
        return complete_authorization(
            db,
            request,
            user=user,
            client=client,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method=method,
            nonce=nonce,
            event_type="oauth.authorize.approved",
            extra_metadata={"auto": True},
        )

    pending_request_id = secrets.token_urlsafe(24)
    consent_payload = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": method,
        "nonce": nonce,
        "user_id": user.id,
    }
    await get_redis().setex(
        f"oauth_consent:{pending_request_id}",
        CONSENT_TTL_SEC,
        json.dumps(consent_payload),
    )

    return RedirectResponse(
        url=f"/web/consent?request_id={quote(pending_request_id)}",
        status_code=302,
    )
