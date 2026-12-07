from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.core.security.tokens import (
    find_refresh_token,
    revoke_refresh_family,
    token_hash,
    utcnow,
)
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.models.user_session import UserSession
from app.oauth.errors import OAuthError
from app.oauth.service import issue_user_tokens
from app.oauth.utils import parse_scopes, request_meta, resolve_scopes
from app.redis_client import blacklist_family_jtis


async def _detect_reuse(db: Session, request: Request, row, client: OAuthClient) -> None:
    ip, user_agent = request_meta(request)
    revoke_refresh_family(db, row.family_id)

    session = db.scalar(select(UserSession).where(UserSession.family_id == row.family_id))
    if session is not None:
        session.revoked_at = utcnow()

    await blacklist_family_jtis(row.family_id)

    write_event(
        db,
        "token.reuse_detected",
        actor_id=row.user_id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "client_id": client.client_id,
            "user_id": row.user_id,
            "family_id": row.family_id,
            "grant_type": "refresh_token",
        },
    )

    raise OAuthError("invalid_grant", "Refresh token reuse detected; family revoked")


async def handle(db: Session, request: Request, form: dict, client: OAuthClient) -> dict:
    raw_refresh = form.get("refresh_token") or ""
    if not raw_refresh:
        raise OAuthError("invalid_request", "refresh_token is required")

    row = find_refresh_token(db, raw_refresh)
    if row is None or row.client_id != client.client_id:
        raise OAuthError("invalid_grant", "Unknown refresh token")

    if row.used_at is not None:
        await _detect_reuse(db, request, row, client)

    if row.revoked_at is not None:
        raise OAuthError("invalid_grant", "Refresh token is revoked")

    if row.expires_at < utcnow():
        raise OAuthError("invalid_grant", "Refresh token has expired")

    session = db.scalar(select(UserSession).where(UserSession.family_id == row.family_id))
    if session is not None and session.revoked_at is not None:
        raise OAuthError("invalid_grant", "Session has been revoked")

    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise OAuthError("invalid_grant", "Resource owner is not available")

    original_scopes = parse_scopes(row.scope)
    requested = form.get("scope")
    if requested:
        scopes = resolve_scopes(client, requested, fallback_to_allowed=False)
        if any(scope not in original_scopes for scope in scopes):
            raise OAuthError("invalid_scope", "Cannot expand the original scope")
    else:
        scopes = original_scopes

    now = utcnow()
    issued = await issue_user_tokens(
        db,
        request,
        user=user,
        client=client,
        scopes=scopes,
        include_refresh=True,
        include_id_token=True,
        family_id=row.family_id,
    )

    row.used_at = now
    if issued.refresh_raw:
        row.replaced_by_hash = token_hash(issued.refresh_raw)

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "token.refreshed",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "grant_type": "refresh_token",
            "client_id": client.client_id,
            "user_id": user.id,
            "family_id": row.family_id,
            "jti": issued.access_jti,
            "scope": scopes,
        },
        commit=False,
    )
    db.commit()

    return issued.response
