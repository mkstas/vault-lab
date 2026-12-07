from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, verify_token
from app.core.security.tokens import find_refresh_token, utcnow
from app.db.db import get_session
from app.models.user_session import UserSession
from app.oauth.clients import authenticate_client, assert_grant_allowed
from app.oauth.errors import OAuthError
from app.oauth.grants import authorization_code, client_credentials, password, refresh_token
from app.oauth.utils import request_meta
from app.redis_client import blacklist_family_jtis, blacklist_jti, is_blacklisted


router = APIRouter(prefix="/oauth")


@router.post("/token")
async def token_endpoint(
    request: Request,
    grant_type: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    username: str | None = Form(None),
    password_value: str | None = Form(None, alias="password"),
    scope: str | None = Form(None),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    refresh_token_value: str | None = Form(None, alias="refresh_token"),
    db: Session = Depends(get_session),
):
    form = {
        "grant_type": grant_type,
        "client_id": client_id,
        "client_secret": client_secret,
        "username": username,
        "password": password_value,
        "scope": scope,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "refresh_token": refresh_token_value,
    }
    form = {key: value for key, value in form.items() if value is not None}

    if not grant_type:
        raise OAuthError("invalid_request", "grant_type is required")

    client = authenticate_client(db, request, form)

    if grant_type not in ("password", "authorization_code", "refresh_token", "client_credentials"):
        raise OAuthError("unsupported_grant_type", f"Unsupported grant_type={grant_type}")

    assert_grant_allowed(client, grant_type)

    if grant_type == "password":
        return await password.handle(db, request, form, client)
    if grant_type == "authorization_code":
        return await authorization_code.handle(db, request, form, client)
    if grant_type == "refresh_token":
        return await refresh_token.handle(db, request, form, client)
    return await client_credentials.handle(db, request, form, client)


@router.post("/revoke")
async def revoke(
    request: Request,
    token: str | None = Form(None),
    token_type_hint: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    db: Session = Depends(get_session),
):
    if not token:
        return {}

    client = None
    if client_id or client_secret or request.headers.get("authorization"):
        try:
            client = authenticate_client(
                db,
                request,
                {"client_id": client_id, "client_secret": client_secret},
            )
        except OAuthError:
            client = None

    hint = token_type_hint
    is_jwt = token.count(".") == 2

    if hint == "refresh_token" or (hint is None and not is_jwt):
        row = find_refresh_token(db, token)
        if row is not None:
            if client is not None and row.client_id != client.client_id:
                return {}
            row.revoked_at = row.revoked_at or utcnow()
            session = db.scalar(
                select(UserSession).where(UserSession.family_id == row.family_id)
            )
            if session is not None:
                session.revoked_at = utcnow()
            await blacklist_family_jtis(row.family_id)

            ip, user_agent = request_meta(request)
            write_event(
                db,
                "token.revoked",
                actor_id=row.user_id,
                ip=ip,
                user_agent=user_agent,
                client_id=row.client_id,
                metadata={
                    "client_id": row.client_id,
                    "user_id": row.user_id,
                    "family_id": row.family_id,
                    "token_type": "refresh_token",
                },
                commit=False,
            )
            db.commit()
        return {}

    try:
        payload = verify_token(token)
    except ValueError:
        return {}

    if payload.get("typ") != ACCESS_TOKEN_TYPE:
        return {}

    exp = int(payload.get("exp", 0))
    ttl = max(exp - int(datetime.now(tz=timezone.utc).timestamp()), 0)
    await blacklist_jti(payload.get("jti", ""), ttl)

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "token.revoked",
        actor_id=None,
        ip=ip,
        user_agent=user_agent,
        client_id=payload.get("client_id"),
        metadata={
            "client_id": payload.get("client_id"),
            "sub": payload.get("sub"),
            "jti": payload.get("jti"),
            "token_type": "access_token",
        },
        commit=False,
    )
    db.commit()
    return {}


@router.post("/introspect")
async def introspect(
    request: Request,
    token: str | None = Form(None),
    token_type_hint: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    db: Session = Depends(get_session),
):
    authenticate_client(
        db,
        request,
        {"client_id": client_id, "client_secret": client_secret},
        require_confidential=True,
    )

    if not token:
        return {"active": False}

    hint = token_type_hint
    is_jwt = token.count(".") == 2

    if hint == "refresh_token" or (hint is None and not is_jwt):
        row = find_refresh_token(db, token)
        if row is None or row.revoked_at is not None or row.used_at is not None:
            return {"active": False}
        if row.expires_at < utcnow():
            return {"active": False}

        return {
            "active": True,
            "sub": str(row.user_id),
            "client_id": row.client_id,
            "scope": row.scope,
            "exp": int(row.expires_at.replace(tzinfo=timezone.utc).timestamp()),
            "token_type": "refresh_token",
        }

    try:
        payload = verify_token(token)
    except ValueError:
        return {"active": False}

    if payload.get("typ") != ACCESS_TOKEN_TYPE:
        return {"active": False}
    if await is_blacklisted(payload.get("jti", "")):
        return {"active": False}

    return {
        "active": True,
        "sub": payload.get("sub"),
        "client_id": payload.get("client_id") or payload.get("aud"),
        "scope": payload.get("scope", ""),
        "exp": payload.get("exp"),
        "iat": payload.get("iat"),
        "iss": payload.get("iss"),
        "token_type": "access_token",
    }
