import uuid
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.security.jwt_rsa import sign_access_token, sign_id_token
from app.core.security.tokens import create_refresh_token, utcnow
from app.models.o_auth_client import OAuthClient
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.models.user_session import UserSession
from app.redis_client import register_family_jti
from app.oauth.utils import request_meta


@dataclass
class IssuedTokens:
    response: dict
    access_jti: str
    family_id: str | None
    refresh_raw: str | None
    refresh_row: RefreshToken | None


def ensure_user_session(
    db: Session,
    *,
    user_id: int,
    client_id: str,
    family_id: str,
    request: Request,
) -> UserSession:
    ip, user_agent = request_meta(request)
    session = db.scalar(select(UserSession).where(UserSession.family_id == family_id))
    now = utcnow()

    if session is None:
        session = UserSession(
            user_id=user_id,
            client_id=client_id,
            family_id=family_id,
            ip=ip,
            user_agent=user_agent,
            last_seen_at=now,
        )
        db.add(session)
        db.flush()
        return session

    session.last_seen_at = now
    if ip:
        session.ip = ip
    return session


async def issue_user_tokens(
    db: Session,
    request: Request,
    *,
    user: User,
    client: OAuthClient,
    scopes: list[str],
    include_refresh: bool = True,
    include_id_token: bool = False,
    nonce: str | None = None,
    family_id: str | None = None,
    settings: Settings | None = None,
) -> IssuedTokens:
    if settings is None:
        settings = Settings()

    if include_refresh and family_id is None:
        family_id = uuid.uuid4().hex

    jti = uuid.uuid4().hex
    access_token = sign_access_token(
        sub=user.id,
        client_id=client.client_id,
        scopes=scopes,
        ttl_sec=settings.access_token_ttl_sec,
        jti=jti,
        settings=settings,
    )

    if family_id:
        await register_family_jti(family_id, jti, settings.access_token_ttl_sec)

    response = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": settings.access_token_ttl_sec,
        "scope": " ".join(scopes),
    }

    refresh_raw = None
    refresh_row = None

    if include_refresh:
        refresh_raw, refresh_row = create_refresh_token(
            db,
            user_id=user.id,
            client_id=client.client_id,
            scope=" ".join(scopes),
            family_id=family_id,
            settings=settings,
        )
        response["refresh_token"] = refresh_raw
        ensure_user_session(
            db,
            user_id=user.id,
            client_id=client.client_id,
            family_id=family_id,
            request=request,
        )

    if include_id_token and "openid" in scopes:
        response["id_token"] = sign_id_token(
            sub=user.id,
            client_id=client.client_id,
            nonce=nonce,
            user=user,
            scopes=scopes,
            settings=settings,
        )

    return IssuedTokens(
        response=response,
        access_jti=jti,
        family_id=family_id,
        refresh_raw=refresh_raw,
        refresh_row=refresh_row,
    )


async def issue_client_access_token(
    *,
    client: OAuthClient,
    scopes: list[str],
    request: Request,
    settings: Settings | None = None,
) -> IssuedTokens:
    if settings is None:
        settings = Settings()

    jti = uuid.uuid4().hex
    access_token = sign_access_token(
        sub=client.client_id,
        client_id=client.client_id,
        scopes=scopes,
        ttl_sec=settings.access_token_ttl_sec,
        jti=jti,
        settings=settings,
    )

    return IssuedTokens(
        response={
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_sec,
            "scope": " ".join(scopes),
        },
        access_jti=jti,
        family_id=None,
        refresh_raw=None,
        refresh_row=None,
    )
