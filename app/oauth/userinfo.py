from datetime import timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, verify_token
from app.db.db import get_session
from app.models.user import User
from app.oauth.errors import OAuthError
from app.oauth.utils import parse_scopes
from app.redis_client import is_blacklisted


router = APIRouter()


@router.get("/oauth/userinfo")
async def userinfo(
    request: Request,
    db: Session = Depends(get_session),
):
    authorization = request.headers.get("authorization")
    scheme, _, token = (authorization or "").partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise OAuthError("invalid_token", "Bearer token is required", status_code=401)

    try:
        payload = verify_token(token)
    except ValueError as ex:
        raise OAuthError("invalid_token", str(ex), status_code=401)

    if payload.get("typ") != ACCESS_TOKEN_TYPE:
        raise OAuthError("invalid_token", "Not an access token", status_code=401)

    if await is_blacklisted(payload.get("jti", "")):
        raise OAuthError("invalid_token", "Token is revoked", status_code=401)

    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        # client_credentials: sub = client_id, профиля пользователя нет.
        raise OAuthError("invalid_token", "Token has no user subject", status_code=401)

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise OAuthError("invalid_token", "User is not available", status_code=401)

    scopes = parse_scopes(payload.get("scope"))
    result = {"sub": str(user.id)}

    if "email" in scopes:
        result["email"] = user.email
        result["email_verified"] = True

    if "profile" in scopes:
        username = user.email.split("@")[0]
        result["name"] = username
        result["preferred_username"] = username
        if user.created_at:
            created_at = user.created_at
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            result["updated_at"] = int(created_at.timestamp())

    return result
