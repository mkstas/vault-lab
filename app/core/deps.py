from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, verify_token
from app.db.db import get_session
from app.models.user import User
from app.redis_client import is_blacklisted


async def get_current_user(
    authorization: str = Header(default=None),
    db: Session = Depends(get_session),
) -> User:
    if not authorization:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    scheme, _, token = authorization.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    try:
        payload = verify_token(token)
        if payload.get("typ") != ACCESS_TOKEN_TYPE:
            raise ValueError("Not an access token")
        if await is_blacklisted(payload.get("jti", "")):
            raise ValueError("Token is revoked")
        user_id = int(payload["sub"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)
    return user
