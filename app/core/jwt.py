import uuid

from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from app.config import Settings


_ACCESS_TYPE = "access"


def create_access_token(sub, ttl_min = None, settings = None):
    if settings is None: settings = Settings()
    if ttl_min is None: ttl_min = settings.access_token_ttl_min

    now = datetime.now(tz=timezone.utc)

    payload = {
        "sub": str(sub),
        "iat": now,
        "exp": now + timedelta(minutes=ttl_min),
        "jti": uuid.uuid4().hex,
        "typ": _ACCESS_TYPE,
    }

    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token, settings = None):
    if settings is None: settings = Settings()

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={
                "require_exp": True,
                "require_iat": True,
                "require_sub": True,
            },
        )
    except JWTError as ex:
        raise ValueError(f"Invalid token: {ex}") from ex

    if payload['typ'] != _ACCESS_TYPE:
        raise ValueError(f"Invalid token type: expected {_ACCESS_TYPE}, got {payload['typ']}")

    return payload
