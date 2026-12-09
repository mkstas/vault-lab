from app.config import Settings
from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, sign_access_token, verify_token


def create_access_token(sub, ttl_min: int | None = None, settings: Settings | None = None) -> str:
    if settings is None:
        settings = Settings()
    ttl_sec = settings.access_token_ttl_sec if ttl_min is None else ttl_min * 60
    return sign_access_token(
        sub=sub,
        client_id="web",
        scopes=["openid", "profile", "email"],
        ttl_sec=ttl_sec,
        settings=settings,
    )


def decode_token(token: str, settings: Settings | None = None) -> dict:
    payload = verify_token(token, settings=settings)

    if payload.get("typ") != ACCESS_TOKEN_TYPE:
        raise ValueError(
            f"Invalid token type: expected {ACCESS_TOKEN_TYPE}, got {payload.get('typ')}"
        )

    return payload
