import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import JWTError, jwk, jwt

from app.config import Settings


ACCESS_TOKEN_TYPE = "access"
ID_TOKEN_TYPE = "id"


def _now() -> datetime:
    return datetime.now(tz=timezone.utc)


def _as_utc_epoch(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp())


@lru_cache(maxsize=8)
def _read_private_pem(path: str) -> bytes:
    return Path(path).read_bytes()


def load_private_key(settings: Settings | None = None) -> bytes:
    if settings is None:
        settings = Settings()

    path = Path(settings.rsa_key_path)

    if not path.exists():
        generate_rsa_keypair(path)

    return _read_private_pem(str(path))


def load_public_key(settings: Settings | None = None) -> bytes:
    if settings is None:
        settings = Settings()

    private_path = Path(settings.rsa_key_path)
    public_path = private_path.with_name("rsa_public.pem")

    if public_path.exists():
        return public_path.read_bytes()

    private_key = serialization.load_pem_private_key(
        load_private_key(settings), password=None
    )
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def generate_rsa_keypair(private_path: str | Path, key_size: int = 2048) -> tuple[Path, Path]:
    private_path = Path(private_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path = private_path.with_name("rsa_public.pem")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    _read_private_pem.cache_clear()
    return private_path, public_path


def sign_access_token(
    sub: str | int,
    client_id: str,
    scopes: list[str] | tuple[str, ...],
    ttl_sec: int | None = None,
    *,
    jti: str | None = None,
    settings: Settings | None = None,
) -> str:
    if settings is None:
        settings = Settings()
    if ttl_sec is None:
        ttl_sec = settings.access_token_ttl_sec

    now = _now()
    payload = {
        "iss": settings.issuer_url,
        "sub": str(sub),
        "aud": client_id,
        "scope": " ".join(scopes),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_sec)).timestamp()),
        "jti": jti or uuid.uuid4().hex,
        "typ": ACCESS_TOKEN_TYPE,
        "client_id": client_id,
    }

    return jwt.encode(
        payload,
        load_private_key(settings),
        algorithm="RS256",
        headers={"kid": settings.rsa_key_id, "typ": "JWT"},
    )


def sign_id_token(
    sub: str | int,
    client_id: str,
    nonce: str | None,
    user,
    scopes: list[str] | tuple[str, ...],
    ttl_sec: int = 300,
    *,
    settings: Settings | None = None,
) -> str:
    if settings is None:
        settings = Settings()

    now = _now()
    scopes = list(scopes)
    payload = {
        "iss": settings.issuer_url,
        "sub": str(sub),
        "aud": client_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_sec)).timestamp()),
        "typ": ID_TOKEN_TYPE,
    }

    if nonce:
        payload["nonce"] = nonce

    if "email" in scopes and user is not None:
        payload["email"] = user.email
        payload["email_verified"] = True

    if "profile" in scopes and user is not None:
        payload["name"] = user.email.split("@")[0]
        payload["preferred_username"] = user.email.split("@")[0]
        payload["updated_at"] = _as_utc_epoch(user.created_at) if user.created_at else int(now.timestamp())

    return jwt.encode(
        payload,
        load_private_key(settings),
        algorithm="RS256",
        headers={"kid": settings.rsa_key_id, "typ": "JWT"},
    )


def verify_token(token: str, settings: Settings | None = None) -> dict:
    if settings is None:
        settings = Settings()

    try:
        payload = jwt.decode(
            token,
            load_public_key(settings),
            algorithms=["RS256"],
            issuer=settings.issuer_url,
            options={
                "require_exp": True,
                "require_iat": True,
                "require_sub": True,
                "verify_aud": False,
            },
        )
    except JWTError as ex:
        raise ValueError(f"Invalid token: {ex}") from ex

    return payload


def build_jwk(settings: Settings | None = None) -> dict:
    if settings is None:
        settings = Settings()

    public_key = load_public_key(settings)
    key = jwk.construct(public_key, algorithm="RS256")
    data = key.to_dict()
    data.update(
        {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": settings.rsa_key_id,
        }
    )
    return data


def build_jwks(settings: Settings | None = None) -> dict:
    return {"keys": [build_jwk(settings)]}
