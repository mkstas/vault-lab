import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.auth_code import AuthCode
from app.models.refresh_token import RefreshToken


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc).replace(tzinfo=None)


def new_opaque_token(nbytes: int = 48) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_refresh_token(
    db: Session,
    *,
    user_id: int,
    client_id: str,
    scope: str,
    family_id: str | None = None,
    settings: Settings | None = None,
) -> tuple[str, RefreshToken]:
    if settings is None:
        settings = Settings()

    raw = new_opaque_token()
    row = RefreshToken(
        jti=uuid.uuid4().hex,
        family_id=family_id or uuid.uuid4().hex,
        token_hash=token_hash(raw),
        user_id=user_id,
        client_id=client_id,
        scope=scope,
        expires_at=utcnow() + timedelta(days=settings.refresh_token_ttl_days),
    )
    db.add(row)
    db.flush()
    return raw, row


def find_refresh_token(db: Session, raw: str) -> RefreshToken | None:
    if not raw:
        return None
    return db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash(raw)))


def revoke_refresh_family(db: Session, family_id: str) -> int:
    now = utcnow()
    rows = list(
        db.scalars(
            select(RefreshToken).where(
                RefreshToken.family_id == family_id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
    )
    for row in rows:
        row.revoked_at = now
    return len(rows)


def create_auth_code(
    db: Session,
    *,
    client_id: str,
    user_id: int,
    redirect_uri: str,
    scope: str,
    code_challenge: str | None,
    code_challenge_method: str | None,
    nonce: str | None,
    settings: Settings | None = None,
) -> str:
    if settings is None:
        settings = Settings()

    raw = new_opaque_token()
    row = AuthCode(
        code_hash=token_hash(raw),
        client_id=client_id,
        user_id=user_id,
        redirect_uri=redirect_uri,
        scope=scope,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        nonce=nonce,
        expires_at=utcnow() + timedelta(seconds=settings.auth_code_ttl_sec),
    )
    db.add(row)
    db.flush()
    return raw


def find_auth_code(db: Session, raw: str) -> AuthCode | None:
    if not raw:
        return None
    return db.scalar(select(AuthCode).where(AuthCode.code_hash == token_hash(raw)))
