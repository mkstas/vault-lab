from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security.tokens import utcnow
from app.models.refresh_token import RefreshToken
from app.models.user_consent import UserConsent
from app.models.user_session import UserSession
from app.oauth.utils import parse_scopes
from app.redis_client import blacklist_family_jtis


def get_active_consent(db: Session, *, user_id: int, client_id: str) -> UserConsent | None:
    return db.scalar(
        select(UserConsent).where(
            UserConsent.user_id == user_id,
            UserConsent.client_id == client_id,
            UserConsent.revoked_at.is_(None),
        )
    )


def list_active_consents(db: Session, *, user_id: int) -> list[UserConsent]:
    return list(
        db.scalars(
            select(UserConsent)
            .where(
                UserConsent.user_id == user_id,
                UserConsent.revoked_at.is_(None),
            )
            .order_by(UserConsent.updated_at.desc())
        ).all()
    )


def consent_covers(consent: UserConsent | None, scopes: list[str]) -> bool:
    if consent is None or not scopes:
        return False
    granted = set(parse_scopes(consent.scope))
    return set(scopes).issubset(granted)


def record_consent(
    db: Session,
    *,
    user_id: int,
    client_id: str,
    scopes: list[str],
) -> UserConsent:
    now = utcnow()
    consent = db.scalar(
        select(UserConsent).where(
            UserConsent.user_id == user_id,
            UserConsent.client_id == client_id,
        )
    )

    if consent is None:
        consent = UserConsent(
            user_id=user_id,
            client_id=client_id,
            scope=" ".join(dict.fromkeys(scopes)),
            created_at=now,
            updated_at=now,
            revoked_at=None,
        )
        db.add(consent)
    else:
        merged = list(dict.fromkeys(parse_scopes(consent.scope) + list(scopes)))
        consent.scope = " ".join(merged)
        consent.updated_at = now
        consent.revoked_at = None

    db.flush()
    return consent


async def revoke_consent(
    db: Session,
    *,
    user_id: int,
    client_id: str,
) -> dict:
    now = utcnow()
    consent = db.scalar(
        select(UserConsent).where(
            UserConsent.user_id == user_id,
            UserConsent.client_id == client_id,
        )
    )
    had_consent = consent is not None and consent.revoked_at is None
    if had_consent:
        consent.revoked_at = now

    refresh_rows = list(
        db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.client_id == client_id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
    )
    sessions = list(
        db.scalars(
            select(UserSession).where(
                UserSession.user_id == user_id,
                UserSession.client_id == client_id,
                UserSession.revoked_at.is_(None),
            )
        ).all()
    )

    families = {row.family_id for row in refresh_rows} | {
        session.family_id for session in sessions
    }

    for row in refresh_rows:
        row.revoked_at = now
    for session in sessions:
        session.revoked_at = now

    for family in families:
        await blacklist_family_jtis(family)

    return {
        "had_consent": had_consent,
        "revoked_tokens": len(refresh_rows),
        "revoked_sessions": len(sessions),
        "families": sorted(families),
    }
