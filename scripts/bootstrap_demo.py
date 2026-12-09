import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import select

from app.core.security.passwords import (
    WeakPasswordError,
    hash_password,
    validate_policy,
)
from app.db.db import SessionLocal
from app.models.o_auth_client import OAuthClient
from app.models.user import User


def ensure_user(db, email: str, password: str, *, is_admin: bool) -> None:
    email = email.strip().lower()
    existing = db.scalar(select(User).where(User.email == email))

    if existing is not None:
        changed = False
        if is_admin and not existing.is_admin:
            existing.is_admin = True
            changed = True
        if not existing.is_active:
            existing.is_active = True
            changed = True
        if changed:
            db.commit()
            print(f"Пользователь {email} обновлён.")
        else:
            print(f"Пользователь {email} уже существует.")
        return

    try:
        validate_policy(password, user_inputs=[email])
    except WeakPasswordError as exc:
        raise SystemExit(f"Слабый пароль для {email}: {exc}") from exc

    db.add(
        User(
            email=email,
            password_hash=hash_password(password),
            is_active=True,
            is_admin=is_admin,
        )
    )
    db.commit()
    role = "Администратор" if is_admin else "Пользователь"
    print(f"{role} {email} создан.")


def ensure_demo_client(db) -> None:
    client_id = os.getenv("DEMO_RP_CLIENT_ID", "demo-rp").strip()
    if not client_id:
        print("DEMO_RP_CLIENT_ID не задан, demo-клиент пропущен.")
        return

    redirect_uri = os.getenv(
        "DEMO_RP_REDIRECT_URI", "http://127.0.0.1:8001/callback"
    ).strip()
    scopes = os.getenv("DEMO_RP_SCOPE", "openid profile email").split()
    grant_types = ["authorization_code", "refresh_token"]

    existing = db.scalar(
        select(OAuthClient).where(OAuthClient.client_id == client_id)
    )

    if existing is not None:
        changed = False
        redirect_uris = list(existing.redirect_uris or [])
        if redirect_uri and redirect_uri not in redirect_uris:
            redirect_uris.append(redirect_uri)
            existing.redirect_uris = redirect_uris
            changed = True
        if scopes:
            current_scopes = list(existing.scopes or [])
            if any(scope not in current_scopes for scope in scopes):
                existing.scopes = current_scopes + [
                    scope for scope in scopes if scope not in current_scopes
                ]
                changed = True
        if grant_types:
            current_grants = list(existing.grant_types or [])
            if any(grant not in current_grants for grant in grant_types):
                existing.grant_types = current_grants + [
                    grant for grant in grant_types if grant not in current_grants
                ]
                changed = True
        if not existing.is_active:
            existing.is_active = True
            changed = True
        if changed:
            db.commit()
            print(f"OAuth-клиент {client_id} обновлён.")
        else:
            print(f"OAuth-клиент {client_id} уже существует.")
        return

    db.add(
        OAuthClient(
            client_id=client_id,
            name="Demo Relying Party",
            is_confidential=False,
            hashed_secret=None,
            redirect_uris=[redirect_uri] if redirect_uri else [],
            scopes=scopes,
            grant_types=grant_types,
            is_active=True,
        )
    )
    db.commit()
    print(f"Публичный OAuth-клиент {client_id} создан.")


def main() -> None:
    db = SessionLocal()
    try:
        admin_email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip()
        admin_password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
        if admin_email and admin_password:
            ensure_user(db, admin_email, admin_password, is_admin=True)

        user_email = os.getenv("BOOTSTRAP_USER_EMAIL", "").strip()
        user_password = os.getenv("BOOTSTRAP_USER_PASSWORD", "")
        if user_email and user_password:
            ensure_user(db, user_email, user_password, is_admin=False)

        ensure_demo_client(db)
    finally:
        db.close()


if __name__ == "__main__":
    main()
