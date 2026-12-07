"""Создание администратора Vault.

Использование:
    python scripts/make_admin.py --email admin@example.com
"""

import argparse
import getpass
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
from app.models.user import User


def main() -> None:
    parser = argparse.ArgumentParser(description="Создать или повысить администратора Vault")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", help="Пароль (если не указан, будет запрошен интерактивно)")
    args = parser.parse_args()

    email = args.email.lower()
    password = args.password or getpass.getpass("Пароль: ")

    try:
        validate_policy(password, user_inputs=[email])
    except WeakPasswordError as exc:
        raise SystemExit(f"Слабый пароль: {exc}")

    db = SessionLocal()
    try:
        existing = db.scalar(select(User).where(User.email == email))
        if existing is not None:
            existing.is_admin = True
            existing.is_active = True
            existing.password_hash = hash_password(password)
            db.commit()
            print(f"Пользователь {email} повышен до администратора.")
            return

        user = User(
            email=email,
            password_hash=hash_password(password),
            is_active=True,
            is_admin=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        print(f"Администратор {email} создан (id={user.id}).")
    finally:
        db.close()


if __name__ == "__main__":
    main()
