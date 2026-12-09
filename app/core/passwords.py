"""Совместимый реэкспорт: реализация лежит в app.core.security.passwords."""

from app.core.security.passwords import (
    WeakPasswordError,
    hash_client_secret,
    hash_password,
    validate_policy,
    verify_client_secret,
    verify_password,
)
