from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError, VerifyMismatchError
from zxcvbn import zxcvbn

from app.config import Settings


_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


class WeakPasswordError(ValueError):
    pass


def hash_password(password: str, settings: Settings | None = None) -> str:
    if settings is None:
        settings = Settings()

    return _ph.hash(password + settings.password_pepper)


def verify_password(password: str, hashed: str, settings: Settings | None = None) -> bool:
    if settings is None:
        settings = Settings()

    try:
        return _ph.verify(hashed, password + settings.password_pepper)
    except VerifyMismatchError:
        return False
    except VerificationError:
        return False


def hash_client_secret(secret: str, settings: Settings | None = None) -> str:
    return hash_password(secret, settings=settings)


def verify_client_secret(secret: str, hashed: str, settings: Settings | None = None) -> bool:
    return verify_password(secret, hashed, settings=settings)


def validate_policy(password: str, user_inputs: list[str] | None = None, settings: Settings | None = None) -> None:
    if settings is None:
        settings = Settings()

    if len(password) < settings.password_min_length:
        raise WeakPasswordError(
            f"The password must contain at least {settings.password_min_length} characters."
        )

    result = zxcvbn(password, user_inputs=user_inputs or [])

    if result["score"] < 3:
        feedback = result.get("feedback", {})
        warning = feedback.get("warning")
        suggestions = feedback.get("suggestions")
        message = f"Password too weak: {warning}."

        if suggestions:
            message += " " + " ".join(suggestions)

        raise WeakPasswordError(message)
