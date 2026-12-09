import pytest

from app.config import Settings
from app.core.passwords import WeakPasswordError, hash_password, validate_policy, verify_password


@pytest.fixture()
def settings():
    return Settings(
        environment="test",
        app_name="Vault",
        database_url="sqlite:///:memory:",
        jwt_secret="test_secret",
        jwt_algorithm="RS256",
        access_token_ttl_min=60,
        password_pepper="test_pepper",
        password_min_length=12,
    )


class TestHashing:
    def test_hash_is_argon2id(self, settings):
        hashed = hash_password("CorrectHorseBatteryStaple42!", settings=settings)
        assert hashed.startswith("$argon2id$")

    def test_hash_differs_from_plaintext(self, settings):
        password = "CorrectHorseBatteryStaple42!"
        hashed = hash_password(password, settings=settings)
        assert hashed != password
        assert password not in hashed

    def test_verify_correct_password(self, settings):
        password = "CorrectHorseBatteryStaple42!"
        hashed = hash_password(password, settings=settings)
        assert verify_password(password, hashed, settings=settings) is True

    def test_different_salts(self, settings):
        password = "CorrectHorseBatteryStaple42!"
        h1 = hash_password(password, settings=settings)
        h2 = hash_password(password, settings=settings)
        assert h1 != h2
        assert verify_password(password, h1, settings=settings) is True
        assert verify_password(password, h2, settings=settings) is True

    def test_verify_wrong_password_returns_false(self, settings):
        hashed = hash_password("CorrectHorseBatteryStaple42!", settings=settings)
        assert verify_password("WrongWrongWrong!", hashed, settings=settings) is False


class TestPolicy:
    def test_too_short_password_rejected(self, settings):
        with pytest.raises(WeakPasswordError, match="at least 12"):
            validate_policy("Short1!", settings=settings)

    def test_weak_password_rejected(self, settings):
        with pytest.raises(WeakPasswordError, match="too weak"):
            validate_policy("passwordpassword", settings=settings)

    def test_password_equal_to_email_rejected(self, settings):
        with pytest.raises(WeakPasswordError):
            validate_policy(
                "alice@example.com",
                user_inputs=["alice@example.com"],
                settings=settings,
            )

    def test_strong_password_accepted(self, settings):
        validate_policy(
            "CorrectHorseBatteryStaple42!",
            user_inputs=["alice@example.com"],
            settings=settings,
        )
