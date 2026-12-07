from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Настройки приложения (только через pydantic-settings / .env)."""

    environment: str = "development"
    app_name: str = "Vault"

    # PostgreSQL по умолчанию. Для тестов можно переопределить на SQLite.
    database_url: str = "postgresql+psycopg://root:root@localhost:5432/vault"

    # Секрет больше не используется для подписи (RS256), оставлен для совместимости.
    jwt_secret: str = "unused-with-rs256"
    jwt_algorithm: str = "RS256"
    access_token_ttl_min: int = 60

    password_pepper: str = "change_me"
    password_min_length: int = 12

    # OAuth2 / OIDC
    redis_url: str = "redis://localhost:6379/0"
    issuer: str = "http://127.0.0.1:8000"
    rsa_key_path: str = "./keys/rsa_private.pem"
    rsa_key_id: str = "vault-key-1"
    access_token_ttl_sec: int = 900
    refresh_token_ttl_days: int = 30
    auth_code_ttl_sec: int = 60
    pkce_required_for_public: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def issuer_url(self) -> str:
        return self.issuer.rstrip("/")
