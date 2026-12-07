import os
import tempfile
from pathlib import Path

_TEST_KEYS_DIR = Path(tempfile.mkdtemp(prefix="vault-test-keys-"))
_PRIVATE_KEY = _TEST_KEYS_DIR / "rsa_private.pem"

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PRIVATE_KEY.write_bytes(
    _key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
)
(_TEST_KEYS_DIR / "rsa_public.pem").write_bytes(
    _key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)

os.environ["ENVIRONMENT"] = "test"
os.environ["APP_NAME"] = "Vault"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["JWT_SECRET"] = "test_secret_for_jwt"
os.environ["JWT_ALGORITHM"] = "RS256"
os.environ["ACCESS_TOKEN_TTL_MIN"] = "60"
os.environ["PASSWORD_PEPPER"] = "test_pepper_value"
os.environ["PASSWORD_MIN_LENGTH"] = "12"
os.environ["REDIS_URL"] = "redis://localhost:6379/15"
os.environ["ISSUER"] = "http://testserver"
os.environ["RSA_KEY_PATH"] = str(_PRIVATE_KEY)
os.environ["RSA_KEY_ID"] = "test-key-1"
os.environ["ACCESS_TOKEN_TTL_SEC"] = "900"
os.environ["REFRESH_TOKEN_TTL_DAYS"] = "30"
os.environ["AUTH_CODE_TTL_SEC"] = "60"
os.environ["PKCE_REQUIRED_FOR_PUBLIC"] = "true"

import pytest
from fakeredis.aioredis import FakeRedis
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.redis_client as redis_module
from app.db.db import get_session
from app.main import app as fastapi_app
from app.models.base import Base


@pytest.fixture(autouse=True)
def fake_redis():
    client = FakeRedis(decode_responses=True)
    redis_module.set_redis_client(client)
    yield client
    redis_module.set_redis_client(None)


@pytest.fixture()
def db_engine(tmp_path):
    url = f"sqlite:///{tmp_path / 'test.db'}"
    engine = create_engine(
        url,
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture()
def SessionTesting(db_engine):
    return sessionmaker(bind=db_engine, autoflush=False, autocommit=False)


@pytest.fixture()
def client(SessionTesting, monkeypatch):
    import app.graphql.context as ctx_module

    monkeypatch.setattr(ctx_module, "SessionLocal", SessionTesting)

    def _override():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_session] = _override

    with TestClient(fastapi_app) as c:
        yield c

    fastapi_app.dependency_overrides.clear()
