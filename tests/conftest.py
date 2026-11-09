import os

os.environ["ENVIRONMENT"] = "test"
os.environ["APP_NAME"] = "Vault"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["JWT_SECRET"] = "test_secret_for_jwt"
os.environ["JWT_ALGORITHM"] = "HS256"
os.environ["ACCESS_TOKEN_TTL_MIN"] = "60"
os.environ["PASSWORD_PEPPER"] = "test_pepper_value"
os.environ["PASSWORD_MIN_LENGTH"] = "12"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.db import get_session
from app.main import app as fastapi_app
from app.models.base import Base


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
