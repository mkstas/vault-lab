import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.user import User


GOOD_PASSWORD = "CorrectHorseBatteryStaple42!"


def _register(client, email, password=GOOD_PASSWORD):
    return client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )


def _login(client, email, password=GOOD_PASSWORD):
    return client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )


def test_register_login_me(client):
    r = _register(client, "alice@example.com")
    assert r.status_code == 200
    assert "access_token" in r.json()

    r = _login(client, "alice@example.com")
    assert r.status_code == 200
    token = r.json()["access_token"]

    r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["email"] == "alice@example.com"
    assert body["is_admin"] is False


def test_weak_password_rejected(client):
    r = _register(client, "bob@example.com", password="password")
    assert r.status_code == 422
    assert "password" in r.json()["detail"].lower()


def test_duplicate_email_rejected(client):
    assert _register(client, "carol@example.com").status_code == 200
    r = _register(client, "carol@example.com")
    assert r.status_code == 409


def test_wrong_password_returns_401_neutral(client):
    _register(client, "dave@example.com")

    r_bad_password = _login(client, "dave@example.com", password="WrongWrongWrongWrong")
    r_unknown_email = _login(client, "nobody@example.com")

    assert r_bad_password.status_code == 401
    assert r_unknown_email.status_code == 401
    assert r_bad_password.json()["detail"] == r_unknown_email.json()["detail"]
    assert r_bad_password.json()["detail"] == "Invalid credentials."


def test_me_without_token_returns_401(client):
    r = client.get("/auth/me")
    assert r.status_code == 401


def test_me_with_garbage_token_returns_401(client):
    r = client.get("/auth/me", headers={"Authorization": "Bearer not.a.token"})
    assert r.status_code == 401


def test_audit_event_login_success(client, SessionTesting):
    _register(client, "erin@example.com")
    _login(client, "erin@example.com")

    db = SessionTesting()
    try:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "user.login.success")
        ).all()
        assert len(events) == 1
        metadata = events[0].metadata_json
        assert metadata == {"email": "erin@example.com"}
        assert "password" not in metadata
        assert GOOD_PASSWORD not in str(metadata)
    finally:
        db.close()


def test_audit_event_login_failure_logged(client, SessionTesting):
    _register(client, "frank@example.com")
    _login(client, "frank@example.com", password="WrongWrongWrongWrong")

    db = SessionTesting()
    try:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "user.login.failure")
        ).all()
        assert len(events) == 1
        metadata = events[0].metadata_json
        assert metadata["reason"] == "bad_password"
        assert "password" not in metadata
        assert "WrongWrongWrongWrong" not in str(metadata)
    finally:
        db.close()
