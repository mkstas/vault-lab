from sqlalchemy import select

from app.models.audit_event import AuditEvent
from tests.oauth_helpers import make_client, password_grant, register_and_login


def _refresh(client, client_id: str, refresh_token: str):
    return client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        },
    )


def test_refresh_rotation_and_reuse_detection(client, SessionTesting):
    register_and_login(client, "rotate@example.com")
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        grant_types=["password", "refresh_token"],
        scopes=["openid", "profile", "email"],
    )

    first = password_grant(client, client_id, "rotate@example.com")
    assert first.status_code == 200, first.text
    old_refresh = first.json()["refresh_token"]

    rotated = _refresh(client, client_id, old_refresh)
    assert rotated.status_code == 200, rotated.text
    new_refresh = rotated.json()["refresh_token"]
    assert new_refresh != old_refresh

    reuse = _refresh(client, client_id, old_refresh)
    assert reuse.status_code == 400
    assert reuse.json()["error"] == "invalid_grant"

    after_reuse = _refresh(client, client_id, new_refresh)
    assert after_reuse.status_code == 400
    assert after_reuse.json()["error"] == "invalid_grant"

    db = SessionTesting()
    try:
        events = list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "token.reuse_detected"
                )
            ).all()
        )
        assert len(events) == 1
        assert events[0].metadata_json["client_id"] == client_id
        assert "family_id" in events[0].metadata_json
    finally:
        db.close()
