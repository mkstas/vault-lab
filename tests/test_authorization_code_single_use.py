from jose import jwk, jwt
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.user_session import UserSession
from tests.oauth_helpers import (
    authorization_code_grant,
    authorize_code,
    make_client,
    register_and_login,
)


def test_authorization_code_is_single_use(client, SessionTesting):
    user_token = register_and_login(client, "code@example.com")
    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        scopes=["openid", "profile", "email"],
    )

    verifier = "A" * 43
    code = authorize_code(
        client,
        user_token,
        client_id=client_id,
        redirect_uri=redirect_uri,
        verifier=verifier,
        nonce="n-123",
    )

    first = authorization_code_grant(
        client,
        client_id=client_id,
        code=code,
        redirect_uri=redirect_uri,
        verifier=verifier,
    )
    assert first.status_code == 200, first.text
    tokens = first.json()
    assert tokens["access_token"]
    assert tokens["refresh_token"]
    assert tokens["id_token"]
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 900
    assert tokens["scope"] == "openid profile email"

    jwks = client.get("/.well-known/jwks.json").json()
    key = jwk.construct(jwks["keys"][0], algorithm="RS256")
    claims = jwt.decode(
        tokens["id_token"],
        key,
        algorithms=["RS256"],
        audience=client_id,
        issuer="http://testserver",
    )
    assert claims["nonce"] == "n-123"
    assert claims["email"] == "code@example.com"
    assert claims["email_verified"] is True
    assert claims["typ"] == "id"

    second = authorization_code_grant(
        client,
        client_id=client_id,
        code=code,
        redirect_uri=redirect_uri,
        verifier=verifier,
    )
    assert second.status_code == 400
    assert second.json()["error"] == "invalid_grant"

    db = SessionTesting()
    try:
        events = list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "auth_code.reuse_detected"
                )
            ).all()
        )
        assert len(events) == 1
        assert events[0].metadata_json["client_id"] == client_id

        sessions = list(db.scalars(select(UserSession)).all())
        assert len(sessions) == 1
        assert sessions[0].client_id == client_id
    finally:
        db.close()
