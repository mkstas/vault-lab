from tests.oauth_helpers import (
    get_user,
    make_client,
    password_grant,
    promote_admin,
    register_and_login,
)


def _post_graphql(client, query, token):
    return client.post(
        "/graphql",
        json={"query": query},
        headers={"Authorization": f"Bearer {token}"},
    )


def _admin_token(client, SessionTesting, email="admin-oauth@example.com"):
    token = register_and_login(client, email)
    promote_admin(SessionTesting, email)
    return token


def test_create_client_metadata_and_sessions_revoke(client, SessionTesting):
    admin_token = _admin_token(client, SessionTesting)

    response = _post_graphql(
        client,
        """
        mutation {
          createClient(
            name: "demo-rp"
            isConfidential: false
            scopes: ["openid", "profile", "email"]
            grantTypes: ["password", "refresh_token"]
            redirectUris: ["http://127.0.0.1:8001/callback"]
          ) {
            id clientId name isConfidential scopes grantTypes isActive
            redirectUris clientSecret
          }
        }
        """,
        admin_token,
    )
    body = response.json()
    assert "errors" not in body, body
    created = body["data"]["createClient"]
    client_id = created["clientId"]
    assert created["scopes"] == ["openid", "profile", "email"]
    assert created["grantTypes"] == ["password", "refresh_token"]
    assert created["isActive"] is True
    assert created["clientSecret"] is None

    register_and_login(client, "member@example.com")
    member = get_user(SessionTesting, "member@example.com")

    issued = password_grant(client, client_id, "member@example.com")
    assert issued.status_code == 200, issued.text

    sessions = _post_graphql(
        client,
        '{ sessions(userId: "%s") { id clientId familyId revokedAt } }' % member.id,
        admin_token,
    ).json()
    assert "errors" not in sessions, sessions
    assert len(sessions["data"]["sessions"]) == 1

    refresh_tokens = _post_graphql(
        client,
        '{ refreshTokens(userId: "%s") { id familyId clientId revokedAt } }' % member.id,
        admin_token,
    ).json()
    assert "errors" not in refresh_tokens, refresh_tokens
    assert len(refresh_tokens["data"]["refreshTokens"]) == 1

    revoked = _post_graphql(
        client,
        'mutation { revokeUserSessions(userId: "%s") }' % member.id,
        admin_token,
    ).json()
    assert "errors" not in revoked, revoked
    assert revoked["data"]["revokeUserSessions"] == 1

    after = _post_graphql(
        client,
        '{ sessions(userId: "%s") { id } }' % member.id,
        admin_token,
    ).json()
    assert after["data"]["sessions"] == []


def test_rotate_and_toggle_client(client, SessionTesting):
    admin_token = _admin_token(client, SessionTesting)
    client_id, old_secret = make_client(
        SessionTesting,
        confidential=True,
        grant_types=["client_credentials"],
        scopes=["openid"],
    )

    rotated = _post_graphql(
        client,
        'mutation { rotateClientSecret(clientId: "%s") { clientId clientSecret } }' % client_id,
        admin_token,
    ).json()
    assert "errors" not in rotated, rotated
    new_secret = rotated["data"]["rotateClientSecret"]["clientSecret"]
    assert new_secret and new_secret != old_secret

    old_attempt = client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": old_secret,
        },
    )
    assert old_attempt.status_code == 401

    new_attempt = client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": new_secret,
        },
    )
    assert new_attempt.status_code == 200, new_attempt.text

    disabled = _post_graphql(
        client,
        'mutation { disableClient(clientId: "%s") { isActive } }' % client_id,
        admin_token,
    ).json()
    assert disabled["data"]["disableClient"]["isActive"] is False

    rejected = client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": new_secret,
        },
    )
    assert rejected.status_code == 401

    enabled = _post_graphql(
        client,
        'mutation { enableClient(clientId: "%s") { isActive } }' % client_id,
        admin_token,
    ).json()
    assert enabled["data"]["enableClient"]["isActive"] is True
