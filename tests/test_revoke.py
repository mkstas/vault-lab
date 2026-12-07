from tests.oauth_helpers import make_client, password_grant, register_and_login


def _introspect(client, client_id: str, secret: str, token: str):
    response = client.post(
        "/oauth/introspect",
        data={
            "token": token,
            "client_id": client_id,
            "client_secret": secret,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_revoke_access_token(client, SessionTesting):
    register_and_login(client, "revoke-access@example.com")
    client_id, secret = make_client(
        SessionTesting,
        confidential=True,
        grant_types=["password", "refresh_token"],
    )

    issued = password_grant(client, client_id, "revoke-access@example.com", secret=secret)
    assert issued.status_code == 200, issued.text
    access_token = issued.json()["access_token"]

    assert _introspect(client, client_id, secret, access_token)["active"] is True

    revoked = client.post(
        "/oauth/revoke",
        data={
            "token": access_token,
            "token_type_hint": "access_token",
            "client_id": client_id,
            "client_secret": secret,
        },
    )
    assert revoked.status_code == 200

    assert _introspect(client, client_id, secret, access_token)["active"] is False


def test_revoke_refresh_token(client, SessionTesting):
    register_and_login(client, "revoke-refresh@example.com")
    client_id, secret = make_client(
        SessionTesting,
        confidential=True,
        grant_types=["password", "refresh_token"],
    )

    issued = password_grant(client, client_id, "revoke-refresh@example.com", secret=secret)
    assert issued.status_code == 200, issued.text
    refresh_token = issued.json()["refresh_token"]

    assert _introspect(client, client_id, secret, refresh_token)["active"] is True

    revoked = client.post(
        "/oauth/revoke",
        data={
            "token": refresh_token,
            "token_type_hint": "refresh_token",
            "client_id": client_id,
            "client_secret": secret,
        },
    )
    assert revoked.status_code == 200

    assert _introspect(client, client_id, secret, refresh_token)["active"] is False

    exchange = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": secret,
            "refresh_token": refresh_token,
        },
    )
    assert exchange.status_code == 400
    assert exchange.json()["error"] == "invalid_grant"
