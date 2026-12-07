from tests.oauth_helpers import (
    authorization_code_grant,
    authorize_code,
    make_client,
    register_and_login,
)


def _login_via_code(client, SessionTesting, *, email: str, scopes: list[str], scope: str):
    user_token = register_and_login(client, email)
    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        scopes=scopes,
    )

    verifier = "Z" * 43
    code = authorize_code(
        client,
        user_token,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        verifier=verifier,
    )
    response = authorization_code_grant(
        client,
        client_id=client_id,
        code=code,
        redirect_uri=redirect_uri,
        verifier=verifier,
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def test_userinfo_returns_email_with_scope(client, SessionTesting):
    access_token = _login_via_code(
        client,
        SessionTesting,
        email="userinfo@example.com",
        scopes=["openid", "email"],
        scope="openid email",
    )

    response = client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["email"] == "userinfo@example.com"
    assert body["email_verified"] is True
    assert "name" not in body


def test_userinfo_does_not_leak_fields_without_scope(client, SessionTesting):
    access_token = _login_via_code(
        client,
        SessionTesting,
        email="userinfo-min@example.com",
        scopes=["openid"],
        scope="openid",
    )

    response = client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body.keys()) == {"sub"}
