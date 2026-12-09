from app.core.security.jwt_rsa import verify_token
from tests.oauth_helpers import make_client


def test_public_client_cannot_use_client_credentials(client, SessionTesting):
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        grant_types=["client_credentials"],
        scopes=["openid"],
    )

    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "unauthorized_client"


def test_confidential_client_credentials(client, SessionTesting):
    client_id, secret = make_client(
        SessionTesting,
        confidential=True,
        grant_types=["client_credentials"],
        scopes=["openid"],
    )

    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        },
    )
    assert response.status_code == 200, response.text

    tokens = response.json()
    assert "refresh_token" not in tokens
    assert "id_token" not in tokens

    claims = verify_token(tokens["access_token"])
    assert claims["sub"] == client_id
    assert claims["client_id"] == client_id
