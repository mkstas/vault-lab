from app.core.security.pkce import compute_code_challenge, verify_pkce
from tests.oauth_helpers import (
    authorization_code_grant,
    authorize_code,
    make_client,
    register_and_login,
)


def test_pkce_s256_roundtrip():
    verifier = "a" * 43
    challenge = compute_code_challenge(verifier)

    assert verify_pkce(verifier, challenge, "S256") is True
    assert verify_pkce(verifier + "x", challenge, "S256") is False


def test_pkce_length_limits():
    challenge = compute_code_challenge("a" * 43)

    assert verify_pkce("a" * 42, challenge, "S256") is False
    assert verify_pkce("a" * 129, challenge, "S256") is False


def test_pkce_integration_wrong_verifier(client, SessionTesting):
    user_token = register_and_login(client, "pkce@example.com")
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=["http://rp.local/callback"],
        grant_types=["authorization_code", "refresh_token"],
    )

    verifier = "v" * 50
    code = authorize_code(
        client,
        user_token,
        client_id=client_id,
        redirect_uri="http://rp.local/callback",
        verifier=verifier,
    )

    response = authorization_code_grant(
        client,
        client_id=client_id,
        code=code,
        redirect_uri="http://rp.local/callback",
        verifier="w" * 50,
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


def test_pkce_too_short_verifier_rejected(client, SessionTesting):
    user_token = register_and_login(client, "pkce-short@example.com")
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=["http://rp.local/callback"],
        grant_types=["authorization_code", "refresh_token"],
    )

    verifier = "x" * 50
    code = authorize_code(
        client,
        user_token,
        client_id=client_id,
        redirect_uri="http://rp.local/callback",
        verifier=verifier,
    )

    response = authorization_code_grant(
        client,
        client_id=client_id,
        code=code,
        redirect_uri="http://rp.local/callback",
        verifier="short",
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"
