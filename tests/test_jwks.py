from jose import jwk, jwt

from tests.oauth_helpers import register_and_login


def test_jwks_contains_rsa_key(client):
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200

    keys = response.json()["keys"]
    assert keys
    key = keys[0]
    assert key["kty"] == "RSA"
    assert key["alg"] == "RS256"
    assert key["use"] == "sig"
    assert key["kid"]


def test_access_token_verifies_with_jwks(client):
    token = register_and_login(client, "jwks@example.com")

    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256"
    assert header["kid"] == "test-key-1"

    jwks = client.get("/.well-known/jwks.json").json()
    key = jwk.construct(jwks["keys"][0])

    claims = jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        issuer="http://testserver",
        options={"verify_aud": False},
    )
    assert claims["sub"]
    assert claims["jti"]
    assert claims["typ"] == "access"


def test_discovery_document(client):
    response = client.get("/.well-known/openid-configuration")
    assert response.status_code == 200

    doc = response.json()
    assert doc["issuer"] == "http://testserver"
    assert doc["authorization_endpoint"] == "http://testserver/oauth/authorize"
    assert doc["token_endpoint"] == "http://testserver/oauth/token"
    assert doc["jwks_uri"] == "http://testserver/.well-known/jwks.json"
    assert doc["code_challenge_methods_supported"] == ["S256"]
    assert "authorization_code" in doc["grant_types_supported"]
    assert "client_credentials" in doc["grant_types_supported"]
