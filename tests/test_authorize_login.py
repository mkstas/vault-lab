from urllib.parse import parse_qs, urlsplit

from jose import jwk, jwt

from tests.oauth_helpers import GOOD_PASSWORD, make_client, pkce_pair, register_and_login


def test_browser_login_flow_with_pkce(client, SessionTesting):
    """Пользователь входит через HTML-форму, после чего Vault отдаёт code."""
    email = "browser@example.com"
    register_and_login(client, email)

    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        scopes=["openid", "profile", "email"],
    )

    verifier, challenge = pkce_pair()
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid profile email",
        "state": "browser-state",
        "nonce": "browser-nonce",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }

    page = client.get("/oauth/authorize", params=params)
    assert page.status_code == 200
    assert "Вход в Vault" in page.text

    login = client.post(
        "/oauth/authorize/login",
        data={**params, "email": email, "password": GOOD_PASSWORD},
        follow_redirects=False,
    )
    assert login.status_code == 302
    assert "/oauth/authorize?" in login.headers["location"]

    resumed = client.get(login.headers["location"], follow_redirects=False)
    assert resumed.status_code == 302

    query = parse_qs(urlsplit(resumed.headers["location"]).query)
    assert query["state"] == ["browser-state"]
    assert "error" not in query
    code = query["code"][0]

    exchanged = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert exchanged.status_code == 200, exchanged.text

    tokens = exchanged.json()
    jwks = client.get("/.well-known/jwks.json").json()
    key = jwk.construct(jwks["keys"][0], algorithm="RS256")
    claims = jwt.decode(
        tokens["id_token"],
        key,
        algorithms=["RS256"],
        audience=client_id,
        issuer="http://testserver",
    )
    assert claims["nonce"] == "browser-nonce"
    assert claims["email"] == email


def test_login_page_rejects_bad_password(client, SessionTesting):
    email = "browser-bad@example.com"
    register_and_login(client, email)

    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
    )
    _, challenge = pkce_pair()

    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "state": "bad-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }

    response = client.post(
        "/oauth/authorize/login",
        data={**params, "email": email, "password": "WrongPassword123!"},
        follow_redirects=False,
    )
    assert response.status_code == 401
    assert "Неверный email или пароль" in response.text
