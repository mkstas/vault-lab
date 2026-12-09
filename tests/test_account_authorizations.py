from urllib.parse import parse_qs, urlsplit

from tests.oauth_helpers import GOOD_PASSWORD, make_client, pkce_pair


def _extract_csrf(html: str) -> str:
    marker = 'name="csrf_token" value="'
    idx = html.find(marker)
    assert idx != -1
    start = idx + len(marker)
    end = html.find('"', start)
    return html[start:end]


def _extract_request_id(html: str) -> str:
    marker = 'name="request_id" value="'
    idx = html.find(marker)
    assert idx != -1
    start = idx + len(marker)
    end = html.find('"', start)
    return html[start:end]


def _register(client, email: str) -> None:
    csrf = _extract_csrf(client.get("/web/register").text)
    response = client.post(
        "/web/register",
        data={
            "csrf_token": csrf,
            "email": email,
            "password": GOOD_PASSWORD,
            "password_confirm": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


def test_profile_revoke_authorization(client, SessionTesting):
    email = "revoke-grant@example.com"
    _register(client, email)

    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        scopes=["openid", "profile", "email"],
    )
    verifier, challenge = pkce_pair()
    auth_params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid profile email",
        "state": "grant-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }

    authorize_resp = client.get("/oauth/authorize", params=auth_params, follow_redirects=False)
    assert authorize_resp.status_code == 302
    assert authorize_resp.headers["location"].startswith("/web/consent?request_id=")

    consent_page = client.get(authorize_resp.headers["location"])
    allow_resp = client.post(
        "/web/consent",
        data={
            "csrf_token": _extract_csrf(consent_page.text),
            "request_id": _extract_request_id(consent_page.text),
            "decision": "allow",
        },
        follow_redirects=False,
    )
    assert allow_resp.status_code == 302
    code = parse_qs(urlsplit(allow_resp.headers["location"]).query)["code"][0]

    token_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert token_resp.status_code == 200, token_resp.text
    refresh_token = token_resp.json()["refresh_token"]

    profile = client.get("/web/account")
    assert profile.status_code == 200
    assert "Доступы приложений" in profile.text
    assert client_id in profile.text

    revoke_resp = client.post(
        f"/web/account/authorizations/{client_id}/revoke",
        data={"csrf_token": _extract_csrf(profile.text)},
        follow_redirects=False,
    )
    assert revoke_resp.status_code == 303

    profile_after = client.get("/web/account")
    assert "Нет приложений с доступом" in profile_after.text

    refresh_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        },
    )
    assert refresh_resp.status_code == 400
    assert refresh_resp.json()["error"] == "invalid_grant"

    authorize_again = client.get(
        "/oauth/authorize",
        params={**auth_params, "state": "grant-state-2"},
        follow_redirects=False,
    )
    assert authorize_again.status_code == 302
    assert authorize_again.headers["location"].startswith("/web/consent?request_id=")
