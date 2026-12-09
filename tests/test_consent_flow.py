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


def test_oauth_consent_allow_deny_and_single_use(client, SessionTesting):
    reg_csrf = _extract_csrf(client.get("/web/register").text)
    client.post(
        "/web/register",
        data={
            "csrf_token": reg_csrf,
            "email": "consentuser@example.com",
            "password": GOOD_PASSWORD,
            "password_confirm": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    client.post("/web/logout", data={"csrf_token": _extract_csrf(client.get("/web/account").text)})

    redirect_uri = "http://rp.local/callback"
    client_id, _ = make_client(
        SessionTesting,
        confidential=False,
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        scopes=["openid", "profile", "email"],
    )
    _, challenge = pkce_pair()
    auth_params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid email",
        "state": "st-1",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }

    r1 = client.get("/oauth/authorize", params=auth_params, follow_redirects=False)
    assert r1.status_code == 302
    assert r1.headers["location"].startswith("/web/login?next=")

    login_page = client.get(r1.headers["location"])
    login_csrf = _extract_csrf(login_page.text)
    r2 = client.post(
        "/web/login",
        data={
            "csrf_token": login_csrf,
            "email": "consentuser@example.com",
            "password": GOOD_PASSWORD,
            "next": f"/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={redirect_uri}&scope=openid+email&state=st-1&code_challenge={challenge}&code_challenge_method=S256",
        },
        follow_redirects=False,
    )
    assert r2.status_code == 303

    r3 = client.get("/oauth/authorize", params=auth_params, follow_redirects=False)
    assert r3.status_code == 302
    assert r3.headers["location"].startswith("/web/consent?request_id=")

    consent_page = client.get(r3.headers["location"])
    assert consent_page.status_code == 200
    assert "запрашивает доступ" in consent_page.text
    csrf = _extract_csrf(consent_page.text)
    req_id = _extract_request_id(consent_page.text)

    allow_resp = client.post(
        "/web/consent",
        data={"csrf_token": csrf, "request_id": req_id, "decision": "allow"},
        follow_redirects=False,
    )
    assert allow_resp.status_code == 302
    qs = parse_qs(urlsplit(allow_resp.headers["location"]).query)
    assert "code" in qs
    assert qs["state"] == ["st-1"]

    replay_resp = client.post(
        "/web/consent",
        data={"csrf_token": csrf, "request_id": req_id, "decision": "allow"},
        follow_redirects=False,
    )
    assert replay_resp.status_code == 400

    r4 = client.get(
        "/oauth/authorize",
        params={**auth_params, "state": "st-2"},
        follow_redirects=False,
    )
    assert r4.status_code == 302
    auto_qs = parse_qs(urlsplit(r4.headers["location"]).query)
    assert "code" in auto_qs
    assert auto_qs["state"] == ["st-2"]

    expanded_params = {
        **auth_params,
        "scope": "openid email profile",
        "state": "st-3",
    }
    r5 = client.get("/oauth/authorize", params=expanded_params, follow_redirects=False)
    assert r5.status_code == 302
    assert r5.headers["location"].startswith("/web/consent?request_id=")
    consent_page_2 = client.get(r5.headers["location"])
    deny_resp = client.post(
        "/web/consent",
        data={
            "csrf_token": _extract_csrf(consent_page_2.text),
            "request_id": _extract_request_id(consent_page_2.text),
            "decision": "deny",
        },
        follow_redirects=False,
    )
    assert deny_resp.status_code == 302
    deny_qs = parse_qs(urlsplit(deny_resp.headers["location"]).query)
    assert deny_qs["error"] == ["access_denied"]
