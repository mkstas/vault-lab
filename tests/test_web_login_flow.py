from tests.oauth_helpers import GOOD_PASSWORD


def _extract_csrf(html: str) -> str:
    marker = 'name="csrf_token" value="'
    idx = html.find(marker)
    assert idx != -1, "CSRF hidden input not found"
    start = idx + len(marker)
    end = html.find('"', start)
    return html[start:end]


def test_web_login_account_and_logout_flow(client):
    login_page = client.get("/web/login")
    assert login_page.status_code == 200
    assert "<form" in login_page.text

    reg_page = client.get("/web/register")
    assert reg_page.status_code == 200
    reg_csrf = _extract_csrf(reg_page.text)

    reg_resp = client.post(
        "/web/register",
        data={
            "csrf_token": reg_csrf,
            "email": "webuser@example.com",
            "password": GOOD_PASSWORD,
            "password_confirm": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    assert reg_resp.status_code == 303
    assert reg_resp.headers["location"] == "/web/account"

    logout_csrf = _extract_csrf(client.get("/web/account").text)
    logout_resp = client.post(
        "/web/logout",
        data={"csrf_token": logout_csrf},
        follow_redirects=False,
    )
    assert logout_resp.status_code == 303
    assert logout_resp.headers["location"] == "/web/login"

    unauth_account = client.get("/web/account", follow_redirects=False)
    assert unauth_account.status_code == 303
    assert unauth_account.headers["location"].startswith("/web/login?next=")

    fresh_login = client.get("/web/login")
    csrf = _extract_csrf(fresh_login.text)

    bad_login = client.post(
        "/web/login",
        data={
            "csrf_token": csrf,
            "email": "webuser@example.com",
            "password": "WrongPassword999!",
        },
        follow_redirects=False,
    )
    assert bad_login.status_code == 200
    assert "Неверный email или пароль" in bad_login.text
    assert "vault_session" not in bad_login.cookies

    ok_login = client.post(
        "/web/login",
        data={
            "csrf_token": csrf,
            "email": "webuser@example.com",
            "password": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    assert ok_login.status_code == 303
    assert ok_login.headers["location"] == "/web/account"
    assert "vault_session" in client.cookies

    account = client.get("/web/account")
    assert account.status_code == 200
    assert "webuser@example.com" in account.text
