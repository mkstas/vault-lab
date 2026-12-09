from tests.oauth_helpers import GOOD_PASSWORD, promote_admin


def _extract_csrf(html: str) -> str:
    marker = 'name="csrf_token" value="'
    idx = html.find(marker)
    assert idx != -1
    start = idx + len(marker)
    end = html.find('"', start)
    return html[start:end]


def _login_web(client, email: str, password: str = GOOD_PASSWORD):
    csrf = _extract_csrf(client.get("/web/login").text)
    resp = client.post(
        "/web/login",
        data={"csrf_token": csrf, "email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_admin_access_roles_and_table(client, SessionTesting):
    unauth = client.get("/web/admin", follow_redirects=False)
    assert unauth.status_code == 303
    assert unauth.headers["location"].startswith("/web/login")

    reg_csrf = _extract_csrf(client.get("/web/register").text)
    client.post(
        "/web/register",
        data={
            "csrf_token": reg_csrf,
            "email": "plain@example.com",
            "password": GOOD_PASSWORD,
            "password_confirm": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    forbidden = client.get("/web/admin", follow_redirects=False)
    assert forbidden.status_code == 403

    client.post("/web/logout", data={"csrf_token": _extract_csrf(client.get("/web/account").text)})

    reg_csrf_2 = _extract_csrf(client.get("/web/register").text)
    client.post(
        "/web/register",
        data={
            "csrf_token": reg_csrf_2,
            "email": "boss@example.com",
            "password": GOOD_PASSWORD,
            "password_confirm": GOOD_PASSWORD,
        },
        follow_redirects=False,
    )
    promote_admin(SessionTesting, "boss@example.com")
    _login_web(client, "boss@example.com")

    dash = client.get("/web/admin")
    assert dash.status_code == 200

    users_page = client.get("/web/admin/users")
    assert users_page.status_code == 200
    assert "plain@example.com" in users_page.text
