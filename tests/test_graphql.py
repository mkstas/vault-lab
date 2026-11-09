from sqlalchemy import update

from app.models.user import User


GOOD_PASSWORD = "CorrectHorseBatteryStaple42!"


def _register_and_login(client, email):
    client.post(
        "/auth/register",
        json={"email": email, "password": GOOD_PASSWORD},
    )
    r = client.post(
        "/auth/login",
        json={"email": email, "password": GOOD_PASSWORD},
    )
    return r.json()["access_token"]


def _promote_to_admin(SessionTesting, email):
    db = SessionTesting()
    try:
        db.execute(update(User).where(User.email == email).values(is_admin=True))
        db.commit()
    finally:
        db.close()


def _post_graphql(client, query, token=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/graphql", json={"query": query}, headers=headers)


def test_users_without_token(client):
    r = _post_graphql(client, "{ users { id email } }")
    body = r.json()
    assert "errors" in body
    assert any("Authentication required" in e["message"] for e in body["errors"])


def test_users_without_admin_returns_admin_only(client):
    token = _register_and_login(client, "eve@example.com")
    r = _post_graphql(client, "{ users { id email } }", token=token)
    body = r.json()
    assert "errors" in body
    assert any("Admin only" in e["message"] for e in body["errors"])
    assert body.get("data") is None or body["data"].get("users") is None


def test_users_with_admin_token(client, SessionTesting):
    token = _register_and_login(client, "admin@example.com")
    _promote_to_admin(SessionTesting, "admin@example.com")

    r = _post_graphql(client, "{ users { id email isAdmin } }", token=token)
    body = r.json()
    assert "errors" not in body
    assert len(body["data"]["users"]) == 1
    assert body["data"]["users"][0]["email"] == "admin@example.com"
    assert body["data"]["users"][0]["isAdmin"] is True


def test_me_with_token_returns_user(client):
    token = _register_and_login(client, "grace@example.com")
    r = _post_graphql(client, "{ me { email isAdmin } }", token=token)
    body = r.json()
    assert "errors" not in body
    assert body["data"]["me"]["email"] == "grace@example.com"
    assert body["data"]["me"]["isAdmin"] is False


def test_clients_admin_only(client):
    token = _register_and_login(client, "henry@example.com")
    r = _post_graphql(client, "{ clients { id } }", token=token)
    body = r.json()
    assert "errors" in body
    assert any("Admin only" in e["message"] for e in body["errors"])
