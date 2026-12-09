from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from tests.oauth_helpers import GOOD_PASSWORD


def _extract_csrf(html: str) -> str:
    marker = 'name="csrf_token" value="'
    idx = html.find(marker)
    assert idx != -1
    start = idx + len(marker)
    end = html.find('"', start)
    return html[start:end]


def test_post_without_csrf_returns_403(client):
    resp = client.post(
        "/web/login",
        data={"email": "a@example.com", "password": GOOD_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 403


def test_post_with_foreign_session_csrf_returns_403(client, SessionTesting):
    from app.db.db import get_session

    page_a = client.get("/web/login")
    foreign_token = _extract_csrf(page_a.text)

    def _override():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_session] = _override
    try:
        with TestClient(fastapi_app) as second_client:
            second_client.get("/web/login")
            resp = second_client.post(
                "/web/login",
                data={
                    "csrf_token": foreign_token,
                    "email": "a@example.com",
                    "password": GOOD_PASSWORD,
                },
                follow_redirects=False,
            )
            assert resp.status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()
