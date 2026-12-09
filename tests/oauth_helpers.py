import secrets
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import select, update

from app.core.security.passwords import hash_client_secret
from app.core.security.pkce import compute_code_challenge
from app.models.o_auth_client import OAuthClient
from app.models.user import User


GOOD_PASSWORD = "CorrectHorseBatteryStaple42!"


def register_and_login(client, email: str, password: str = GOOD_PASSWORD) -> str:
    response = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def login(client, email: str, password: str = GOOD_PASSWORD) -> str:
    response = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def make_client(
    SessionTesting,
    *,
    client_id: str | None = None,
    confidential: bool = False,
    secret: str | None = None,
    scopes: list[str] | None = None,
    grant_types: list[str] | None = None,
    redirect_uris: list[str] | None = None,
) -> tuple[str, str | None]:
    db = SessionTesting()
    try:
        client_id = client_id or secrets.token_hex(8)
        if confidential and secret is None:
            secret = secrets.token_urlsafe(32)
        client = OAuthClient(
            client_id=client_id,
            name=client_id,
            is_confidential=confidential,
            hashed_secret=hash_client_secret(secret) if secret else None,
            scopes=scopes if scopes is not None else ["openid", "profile", "email"],
            grant_types=grant_types
            if grant_types is not None
            else ["authorization_code", "refresh_token", "password"],
            redirect_uris=redirect_uris if redirect_uris is not None else [],
            is_active=True,
        )
        db.add(client)
        db.commit()
        return client_id, secret
    finally:
        db.close()


def promote_admin(SessionTesting, email: str) -> None:
    db = SessionTesting()
    try:
        db.execute(update(User).where(User.email == email).values(is_admin=True))
        db.commit()
    finally:
        db.close()


def get_user(SessionTesting, email: str) -> User:
    db = SessionTesting()
    try:
        return db.scalar(select(User).where(User.email == email))
    finally:
        db.close()


def password_grant(
    client,
    client_id: str,
    email: str,
    *,
    password: str = GOOD_PASSWORD,
    scope: str = "openid profile email",
    secret: str | None = None,
):
    data = {
        "grant_type": "password",
        "client_id": client_id,
        "username": email,
        "password": password,
        "scope": scope,
    }
    if secret:
        data["client_secret"] = secret
    return client.post("/oauth/token", data=data)


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, compute_code_challenge(verifier)


def authorize_code(
    client,
    user_token: str,
    *,
    client_id: str,
    redirect_uri: str,
    scope: str = "openid profile email",
    verifier: str | None = None,
    state: str = "test-state",
    nonce: str | None = None,
) -> str:
    verifier = verifier or secrets.token_urlsafe(48)
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "code_challenge": compute_code_challenge(verifier),
        "code_challenge_method": "S256",
    }
    if nonce:
        params["nonce"] = nonce

    response = client.get(
        "/oauth/authorize",
        params=params,
        headers={"Authorization": f"Bearer {user_token}"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text

    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["state"] == [state]
    assert "error" not in query, query
    return query["code"][0]


def authorization_code_grant(
    client,
    *,
    client_id: str,
    code: str,
    redirect_uri: str,
    verifier: str,
    secret: str | None = None,
):
    data = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    if secret:
        data["client_secret"] = secret
    return client.post("/oauth/token", data=data)
