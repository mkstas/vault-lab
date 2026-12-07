import base64
from urllib.parse import unquote

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security.passwords import verify_client_secret
from app.models.o_auth_client import OAuthClient
from app.oauth.errors import OAuthError


def _basic_credentials(request: Request) -> tuple[str | None, str | None]:
    header = request.headers.get("authorization")
    if not header:
        return None, None

    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None, None

    try:
        decoded = base64.b64decode(encoded).decode("utf-8")
        client_id, _, client_secret = decoded.partition(":")
        return unquote(client_id), unquote(client_secret)
    except Exception:
        return None, None


def find_client(db: Session, client_id: str | None) -> OAuthClient | None:
    if not client_id:
        return None
    return db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))


def authenticate_client(
    db: Session,
    request: Request,
    form: dict,
    *,
    require_confidential: bool = False,
) -> OAuthClient:
    basic_id, basic_secret = _basic_credentials(request)
    client_id = form.get("client_id") or basic_id
    client_secret = form.get("client_secret") or basic_secret

    if not client_id:
        raise OAuthError("invalid_request", "client_id is required")

    client = find_client(db, client_id)

    if client is None or not client.is_active:
        raise OAuthError("invalid_client", "Unknown or disabled client", status_code=401)

    if client.is_confidential:
        if not client_secret or not client.hashed_secret:
            raise OAuthError("invalid_client", "Client secret is required", status_code=401)
        if not verify_client_secret(client_secret, client.hashed_secret):
            raise OAuthError("invalid_client", "Invalid client secret", status_code=401)

    if require_confidential and not client.is_confidential:
        raise OAuthError(
            "unauthorized_client",
            "This endpoint is available only for confidential clients",
            status_code=401,
        )

    return client


def assert_grant_allowed(client: OAuthClient, grant_type: str) -> None:
    if grant_type not in (client.grant_types or []):
        raise OAuthError(
            "unauthorized_client",
            f"Client is not allowed to use grant_type={grant_type}",
        )
