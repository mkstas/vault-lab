from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.core.security.passwords import verify_password
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.oauth.errors import OAuthError
from app.oauth.service import issue_user_tokens
from app.oauth.utils import request_meta, resolve_scopes


async def handle(db: Session, request: Request, form: dict, client: OAuthClient) -> dict:
    username = (form.get("username") or "").strip().lower()
    password = form.get("password") or ""

    if not username or not password:
        raise OAuthError("invalid_request", "username and password are required")

    user = db.scalar(select(User).where(User.email == username))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        raise OAuthError("invalid_grant", "Invalid resource owner credentials")

    scopes = resolve_scopes(client, form.get("scope"))
    issued = await issue_user_tokens(
        db,
        request,
        user=user,
        client=client,
        scopes=scopes,
        include_refresh=True,
        include_id_token=True,
    )

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "token.issued",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "grant_type": "password",
            "client_id": client.client_id,
            "user_id": user.id,
            "family_id": issued.family_id,
            "jti": issued.access_jti,
            "scope": scopes,
        },
        commit=False,
    )
    db.commit()

    return issued.response
