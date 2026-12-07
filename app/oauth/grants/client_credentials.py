from fastapi import Request
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.models.o_auth_client import OAuthClient
from app.oauth.errors import OAuthError
from app.oauth.service import issue_client_access_token
from app.oauth.utils import request_meta, resolve_scopes


async def handle(db: Session, request: Request, form: dict, client: OAuthClient) -> dict:
    if not client.is_confidential:
        raise OAuthError(
            "unauthorized_client",
            "client_credentials is allowed only for confidential clients",
        )

    scopes = resolve_scopes(client, form.get("scope"))
    issued = await issue_client_access_token(
        client=client,
        scopes=scopes,
        request=request,
    )

    ip, user_agent = request_meta(request)
    write_event(
        db,
        "token.issued",
        actor_id=None,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "grant_type": "client_credentials",
            "client_id": client.client_id,
            "jti": issued.access_jti,
            "scope": scopes,
        },
        commit=False,
    )
    db.commit()

    return issued.response
