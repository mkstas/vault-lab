from fastapi import Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.config import Settings
from app.core.security.tokens import create_auth_code
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.oauth.utils import add_query_params, request_meta


def complete_authorization(
    db: Session,
    request: Request,
    *,
    user: User,
    client: OAuthClient,
    redirect_uri: str,
    scopes: list[str],
    state: str | None,
    code_challenge: str | None,
    code_challenge_method: str | None,
    nonce: str | None,
    event_type: str,
    extra_metadata: dict | None = None,
) -> RedirectResponse:
    settings = Settings()
    code = create_auth_code(
        db,
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=" ".join(scopes),
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        nonce=nonce,
        settings=settings,
    )

    ip, user_agent = request_meta(request)
    metadata = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "scope": scopes,
        "pkce": bool(code_challenge),
    }
    if extra_metadata:
        metadata.update(extra_metadata)

    write_event(
        db=db,
        event_type=event_type,
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata=metadata,
    )

    params = {"code": code}
    if state:
        params["state"] = str(state)
    return RedirectResponse(
        url=add_query_params(redirect_uri, params),
        status_code=302,
    )
