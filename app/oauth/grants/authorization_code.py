from fastapi import Request
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.config import Settings
from app.core.security.pkce import verify_pkce
from app.core.security.tokens import find_auth_code, utcnow
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.oauth.errors import OAuthError
from app.oauth.service import issue_user_tokens
from app.oauth.utils import parse_scopes, request_meta


async def handle(db: Session, request: Request, form: dict, client: OAuthClient) -> dict:
    settings = Settings()
    raw_code = form.get("code") or ""
    redirect_uri = form.get("redirect_uri") or ""
    code_verifier = form.get("code_verifier")

    if not raw_code or not redirect_uri:
        raise OAuthError("invalid_request", "code and redirect_uri are required")

    auth_code = find_auth_code(db, raw_code)
    if auth_code is None:
        raise OAuthError("invalid_grant", "Unknown authorization code")

    ip, user_agent = request_meta(request)

    if auth_code.used_at is not None:
        write_event(
            db,
            "auth_code.reuse_detected",
            actor_id=auth_code.user_id,
            ip=ip,
            user_agent=user_agent,
            client_id=client.client_id,
            metadata={
                "client_id": client.client_id,
                "user_id": auth_code.user_id,
                "redirect_uri": auth_code.redirect_uri,
            },
        )
        raise OAuthError("invalid_grant", "Authorization code has already been used")

    if auth_code.expires_at < utcnow():
        raise OAuthError("invalid_grant", "Authorization code has expired")

    if auth_code.client_id != client.client_id:
        raise OAuthError("invalid_grant", "Authorization code was issued to another client")

    if auth_code.redirect_uri != redirect_uri:
        raise OAuthError("invalid_grant", "redirect_uri does not match")

    if auth_code.code_challenge:
        if not code_verifier:
            raise OAuthError("invalid_grant", "code_verifier is required")
        method = auth_code.code_challenge_method or "S256"
        if not verify_pkce(code_verifier, auth_code.code_challenge, method):
            raise OAuthError("invalid_grant", "PKCE verification failed")
    elif settings.pkce_required_for_public and not client.is_confidential:
        raise OAuthError("invalid_grant", "PKCE is required for public clients")

    scopes = parse_scopes(auth_code.scope)
    allowed = set(client.scopes or [])
    if any(scope not in allowed for scope in scopes):
        raise OAuthError("invalid_scope", "Authorization code contains disallowed scopes")

    user = db.get(User, auth_code.user_id)
    if user is None or not user.is_active:
        raise OAuthError("invalid_grant", "Resource owner is not available")

    auth_code.used_at = utcnow()

    issued = await issue_user_tokens(
        db,
        request,
        user=user,
        client=client,
        scopes=scopes,
        include_refresh=True,
        include_id_token=True,
        nonce=auth_code.nonce,
    )

    write_event(
        db,
        "token.issued",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "grant_type": "authorization_code",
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
