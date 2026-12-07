import secrets
import uuid

from ariadne import MutationType, ObjectType, QueryType
from graphql import GraphQLError
from sqlalchemy import select

from app.audit.service import write_event
from app.core.jwt import create_access_token
from app.core.passwords import WeakPasswordError, hash_client_secret, hash_password, validate_policy
from app.core.security.tokens import utcnow
from app.models.audit_event import AuditEvent
from app.models.o_auth_client import OAuthClient
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.models.user_session import UserSession
from app.oauth.utils import SUPPORTED_GRANTS
from app.redis_client import blacklist_family_jtis


query = QueryType()
mutation = MutationType()
audit_event_type = ObjectType("AuditEvent")


def _request_ip(info) -> str | None:
    req = info.context["request"]
    return req.client.host if req.client else None


def _request_user_agent(info) -> str | None:
    req = info.context["request"]
    return req.headers.get("user-agent")


def _parse_int(value, label: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        raise GraphQLError(f"Invalid {label}")


def _find_client(db, client_id) -> OAuthClient | None:
    raw = str(client_id)
    client = db.scalar(select(OAuthClient).where(OAuthClient.client_id == raw))
    if client is None and raw.isdigit():
        client = db.get(OAuthClient, int(raw))
    return client


def _audit_client_event(db, info, event_type: str, client: OAuthClient, metadata: dict) -> None:
    actor = info.context["user"]
    write_event(
        db,
        event_type,
        actor_id=actor.id if actor else None,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        client_id=client.client_id,
        metadata=metadata,
        commit=False,
    )


@query.field("me")
def resolve_me(_, info):
    return info.context["user"]


@query.field("users")
def resolve_users(_, info, search=None, limit=20, offset=0):
    db = info.context["db"]
    stmt = select(User)

    if search:
        stmt = stmt.where(User.email.ilike(f"%{search}%"))

    stmt = stmt.offset(offset).limit(limit)

    return list(db.scalars(stmt).all())


@query.field("clients")
def resolve_clients(_, info):
    db = info.context["db"]

    return list(db.scalars(select(OAuthClient)).all())


@query.field("sessions")
def resolve_sessions(_, info, user_id):
    db = info.context["db"]
    target_id = _parse_int(user_id, "userId")

    stmt = (
        select(UserSession)
        .where(UserSession.user_id == target_id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    )
    return list(db.scalars(stmt).all())


@query.field("refreshTokens")
def resolve_refresh_tokens(_, info, user_id):
    db = info.context["db"]
    target_id = _parse_int(user_id, "userId")

    stmt = (
        select(RefreshToken)
        .where(RefreshToken.user_id == target_id)
        .order_by(RefreshToken.created_at.desc())
    )
    return list(db.scalars(stmt).all())


@query.field("auditEvents")
def resolve_audit_events(_, info, event_type=None, limit=50, offset=0):
    db = info.context["db"]
    stmt = select(AuditEvent)

    if event_type:
        stmt = stmt.where(AuditEvent.event_type == event_type)

    stmt = stmt.order_by(AuditEvent.created_at.desc()).offset(offset).limit(limit)

    return list(db.scalars(stmt).all())


@mutation.field("registerUser")
def resolve_register_user(_, info, email, password):
    db = info.context["db"]
    email = email.lower()

    if db.scalar(select(User).where(User.email == email)) is not None:
        raise GraphQLError("Email is already registered")

    try:
        validate_policy(password, user_inputs=[email])
    except WeakPasswordError as ex:
        raise GraphQLError(str(ex))

    user = User(
        email=email,
        password_hash=hash_password(password),
        is_active=True,
        is_admin=False,
    )
    db.add(user)
    db.flush()

    write_event(
        db,
        "user.created",
        actor_id=user.id,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        metadata={"email": user.email},
        commit=False,
    )
    db.commit()
    db.refresh(user)

    token = create_access_token(sub=user.id)
    return {
        "accessToken": token,
        "tokenType": "bearer",
        "access_token": token,
        "token_type": "bearer",
    }


@mutation.field("createClient")
def resolve_create_client(
    _,
    info,
    name,
    is_confidential,
    scopes=None,
    grant_types=None,
    redirect_uris=None,
):
    db = info.context["db"]
    actor = info.context["user"]

    scopes = list(scopes) if scopes else ["openid", "profile", "email"]
    grant_types = (
        list(grant_types) if grant_types else ["authorization_code", "refresh_token"]
    )
    redirect_uris = list(redirect_uris) if redirect_uris else []

    unknown_grants = [grant for grant in grant_types if grant not in SUPPORTED_GRANTS]
    if unknown_grants:
        raise GraphQLError(f"Unsupported grant types: {', '.join(unknown_grants)}")

    client_secret = None
    hashed_secret = None
    if is_confidential:
        client_secret = secrets.token_urlsafe(48)
        hashed_secret = hash_client_secret(client_secret)

    client = OAuthClient(
        client_id=uuid.uuid4().hex,
        name=name,
        is_confidential=is_confidential,
        hashed_secret=hashed_secret,
        redirect_uris=redirect_uris,
        scopes=scopes,
        grant_types=grant_types,
        is_active=True,
    )
    db.add(client)
    db.flush()

    client.client_secret = client_secret

    write_event(
        db,
        "client.created",
        actor_id=actor.id,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        client_id=client.client_id,
        metadata={
            "client_id": client.client_id,
            "name": client.name,
            "is_confidential": client.is_confidential,
            "scopes": scopes,
            "grant_types": grant_types,
            "redirect_uris": redirect_uris,
        },
        commit=False,
    )
    db.commit()
    db.refresh(client)
    client.client_secret = client_secret

    return client


@mutation.field("rotateClientSecret")
def resolve_rotate_client_secret(_, info, client_id):
    db = info.context["db"]
    client = _find_client(db, client_id)
    if client is None:
        raise GraphQLError("Client not found")

    secret = secrets.token_urlsafe(48)
    client.hashed_secret = hash_client_secret(secret)
    client.updated_at = utcnow()

    _audit_client_event(
        db,
        info,
        "client.secret_rotated",
        client,
        {"client_id": client.client_id},
    )
    db.commit()

    return {
        "clientId": client.client_id,
        "clientSecret": secret,
        "client_id": client.client_id,
        "client_secret": secret,
    }


@mutation.field("enableClient")
def resolve_enable_client(_, info, client_id):
    db = info.context["db"]
    client = _find_client(db, client_id)
    if client is None:
        raise GraphQLError("Client not found")

    client.is_active = True
    client.updated_at = utcnow()

    _audit_client_event(db, info, "client.enabled", client, {"client_id": client.client_id})
    db.commit()
    db.refresh(client)
    return client


@mutation.field("disableClient")
def resolve_disable_client(_, info, client_id):
    db = info.context["db"]
    client = _find_client(db, client_id)
    if client is None:
        raise GraphQLError("Client not found")

    client.is_active = False
    client.updated_at = utcnow()

    _audit_client_event(db, info, "client.disabled", client, {"client_id": client.client_id})
    db.commit()
    db.refresh(client)
    return client


@mutation.field("revokeUserSessions")
async def resolve_revoke_user_sessions(_, info, user_id):
    db = info.context["db"]
    target_id = _parse_int(user_id, "userId")
    now = utcnow()

    sessions = list(
        db.scalars(
            select(UserSession).where(
                UserSession.user_id == target_id,
                UserSession.revoked_at.is_(None),
            )
        ).all()
    )
    refresh_rows = list(
        db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == target_id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
    )

    family_ids = {row.family_id for row in refresh_rows}
    family_ids.update(session.family_id for session in sessions)

    for row in refresh_rows:
        row.revoked_at = now
    for session in sessions:
        session.revoked_at = now

    for family_id in family_ids:
        await blacklist_family_jtis(family_id)

    write_event(
        db,
        "session.revoked",
        actor_id=info.context["user"].id if info.context.get("user") else None,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        metadata={
            "target_user_id": target_id,
            "sessions": len(sessions),
            "refresh_tokens": len(refresh_rows),
            "families": list(family_ids),
        },
        commit=False,
    )
    db.commit()

    return len(sessions)


@mutation.field("disableUser")
def resolve_disable_user(_, info, user_id):
    db = info.context["db"]
    actor = info.context["user"]

    target_id = _parse_int(user_id, "userId")
    target = db.get(User, target_id)

    if target is None:
        raise GraphQLError("User not found")

    target.is_active = False

    write_event(
        db,
        "user.disabled",
        actor_id=actor.id,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        metadata={"target_user_id": target.id, "email": target.email},
        commit=False,
    )
    db.commit()
    db.refresh(target)

    return target


@audit_event_type.field("metadata")
def resolve_audit_metadata(event, info):
    return event.metadata_json
