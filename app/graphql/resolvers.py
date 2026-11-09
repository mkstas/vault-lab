import uuid

from ariadne import MutationType, ObjectType, QueryType
from graphql import GraphQLError
from sqlalchemy import select

from app.audit.service import write_event
from app.core.jwt import create_access_token
from app.core.passwords import WeakPasswordError, hash_password, validate_policy
from app.models.audit_event import AuditEvent
from app.models.o_auth_client import OAuthClient
from app.models.user import User


query = QueryType()
mutation = MutationType()
audit_event_type = ObjectType("AuditEvent")


def _request_ip(info) -> str | None:
    req = info.context["request"]
    return req.client.host if req.client else None


def _request_user_agent(info) -> str | None:
    req = info.context["request"]
    return req.headers.get("user-agent")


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

    return {
        "accessToken": create_access_token(sub=user.id),
        "tokenType": "bearer",
    }


@mutation.field("createClient")
def resolve_create_client(_, info, name, is_confidential):
    db = info.context["db"]
    actor = info.context["user"]

    client = OAuthClient(
        client_id=uuid.uuid4().hex,
        name=name,
        is_confidential=is_confidential,
        redirect_uris=[],
    )
    db.add(client)
    db.flush()

    write_event(
        db,
        "client.created",
        actor_id=actor.id,
        ip=_request_ip(info),
        user_agent=_request_user_agent(info),
        metadata={"client_id": client.client_id, "name": client.name},
        commit=False,
    )
    db.commit()
    db.refresh(client)

    return client


@mutation.field("disableUser")
def resolve_disable_user(_, info, user_id):
    db = info.context["db"]
    actor = info.context["user"]

    try:
        target_id = int(user_id)
    except (TypeError, ValueError):
        raise GraphQLError("Invalid userId")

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
