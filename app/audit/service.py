from sqlalchemy.orm import Session

from app.models.audit_event import AuditEvent

DEFAULT_CLIENT_ID = "web"


def write_event(
    db: Session,
    event_type: str,
    actor_id: int | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    metadata: dict | None = None,
    client_id: str | None = None,
    commit: bool = True,
) -> AuditEvent:
    event = AuditEvent(
        event_type=event_type,
        actor_id=actor_id,
        client_id=client_id or DEFAULT_CLIENT_ID,
        ip=ip,
        user_agent=user_agent,
        metadata_json=metadata or {},
    )

    db.add(event)

    if commit:
        db.commit()
        db.refresh(event)
    else:
        db.flush()

    return event
