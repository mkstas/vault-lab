from sqlalchemy import JSON, DateTime, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id:            Mapped[int]         = mapped_column(Integer, primary_key=True)
    event_type:    Mapped[str]         = mapped_column(String, index=True)
    actor_id:      Mapped[int | None]  = mapped_column(Integer, nullable=True)
    client_id:     Mapped[str]         = mapped_column(String)
    ip:            Mapped[str | None]  = mapped_column(String, nullable=True)
    user_agent:    Mapped[str | None]  = mapped_column(String, nullable=True)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at:    Mapped[bool]        = mapped_column(DateTime, server_default=func.now())
