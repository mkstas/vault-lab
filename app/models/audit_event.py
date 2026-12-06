from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id:            Mapped[int]         = mapped_column(Integer, primary_key=True)
    event_type:    Mapped[str]         = mapped_column(String, index=True)
    actor_id:      Mapped[int | None]  = mapped_column(ForeignKey("users.id"), nullable=True)
    client_id:     Mapped[str | None]  = mapped_column(String, nullable=True)
    ip:            Mapped[str | None]  = mapped_column(String, nullable=True)
    user_agent:    Mapped[str | None]  = mapped_column(String, nullable=True)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at:    Mapped[datetime]    = mapped_column(DateTime, server_default=func.now())
