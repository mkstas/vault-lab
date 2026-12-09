from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class WebSession(Base):
    __tablename__ = "web_sessions"

    session_id:   Mapped[str]             = mapped_column(String(128), primary_key=True)
    user_id:      Mapped[int]             = mapped_column(ForeignKey("users.id"), index=True)
    ip:           Mapped[str | None]      = mapped_column(String(64), nullable=True)
    user_agent:   Mapped[str | None]      = mapped_column(String(512), nullable=True)
    created_at:   Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
    last_seen_at: Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
    revoked_at:   Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
