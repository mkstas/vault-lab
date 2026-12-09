from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class UserSession(Base):
    __tablename__ = "user_sessions"

    id:           Mapped[int]             = mapped_column(Integer, primary_key=True)
    user_id:      Mapped[int]             = mapped_column(ForeignKey("users.id"), index=True)
    client_id:    Mapped[str]             = mapped_column(String(64), index=True)
    family_id:    Mapped[str]             = mapped_column(String(64), unique=True, index=True)
    ip:           Mapped[str | None]      = mapped_column(String(64), nullable=True)
    user_agent:   Mapped[str | None]      = mapped_column(String(512), nullable=True)
    created_at:   Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
    last_seen_at: Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
    revoked_at:   Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
