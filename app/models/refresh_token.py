from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id:                Mapped[int]             = mapped_column(Integer, primary_key=True)
    jti:               Mapped[str]             = mapped_column(String(64), unique=True, index=True)
    family_id:         Mapped[str]             = mapped_column(String(64), index=True)
    token_hash:        Mapped[str]             = mapped_column(String(64), unique=True, index=True)
    user_id:           Mapped[int]             = mapped_column(ForeignKey("users.id"), index=True)
    client_id:         Mapped[str]             = mapped_column(String(64), index=True)
    scope:             Mapped[str]             = mapped_column(String(1024), default="")
    expires_at:        Mapped[datetime]        = mapped_column(DateTime)
    used_at:           Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at:        Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    replaced_by_hash:  Mapped[str | None]      = mapped_column(String(64), nullable=True)
    created_at:        Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
