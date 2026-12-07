from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AuthCode(Base):
    __tablename__ = "auth_codes"

    id:                    Mapped[int]             = mapped_column(Integer, primary_key=True)
    code_hash:             Mapped[str]             = mapped_column(String(64), unique=True, index=True)
    client_id:             Mapped[str]             = mapped_column(String(64), index=True)
    user_id:               Mapped[int]             = mapped_column(ForeignKey("users.id"), index=True)
    redirect_uri:          Mapped[str]             = mapped_column(String(2048))
    scope:                 Mapped[str]             = mapped_column(String(1024), default="")
    code_challenge:        Mapped[str | None]      = mapped_column(String(128), nullable=True)
    code_challenge_method: Mapped[str | None]      = mapped_column(String(10), nullable=True)
    nonce:                 Mapped[str | None]      = mapped_column(String(255), nullable=True)
    expires_at:            Mapped[datetime]        = mapped_column(DateTime)
    used_at:               Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at:            Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
