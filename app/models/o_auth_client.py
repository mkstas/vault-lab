from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, JSON, String, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class OAuthClient(Base):
    __tablename__ = "o_auth_clients"

    id:              Mapped[int]              = mapped_column(Integer, primary_key=True)
    client_id:       Mapped[str]              = mapped_column(String, unique=True)
    name:            Mapped[str]              = mapped_column(String)
    is_confidential: Mapped[bool]             = mapped_column(Boolean)
    hashed_secret:   Mapped[str | None]       = mapped_column(String(255), nullable=True)
    redirect_uris:   Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    scopes:          Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    grant_types:     Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    is_active:       Mapped[bool]             = mapped_column(Boolean, default=True, server_default=true())
    created_at:      Mapped[datetime]         = mapped_column(DateTime, server_default=func.now())
    updated_at:      Mapped[datetime]         = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now()
    )
