from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class UserConsent(Base):
    __tablename__ = "user_consents"
    __table_args__ = (
        UniqueConstraint("user_id", "client_id", name="uq_user_consents_user_client"),
    )

    id:         Mapped[int]             = mapped_column(Integer, primary_key=True)
    user_id:    Mapped[int]             = mapped_column(ForeignKey("users.id"), index=True)
    client_id:  Mapped[str]             = mapped_column(String(64), index=True)
    scope:      Mapped[str]             = mapped_column(String(1024), default="")
    created_at: Mapped[datetime]        = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime]        = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
