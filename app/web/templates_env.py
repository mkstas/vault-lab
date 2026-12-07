from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.security.tokens import utcnow
from app.models.user import User
from app.web.csrf import get_csrf_token
from app.web.deps import get_current_web_user
from app.web.flash import pop_flashed_messages

_MONTHS_RU = {
    1: "января",
    2: "февраля",
    3: "марта",
    4: "апреля",
    5: "мая",
    6: "июня",
    7: "июля",
    8: "августа",
    9: "сентября",
    10: "октября",
    11: "ноября",
    12: "декабря",
}

TEMPLATES_DIR = Path(__file__).parent / "templates"


def _to_naive_utc(dt: datetime | str | None) -> datetime | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def datetime_format(value: datetime | str | None) -> str:
    dt = _to_naive_utc(value)
    if dt is None:
        return "—"
    month_name = _MONTHS_RU.get(dt.month, f"{dt.month:02d}")
    return f"{dt.day} {month_name} {dt.year}, {dt.hour:02d}:{dt.minute:02d}"


def humanize_delta(value: datetime | str | None) -> str:
    dt = _to_naive_utc(value)
    if dt is None:
        return "—"
    diff_sec = int((utcnow() - dt).total_seconds())
    if diff_sec < 10:
        return "только что"
    if diff_sec < 60:
        return f"{diff_sec} сек. назад"
    minutes = diff_sec // 60
    if minutes < 60:
        return f"{minutes} мин. назад"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} ч. назад"
    days = hours // 24
    return f"{days} дн. назад"


def mask_secret(value: str | None) -> str:
    if not value:
        return "—"
    if len(value) <= 8:
        return "••••"
    return f"{value[:4]}…{value[-4:]}"


def short_id(value: Any, length: int = 6) -> str:
    text = str(value or "")
    if len(text) <= length * 2 + 1:
        return text
    return f"{text[:length]}…{text[-length:]}"


templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["datetime_format"] = datetime_format
templates.env.filters["humanize"] = humanize_delta
templates.env.filters["mask_secret"] = mask_secret
templates.env.filters["short_id"] = short_id


def get_theme(request: Request) -> str:
    cookie_theme = (request.cookies.get("theme") or "").lower()
    if cookie_theme in {"dark", "light"}:
        return cookie_theme
    session = getattr(request, "session", None)
    sess_theme = (session.get("theme") if session else "") or ""
    if str(sess_theme).lower() in {"dark", "light"}:
        return str(sess_theme).lower()
    return "light"


async def render_page(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    *,
    db: Session | None = None,
    user: User | None = None,
    status_code: int = 200,
    pop_flash: bool = True,
):
    settings = Settings()
    resolved_user = user
    if resolved_user is None and db is not None:
        resolved_user = await get_current_web_user(request, db)
    elif resolved_user is None and hasattr(request.state, "web_user"):
        resolved_user = request.state.web_user

    flashes = pop_flashed_messages(request) if pop_flash else []

    payload: dict[str, Any] = {
        "app_name": settings.app_name,
        "version": settings.app_version,
        "current_user": resolved_user,
        "csrf_token": get_csrf_token(request),
        "theme": get_theme(request),
        "flashed_messages": flashes,
    }
    if context:
        payload.update(context)

    return templates.TemplateResponse(
        request,
        template_name,
        payload,
        status_code=status_code,
    )
