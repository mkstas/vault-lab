import secrets
from datetime import timedelta
from urllib.parse import quote, urlsplit

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.security.tokens import utcnow
from app.db.db import get_session
from app.models.user import User
from app.models.web_session import WebSession
from app.oauth.utils import request_meta

WEB_SESSION_ID_KEY = "_web_session_id"
WEB_USER_ID_KEY = "user_id"


class WebRedirectException(Exception):
    def __init__(self, location: str, status_code: int = status.HTTP_303_SEE_OTHER):
        super().__init__(location)
        self.location = location
        self.status_code = status_code


def sanitize_next_url(next_url: str | None, default: str = "/web/account") -> str:
    if not next_url:
        return default
    candidate = next_url.strip()
    if not candidate.startswith("/"):
        return default
    if candidate.startswith("//") or "\\" in candidate:
        return default
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc:
        return default
    path = parsed.path or ""
    if path.startswith("/web/") or path == "/web" or path == "/oauth/authorize":
        return candidate
    return default


def build_login_redirect(request: Request, target_path: str | None = None) -> RedirectResponse:
    raw_target = target_path
    if raw_target is None:
        query = f"?{request.url.query}" if request.url.query else ""
        raw_target = f"{request.url.path}{query}"
    safe_next = sanitize_next_url(raw_target, default="/web/account")
    location = f"/web/login?next={quote(safe_next, safe='/?=&')}"
    return RedirectResponse(url=location, status_code=status.HTTP_303_SEE_OTHER)


def create_web_session(
    db: Session,
    *,
    user: User,
    request: Request,
    commit: bool = True,
) -> WebSession:
    ip, user_agent = request_meta(request)
    now = utcnow()
    session_id = secrets.token_hex(32)
    row = WebSession(
        session_id=session_id,
        user_id=user.id,
        ip=ip,
        user_agent=user_agent,
        created_at=now,
        last_seen_at=now,
        revoked_at=None,
    )
    db.add(row)
    if commit:
        db.commit()
        db.refresh(row)
    else:
        db.flush()

    request.session[WEB_SESSION_ID_KEY] = session_id
    request.session[WEB_USER_ID_KEY] = user.id
    return row


def revoke_current_web_session(db: Session, request: Request) -> None:
    session = getattr(request, "session", None)
    if session is None:
        return
    session_id = session.get(WEB_SESSION_ID_KEY)
    if session_id:
        row = db.get(WebSession, session_id)
        if row is not None and row.revoked_at is None:
            row.revoked_at = utcnow()
            db.commit()
    session.pop(WEB_SESSION_ID_KEY, None)
    session.pop(WEB_USER_ID_KEY, None)


def get_active_web_session_id(request: Request) -> str | None:
    session = getattr(request, "session", None)
    if not session:
        return None
    val = session.get(WEB_SESSION_ID_KEY)
    return val if isinstance(val, str) and val else None


async def get_current_web_user(
    request: Request,
    db: Session = Depends(get_session),
) -> User | None:
    if hasattr(request.state, "web_user_resolved"):
        return request.state.web_user

    settings = Settings()
    session = getattr(request, "session", None)
    session_id = get_active_web_session_id(request)

    if not session_id:
        request.state.web_user = None
        request.state.web_session = None
        request.state.web_user_resolved = True
        return None

    web_session = db.get(WebSession, session_id)
    now = utcnow()
    ttl = timedelta(minutes=settings.session_ttl_min)

    if (
        web_session is None
        or web_session.revoked_at is not None
        or (web_session.last_seen_at + ttl) < now
    ):
        if session is not None:
            session.pop(WEB_SESSION_ID_KEY, None)
            session.pop(WEB_USER_ID_KEY, None)
        request.state.web_user = None
        request.state.web_session = None
        request.state.web_user_resolved = True
        return None

    user = db.get(User, web_session.user_id)
    if user is None or not user.is_active:
        web_session.revoked_at = now
        db.commit()
        if session is not None:
            session.pop(WEB_SESSION_ID_KEY, None)
            session.pop(WEB_USER_ID_KEY, None)
        request.state.web_user = None
        request.state.web_session = None
        request.state.web_user_resolved = True
        return None

    web_session.last_seen_at = now
    ip, _ = request_meta(request)
    if ip:
        web_session.ip = ip
    db.commit()

    if session is not None:
        session[WEB_USER_ID_KEY] = user.id

    request.state.web_user = user
    request.state.web_session = web_session
    request.state.web_user_resolved = True
    return user


async def require_web_user(
    request: Request,
    user: User | None = Depends(get_current_web_user),
) -> User:
    if user is None:
        raise WebRedirectException(build_login_redirect(request).headers["location"])
    return user


async def require_admin_web(
    request: Request,
    user: User | None = Depends(get_current_web_user),
) -> User:
    if user is None:
        raise WebRedirectException(build_login_redirect(request).headers["location"])
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required",
        )
    return user
