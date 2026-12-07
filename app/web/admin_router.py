import csv
import io
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.core.security.passwords import hash_client_secret
from app.core.security.tokens import utcnow
from app.db.db import get_session
from app.models.audit_event import AuditEvent
from app.models.o_auth_client import OAuthClient
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.models.user_session import UserSession
from app.models.web_session import WebSession
from app.oauth.utils import request_meta
from app.redis_client import blacklist_family_jtis
from app.web.csrf import csrf_protect
from app.web.deps import require_admin_web
from app.web.flash import flash
from app.web.forms import ClientForm
from app.web.templates_env import render_page, templates

router = APIRouter(prefix="/web/admin", tags=["web-admin"])

SECRET_FLASH_KEY = "_one_time_client_secret"


def _compute_stats(db: Session) -> dict:
    now = utcnow()
    since_24h = now - timedelta(hours=24)

    users_count = int(db.scalar(select(func.count(User.id))) or 0)
    clients_count = int(db.scalar(select(func.count(OAuthClient.id))) or 0)
    active_web_sessions = int(
        db.scalar(
            select(func.count(WebSession.session_id)).where(WebSession.revoked_at.is_(None))
        )
        or 0
    )
    active_oauth_sessions = int(
        db.scalar(
            select(func.count(UserSession.id)).where(UserSession.revoked_at.is_(None))
        )
        or 0
    )
    events_24h = int(
        db.scalar(
            select(func.count(AuditEvent.id)).where(AuditEvent.created_at >= since_24h)
        )
        or 0
    )

    daily_counts: list[dict] = []
    for day_offset in range(6, -1, -1):
        day_start = (now - timedelta(days=day_offset)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        day_end = day_start + timedelta(days=1)
        cnt = int(
            db.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.event_type == "user.login.success",
                    AuditEvent.created_at >= day_start,
                    AuditEvent.created_at < day_end,
                )
            )
            or 0
        )
        daily_counts.append({"label": day_start.strftime("%d.%m"), "count": cnt})

    return {
        "users_count": users_count,
        "clients_count": clients_count,
        "active_sessions": active_web_sessions + active_oauth_sessions,
        "active_web_sessions": active_web_sessions,
        "active_oauth_sessions": active_oauth_sessions,
        "events_24h": events_24h,
        "weekly_logins": daily_counts,
    }


def _build_sparkline_svg(points: list[int]) -> str:
    width = 360
    height = 72
    pad = 8
    if not points:
        return f'<svg viewBox="0 0 {width} {height}" class="sparkline"></svg>'
    max_val = max(points)
    if max_val <= 0:
        y_mid = height // 2
        return (
            f'<svg viewBox="0 0 {width} {height}" class="sparkline" aria-label="Логины за 7 дней">'
            f'<line x1="{pad}" y1="{y_mid}" x2="{width - pad}" y2="{y_mid}" '
            f'stroke="currentColor" stroke-opacity="0.35" stroke-width="2" />'
            f"</svg>"
        )
    step_x = (width - 2 * pad) / max(len(points) - 1, 1)
    coords: list[str] = []
    circles: list[str] = []
    for idx, val in enumerate(points):
        x = pad + idx * step_x
        norm = val / max_val
        y = height - pad - norm * (height - 2 * pad)
        coords.append(f"{x:.1f},{y:.1f}")
        circles.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="currentColor" />')
    polyline = f'<polyline fill="none" stroke="currentColor" stroke-width="2.5" points="{" ".join(coords)}" />'
    return (
        f'<svg viewBox="0 0 {width} {height}" class="sparkline" aria-label="Логины за 7 дней">'
        f"{polyline}{''.join(circles)}</svg>"
    )


@router.get("")
async def admin_dashboard(
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    stats = _compute_stats(db)
    sparkline_svg = _build_sparkline_svg([item["count"] for item in stats["weekly_logins"]])
    recent_events = list(
        db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(8)).all()
    )
    return await render_page(
        request,
        "admin/dashboard.html",
        {
            "stats": stats,
            "sparkline_svg": sparkline_svg,
            "recent_events": recent_events,
        },
        db=db,
        user=admin_user,
    )


@router.get("/stats")
async def admin_stats_json(
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    _ = admin_user
    return JSONResponse(_compute_stats(db))


@router.get("/users")
async def admin_users(
    request: Request,
    q: str | None = None,
    page: int = 1,
    partial: int = 0,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    page = max(1, page)
    per_page = 15
    query_str = (q or "").strip()

    filters = []
    if query_str:
        filters.append(User.email.ilike(f"%{query_str}%"))

    total = int(
        db.scalar(select(func.count(User.id)).where(*filters)) or 0
    )
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)

    users_list = list(
        db.scalars(
            select(User)
            .where(*filters)
            .order_by(User.id.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        ).all()
    )

    if partial:
        html = templates.get_template("admin/_users_table.html").render(
            {
                "request": request,
                "users": users_list,
                "page": page,
                "total_pages": total_pages,
                "total": total,
                "q": query_str,
            }
        )
        return JSONResponse({"html": html, "total": total, "page": page})

    return await render_page(
        request,
        "admin/users.html",
        {
            "users": users_list,
            "page": page,
            "total_pages": total_pages,
            "total": total,
            "q": query_str,
        },
        db=db,
        user=admin_user,
    )


@router.get("/users/{user_id}")
async def admin_user_detail(
    user_id: int,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    web_sessions = list(
        db.scalars(
            select(WebSession)
            .where(WebSession.user_id == target.id, WebSession.revoked_at.is_(None))
            .order_by(WebSession.last_seen_at.desc())
        ).all()
    )
    oauth_sessions = list(
        db.scalars(
            select(UserSession)
            .where(UserSession.user_id == target.id, UserSession.revoked_at.is_(None))
            .order_by(UserSession.last_seen_at.desc())
        ).all()
    )
    user_events = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.actor_id == target.id)
            .order_by(AuditEvent.created_at.desc())
            .limit(30)
        ).all()
    )

    return await render_page(
        request,
        "admin/user_detail.html",
        {
            "target_user": target,
            "web_sessions": web_sessions,
            "oauth_sessions": oauth_sessions,
            "user_events": user_events,
        },
        db=db,
        user=admin_user,
    )


@router.post("/users/{user_id}/toggle-active", dependencies=[Depends(csrf_protect)])
async def admin_toggle_user_active(
    user_id: int,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    ip, user_agent = request_meta(request)
    target.is_active = not target.is_active
    event_type = "admin.user.enabled" if target.is_active else "admin.user.disabled"

    write_event(
        db=db,
        event_type=event_type,
        actor_id=admin_user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={"target_user_id": target.id, "email": target.email, "is_active": target.is_active},
        commit=False,
    )
    db.commit()

    flash(
        request,
        f"Пользователь {target.email} {'разблокирован' if target.is_active else 'заблокирован'}.",
        "success",
    )
    return RedirectResponse(url=f"/web/admin/users/{target.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/revoke-sessions", dependencies=[Depends(csrf_protect)])
async def admin_revoke_user_sessions(
    user_id: int,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    now = utcnow()
    web_sessions = list(
        db.scalars(
            select(WebSession).where(WebSession.user_id == target.id, WebSession.revoked_at.is_(None))
        ).all()
    )
    oauth_sessions = list(
        db.scalars(
            select(UserSession).where(UserSession.user_id == target.id, UserSession.revoked_at.is_(None))
        ).all()
    )
    refresh_rows = list(
        db.scalars(
            select(RefreshToken).where(RefreshToken.user_id == target.id, RefreshToken.revoked_at.is_(None))
        ).all()
    )

    families = {s.family_id for s in oauth_sessions} | {r.family_id for r in refresh_rows}
    for s in web_sessions:
        s.revoked_at = now
    for s in oauth_sessions:
        s.revoked_at = now
    for r in refresh_rows:
        r.revoked_at = now

    for fam in families:
        await blacklist_family_jtis(fam)

    ip, user_agent = request_meta(request)
    write_event(
        db=db,
        event_type="admin.user.sessions_revoked",
        actor_id=admin_user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={
            "target_user_id": target.id,
            "web_sessions": len(web_sessions),
            "oauth_sessions": len(oauth_sessions),
        },
        commit=False,
    )
    db.commit()

    flash(
        request,
        f"Завершено сессий: {len(web_sessions) + len(oauth_sessions)}.",
        "success",
    )
    return RedirectResponse(url=f"/web/admin/users/{target.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/clients")
async def admin_clients(
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    clients = list(db.scalars(select(OAuthClient).order_by(OAuthClient.id.desc())).all())
    return await render_page(
        request,
        "admin/clients.html",
        {"clients": clients},
        db=db,
        user=admin_user,
    )


@router.get("/clients/new")
async def admin_client_new_get(
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    return await render_page(
        request,
        "admin/client_new.html",
        {"form": ClientForm(), "errors": {}},
        db=db,
        user=admin_user,
    )


@router.post("/clients/new", dependencies=[Depends(csrf_protect)])
async def admin_client_new_post(
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    form_data = await request.form()
    form, errors = ClientForm.from_form_data(form_data)
    if errors:
        return await render_page(
            request,
            "admin/client_new.html",
            {"form": form, "errors": errors},
            db=db,
            user=admin_user,
            status_code=status.HTTP_200_OK,
        )

    raw_secret = secrets.token_urlsafe(36) if form.is_confidential else None
    hashed_secret = hash_client_secret(raw_secret) if raw_secret else None

    client = OAuthClient(
        client_id=uuid.uuid4().hex,
        name=form.name,
        is_confidential=form.is_confidential,
        hashed_secret=hashed_secret,
        redirect_uris=form.redirect_uris,
        scopes=form.scopes,
        grant_types=form.grant_types,
        is_active=True,
    )
    db.add(client)
    db.flush()

    ip, user_agent = request_meta(request)
    write_event(
        db=db,
        event_type="admin.client.created",
        actor_id=admin_user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={"name": client.name, "is_confidential": client.is_confidential},
        commit=False,
    )
    db.commit()

    if raw_secret:
        request.session[SECRET_FLASH_KEY] = {
            "client_id": client.client_id,
            "secret": raw_secret,
        }
    flash(request, f"OAuth-клиент «{client.name}» создан.", "success")
    return RedirectResponse(url=f"/web/admin/clients/{client.client_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/clients/{client_id}")
async def admin_client_detail(
    client_id: str,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    client = db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found")

    revealed_secret: str | None = None
    secret_payload = request.session.pop(SECRET_FLASH_KEY, None)
    if isinstance(secret_payload, dict) and secret_payload.get("client_id") == client.client_id:
        revealed_secret = secret_payload.get("secret")

    return await render_page(
        request,
        "admin/client_detail.html",
        {"client": client, "revealed_secret": revealed_secret},
        db=db,
        user=admin_user,
    )


@router.post("/clients/{client_id}/rotate-secret", dependencies=[Depends(csrf_protect)])
async def admin_rotate_client_secret(
    client_id: str,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    client = db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found")

    new_secret = secrets.token_urlsafe(36)
    client.hashed_secret = hash_client_secret(new_secret)
    client.is_confidential = True
    client.updated_at = utcnow()

    ip, user_agent = request_meta(request)
    write_event(
        db=db,
        event_type="admin.client.secret_rotated",
        actor_id=admin_user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={"client_id": client.client_id},
        commit=False,
    )
    db.commit()

    request.session[SECRET_FLASH_KEY] = {
        "client_id": client.client_id,
        "secret": new_secret,
    }
    flash(request, "Секрет клиента обновлён. Сохраните его сейчас.", "warning")
    return RedirectResponse(url=f"/web/admin/clients/{client.client_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/clients/{client_id}/toggle-active", dependencies=[Depends(csrf_protect)])
async def admin_toggle_client_active(
    client_id: str,
    request: Request,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    client = db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found")

    client.is_active = not client.is_active
    client.updated_at = utcnow()
    event_type = "admin.client.enabled" if client.is_active else "admin.client.disabled"

    ip, user_agent = request_meta(request)
    write_event(
        db=db,
        event_type=event_type,
        actor_id=admin_user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={"client_id": client.client_id, "is_active": client.is_active},
        commit=False,
    )
    db.commit()

    flash(
        request,
        f"Клиент «{client.name}» {'включён' if client.is_active else 'отключён'}.",
        "success",
    )
    return RedirectResponse(url=f"/web/admin/clients/{client.client_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/audit")
async def admin_audit(
    request: Request,
    event_type: str | None = None,
    actor_id: str | None = None,
    ip: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    page: int = 1,
    format: str | None = None,
    db: Session = Depends(get_session),
    admin_user: User = Depends(require_admin_web),
):
    filters = []
    ev_type = (event_type or "").strip()
    actor_raw = (actor_id or "").strip()
    ip_raw = (ip or "").strip()

    if ev_type:
        filters.append(AuditEvent.event_type.ilike(f"%{ev_type}%"))
    if actor_raw.isdigit():
        filters.append(AuditEvent.actor_id == int(actor_raw))
    if ip_raw:
        filters.append(AuditEvent.ip.ilike(f"%{ip_raw}%"))
    if date_from:
        try:
            filters.append(AuditEvent.created_at >= utcnow().fromisoformat(date_from))
        except ValueError:
            pass
    if date_to:
        try:
            filters.append(AuditEvent.created_at <= utcnow().fromisoformat(date_to))
        except ValueError:
            pass

    if format == "csv":
        def _csv_stream():
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "created_at", "event_type", "actor_id", "client_id", "ip", "user_agent"])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

            rows_iter = db.scalars(
                select(AuditEvent).where(*filters).order_by(AuditEvent.created_at.desc())
            )
            for ev in rows_iter:
                writer.writerow(
                    [
                        ev.id,
                        ev.created_at.isoformat() if ev.created_at else "",
                        ev.event_type,
                        ev.actor_id or "",
                        ev.client_id or "",
                        ev.ip or "",
                        ev.user_agent or "",
                    ]
                )
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate(0)

        return StreamingResponse(
            _csv_stream(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vault_audit.csv"'},
        )

    page = max(1, page)
    per_page = 25
    total = int(db.scalar(select(func.count(AuditEvent.id)).where(*filters)) or 0)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)

    events = list(
        db.scalars(
            select(AuditEvent)
            .where(*filters)
            .order_by(AuditEvent.created_at.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        ).all()
    )

    return await render_page(
        request,
        "admin/audit.html",
        {
            "events": events,
            "page": page,
            "total_pages": total_pages,
            "total": total,
            "filters": {
                "event_type": ev_type,
                "actor_id": actor_raw,
                "ip": ip_raw,
                "date_from": date_from or "",
                "date_to": date_to or "",
            },
        },
        db=db,
        user=admin_user,
    )
