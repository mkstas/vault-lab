from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from user_agents import parse as parse_user_agent

from app.audit.service import write_event
from app.core.security.passwords import (
    WeakPasswordError,
    hash_password,
    validate_policy,
    verify_password,
)
from app.core.security.tokens import utcnow
from app.db.db import get_session
from app.models.o_auth_client import OAuthClient
from app.models.user import User
from app.models.web_session import WebSession
from app.oauth.consents import list_active_consents, revoke_consent
from app.oauth.scopes import describe_scope
from app.oauth.utils import parse_scopes, request_meta
from app.web.csrf import csrf_protect
from app.web.deps import (
    create_web_session,
    get_active_web_session_id,
    get_current_web_user,
    require_web_user,
    revoke_current_web_session,
    sanitize_next_url,
)
from app.web.flash import flash
from app.web.forms import ChangePasswordForm, LoginForm, RegisterForm
from app.web.templates_env import render_page

router = APIRouter(prefix="/web", tags=["web"])


def _format_device(ua_string: str | None) -> str:
    if not ua_string:
        return "Неизвестное устройство"
    ua = parse_user_agent(ua_string)
    browser = ua.browser.family if ua.browser.family and ua.browser.family != "Other" else "Браузер"
    if ua.browser.version_string:
        browser = f"{browser} {ua.browser.version_string.split('.')[0]}"
    os_name = ua.os.family if ua.os.family and ua.os.family != "Other" else "ОС"
    if ua.os.version_string:
        os_name = f"{os_name} {ua.os.version_string}"
    return f"{browser} на {os_name}"


@router.get("/login")
async def login_get(
    request: Request,
    next: str | None = None,
    db: Session = Depends(get_session),
    current_user: User | None = Depends(get_current_web_user),
):
    safe_next = sanitize_next_url(next, default="/web/account")
    if current_user is not None and next:
        return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)

    form = LoginForm(next_url=safe_next if next else "")
    return await render_page(
        request,
        "auth/login.html",
        {"form": form, "errors": {}, "next_url": safe_next if next else ""},
        db=db,
        user=current_user,
    )


@router.post("/login", dependencies=[Depends(csrf_protect)])
async def login_post(
    request: Request,
    db: Session = Depends(get_session),
):
    form_data = await request.form()
    form, errors = LoginForm.from_form_data(form_data)
    safe_next = sanitize_next_url(form.next_url, default="/web/account")

    if errors:
        return await render_page(
            request,
            "auth/login.html",
            {"form": form, "errors": errors, "next_url": form.next_url},
            db=db,
            status_code=status.HTTP_200_OK,
        )

    ip, user_agent = request_meta(request)
    user = db.scalar(select(User).where(User.email == form.email))

    if user is None or not user.is_active or not verify_password(form.password, user.password_hash):
        if user is not None:
            reason = "inactive" if not user.is_active else "bad_password"
            write_event(
                db=db,
                event_type="user.login.failure",
                actor_id=user.id,
                ip=ip,
                user_agent=user_agent,
                metadata={"email": user.email, "reason": reason, "channel": "web"},
            )
        return await render_page(
            request,
            "auth/login.html",
            {
                "form": form,
                "errors": {"__all__": ["Неверный email или пароль"]},
                "next_url": form.next_url,
            },
            db=db,
            status_code=status.HTTP_200_OK,
        )

    create_web_session(db, user=user, request=request, commit=False)
    write_event(
        db=db,
        event_type="user.login.success",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={"email": user.email, "channel": "web"},
        commit=False,
    )
    db.commit()

    flash(request, "Добро пожаловать!", "success")
    return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/register")
async def register_get(
    request: Request,
    db: Session = Depends(get_session),
    current_user: User | None = Depends(get_current_web_user),
):
    return await render_page(
        request,
        "auth/register.html",
        {"form": RegisterForm(), "errors": {}},
        db=db,
        user=current_user,
    )


@router.post("/register", dependencies=[Depends(csrf_protect)])
async def register_post(
    request: Request,
    db: Session = Depends(get_session),
):
    form_data = await request.form()
    form, errors = RegisterForm.from_form_data(form_data)

    if not errors:
        existing = db.scalar(select(User).where(User.email == form.email))
        if existing is not None:
            errors.setdefault("email", []).append("Пользователь с таким email уже зарегистрирован.")

    if not errors:
        try:
            validate_policy(form.password, user_inputs=[form.email])
        except WeakPasswordError as exc:
            errors.setdefault("password", []).append(str(exc))

    if errors:
        return await render_page(
            request,
            "auth/register.html",
            {"form": form, "errors": errors},
            db=db,
            status_code=status.HTTP_200_OK,
        )

    ip, user_agent = request_meta(request)
    user = User(
        email=form.email,
        password_hash=hash_password(form.password),
        is_active=True,
        is_admin=False,
    )
    db.add(user)
    db.flush()

    create_web_session(db, user=user, request=request, commit=False)
    write_event(
        db=db,
        event_type="user.created",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={"email": user.email, "channel": "web"},
        commit=False,
    )
    db.commit()

    flash(request, "Аккаунт создан. Добро пожаловать!", "success")
    return RedirectResponse(url="/web/account", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/logout", dependencies=[Depends(csrf_protect)])
async def logout_post(
    request: Request,
    db: Session = Depends(get_session),
    current_user: User | None = Depends(get_current_web_user),
):
    ip, user_agent = request_meta(request)
    actor_id = current_user.id if current_user else None
    revoke_current_web_session(db, request)
    if actor_id is not None:
        write_event(
            db=db,
            event_type="user.logout",
            actor_id=actor_id,
            ip=ip,
            user_agent=user_agent,
            metadata={"channel": "web"},
        )
    response = RedirectResponse(url="/web/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(request.app.state.settings.session_cookie_name)
    return response


@router.post("/theme", dependencies=[Depends(csrf_protect)])
async def theme_post(request: Request):
    form_data = await request.form()
    requested_theme = str(form_data.get("theme") or "").lower()
    if requested_theme not in {"dark", "light"}:
        current = (request.cookies.get("theme") or "light").lower()
        requested_theme = "dark" if current == "light" else "light"

    request.session["theme"] = requested_theme
    referer = request.headers.get("referer") or "/web/account"
    safe_target = sanitize_next_url(referer, default="/web/account")
    response = RedirectResponse(url=safe_target, status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        "theme",
        requested_theme,
        max_age=365 * 24 * 3600,
        httponly=False,
        samesite="lax",
    )
    return response


@router.get("/account")
async def account_index(
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    active_sessions_count = db.scalar(
        select(WebSession).where(
            WebSession.user_id == user.id,
            WebSession.revoked_at.is_(None),
        )
    )
    all_user_sessions = list(
        db.scalars(
            select(WebSession).where(
                WebSession.user_id == user.id,
                WebSession.revoked_at.is_(None),
            )
        ).all()
    )

    consents = list_active_consents(db, user_id=user.id)
    client_ids = {consent.client_id for consent in consents}
    clients = (
        {
            client.client_id: client
            for client in db.scalars(
                select(OAuthClient).where(OAuthClient.client_id.in_(client_ids))
            ).all()
        }
        if client_ids
        else {}
    )
    authorizations = []
    for consent in consents:
        client = clients.get(consent.client_id)
        scopes = parse_scopes(consent.scope)
        authorizations.append(
            {
                "consent": consent,
                "client_id": consent.client_id,
                "name": client.name if client is not None else consent.client_id,
                "scopes": [
                    {"name": scope, "title": describe_scope(scope)[0]} for scope in scopes
                ],
            }
        )

    return await render_page(
        request,
        "account/profile.html",
        {
            "user": user,
            "active_sessions_count": len(all_user_sessions) if active_sessions_count else 0,
            "authorizations": authorizations,
        },
        db=db,
        user=user,
    )


@router.post(
    "/account/authorizations/{client_id}/revoke",
    dependencies=[Depends(csrf_protect)],
)
async def revoke_account_authorization(
    client_id: str,
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    client = db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))
    result = await revoke_consent(db, user_id=user.id, client_id=client_id)
    if not result["had_consent"] and not result["revoked_tokens"] and not result["revoked_sessions"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Authorization not found")

    ip, user_agent = request_meta(request)
    write_event(
        db=db,
        event_type="oauth.consent.revoked",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client_id,
        metadata={
            "client_id": client_id,
            "client_name": client.name if client is not None else client_id,
            "revoked_tokens": result["revoked_tokens"],
            "revoked_sessions": result["revoked_sessions"],
            "channel": "web_account",
        },
        commit=False,
    )
    db.commit()

    flash(
        request,
        f"Доступ приложения «{client.name if client is not None else client_id}» отозван.",
        "success",
    )
    return RedirectResponse(url="/web/account", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/account/sessions")
async def account_sessions(
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    current_sid = get_active_web_session_id(request)
    rows = list(
        db.scalars(
            select(WebSession)
            .where(WebSession.user_id == user.id, WebSession.revoked_at.is_(None))
            .order_by(WebSession.last_seen_at.desc())
        ).all()
    )
    items = [
        {
            "session": row,
            "device": _format_device(row.user_agent),
            "is_current": row.session_id == current_sid,
        }
        for row in rows
    ]
    return await render_page(
        request,
        "account/sessions.html",
        {"items": items, "current_sid": current_sid},
        db=db,
        user=user,
    )


@router.post("/account/sessions/{session_id}/revoke", dependencies=[Depends(csrf_protect)])
async def revoke_account_session(
    session_id: str,
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    target = db.get(WebSession, session_id)
    if target is None or target.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")

    ip, user_agent = request_meta(request)
    if target.revoked_at is None:
        target.revoked_at = utcnow()
        write_event(
            db=db,
            event_type="session.revoked",
            actor_id=user.id,
            ip=ip,
            user_agent=user_agent,
            metadata={"revoked_session_id": target.session_id, "channel": "web_account"},
            commit=False,
        )
        db.commit()

    is_self = session_id == get_active_web_session_id(request)
    if is_self:
        request.session.pop("_web_session_id", None)
        request.session.pop("user_id", None)
        response = RedirectResponse(url="/web/login", status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(request.app.state.settings.session_cookie_name)
        return response

    flash(request, "Сессия завершена.", "success")
    return RedirectResponse(url="/web/account/sessions", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/account/security")
async def account_security_get(
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    return await render_page(
        request,
        "account/security.html",
        {"form": ChangePasswordForm(), "errors": {}},
        db=db,
        user=user,
    )


@router.post("/account/security", dependencies=[Depends(csrf_protect)])
async def account_security_post(
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
) -> Response:
    form_data = await request.form()
    form, errors = ChangePasswordForm.from_form_data(form_data)

    if not errors and not verify_password(form.old_password, user.password_hash):
        errors.setdefault("old_password", []).append("Неверный текущий пароль.")

    if not errors:
        try:
            validate_policy(form.new_password, user_inputs=[user.email])
        except WeakPasswordError as exc:
            errors.setdefault("new_password", []).append(str(exc))

    if errors:
        return await render_page(
            request,
            "account/security.html",
            {"form": form, "errors": errors},
            db=db,
            user=user,
            status_code=status.HTTP_200_OK,
        )

    ip, user_agent = request_meta(request)
    current_sid = get_active_web_session_id(request)
    now = utcnow()

    user.password_hash = hash_password(form.new_password)

    other_sessions = list(
        db.scalars(
            select(WebSession).where(
                WebSession.user_id == user.id,
                WebSession.revoked_at.is_(None),
            )
        ).all()
    )
    revoked_count = 0
    for sess in other_sessions:
        if sess.session_id != current_sid:
            sess.revoked_at = now
            revoked_count += 1

    write_event(
        db=db,
        event_type="password.changed",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        metadata={"revoked_other_sessions": revoked_count, "channel": "web"},
        commit=False,
    )
    db.commit()

    flash(request, "Пароль изменён, остальные устройства разлогинены", "success")
    return RedirectResponse(url="/web/account/security", status_code=status.HTTP_303_SEE_OTHER)
