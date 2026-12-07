import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.config import Settings
from app.core.security.tokens import create_auth_code
from app.db.db import get_session
from app.models.user import User
from app.oauth.clients import find_client
from app.oauth.utils import add_query_params, parse_scopes, request_meta
from app.redis_client import get_redis
from app.web.csrf import csrf_protect
from app.web.deps import require_web_user
from app.web.templates_env import render_page

router = APIRouter(prefix="/web", tags=["web-consent"])

CONSENT_TTL_SEC = 300

SCOPE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "openid": (
        "Идентификатор аккаунта (OpenID)",
        "Позволяет приложению узнать ваш уникальный идентификатор пользователя.",
    ),
    "profile": (
        "Просмотр профиля",
        "Доступ к имени пользователя и базовым метаданным профиля.",
    ),
    "email": (
        "Просмотр email",
        "Доступ к вашему адресу электронной почты и статусу подтверждения.",
    ),
    "offline_access": (
        "Offline-доступ",
        "Приложение сможет действовать от вашего имени и обновлять токены, пока вы не отзовёте доступ.",
    ),
}


def _consent_key(request_id: str) -> str:
    return f"oauth_consent:{request_id}"


async def _load_consent_payload(request_id: str | None) -> dict[str, Any] | None:
    if not request_id:
        return None
    raw = await get_redis().get(_consent_key(request_id))
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


@router.get("/consent")
async def consent_get(
    request: Request,
    request_id: str | None = None,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    payload = await _load_consent_payload(request_id)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Запрос авторизации не найден или время ожидания истекло.",
        )

    client = find_client(db, payload.get("client_id"))
    if client is None or not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OAuth-клиент не найден или отключён.",
        )

    scopes = parse_scopes(payload.get("scope"))
    scope_items = []
    for sc in scopes:
        title, desc = SCOPE_DESCRIPTIONS.get(
            sc,
            (f"Доступ: {sc}", f"Приложение запрашивает область доступа «{sc}»."),
        )
        scope_items.append({"name": sc, "title": title, "description": desc})

    return await render_page(
        request,
        "oauth/consent.html",
        {
            "request_id": request_id,
            "client": client,
            "scope_items": scope_items,
            "redirect_uri": payload.get("redirect_uri"),
        },
        db=db,
        user=user,
    )


@router.post("/consent", dependencies=[Depends(csrf_protect)])
async def consent_post(
    request: Request,
    db: Session = Depends(get_session),
    user: User = Depends(require_web_user),
):
    form_data = await request.form()
    request_id = str(form_data.get("request_id") or "").strip()
    decision = str(form_data.get("decision") or "").strip().lower()

    payload = await _load_consent_payload(request_id)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Запрос авторизации недействителен, просрочен или уже использован.",
        )

    await get_redis().delete(_consent_key(request_id))

    client = find_client(db, payload.get("client_id"))
    if client is None or not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OAuth-клиент не найден или отключён.",
        )

    redirect_uri = str(payload["redirect_uri"])
    state = payload.get("state")
    ip, user_agent = request_meta(request)

    if decision != "allow":
        write_event(
            db=db,
            event_type="oauth.consent.denied",
            actor_id=user.id,
            ip=ip,
            user_agent=user_agent,
            client_id=client.client_id,
            metadata={"client_id": client.client_id, "scope": payload.get("scope")},
        )
        err_params = {"error": "access_denied", "error_description": "User denied consent"}
        if state:
            err_params["state"] = str(state)
        return RedirectResponse(
            url=add_query_params(redirect_uri, err_params),
            status_code=status.HTTP_302_FOUND,
        )

    settings = Settings()
    scopes = parse_scopes(payload.get("scope"))
    code = create_auth_code(
        db,
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=" ".join(scopes),
        code_challenge=payload.get("code_challenge"),
        code_challenge_method=payload.get("code_challenge_method"),
        nonce=payload.get("nonce"),
        settings=settings,
    )

    write_event(
        db=db,
        event_type="oauth.consent.granted",
        actor_id=user.id,
        ip=ip,
        user_agent=user_agent,
        client_id=client.client_id,
        metadata={
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "pkce": bool(payload.get("code_challenge")),
        },
    )

    ok_params = {"code": code}
    if state:
        ok_params["state"] = str(state)
    return RedirectResponse(
        url=add_query_params(redirect_uri, ok_params),
        status_code=status.HTTP_302_FOUND,
    )
