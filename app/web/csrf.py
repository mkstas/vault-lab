import secrets

from fastapi import HTTPException, Request, status

CSRF_SESSION_KEY = "_csrf_token"


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def get_csrf_token(request: Request) -> str:
    session = getattr(request, "session", None)
    if session is None:
        return generate_csrf_token()
    token = session.get(CSRF_SESSION_KEY)
    if not token or not isinstance(token, str):
        token = generate_csrf_token()
        session[CSRF_SESSION_KEY] = token
    return token


async def verify_csrf(request: Request, form_token: str | None = None) -> bool:
    session = getattr(request, "session", None)
    if session is None:
        return False
    expected = session.get(CSRF_SESSION_KEY)
    if not expected or not isinstance(expected, str):
        return False

    candidate = form_token or request.headers.get("x-csrf-token")
    if not candidate:
        try:
            form_data = await request.form()
            raw = form_data.get("csrf_token")
            if isinstance(raw, str):
                candidate = raw
        except Exception:
            candidate = None

    if not candidate or not isinstance(candidate, str):
        return False

    return secrets.compare_digest(expected, candidate)


async def csrf_protect(request: Request) -> None:
    if not await verify_csrf(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )
