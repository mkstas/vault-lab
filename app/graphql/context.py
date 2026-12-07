from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.security.jwt_rsa import ACCESS_TOKEN_TYPE, verify_token
from app.db.db import SessionLocal
from app.models.user import User
from app.redis_client import is_blacklisted


async def _resolve_user(request: Request, db):
    auth = request.headers.get("authorization")

    if not auth:
        return None

    scheme, _, token = auth.partition(" ")

    if scheme.lower() != "bearer" or not token:
        return None

    try:
        payload = verify_token(token)
        if payload.get("typ") != ACCESS_TOKEN_TYPE:
            return None
        if await is_blacklisted(payload.get("jti", "")):
            return None
        user_id = int(payload["sub"])
    except (ValueError, KeyError, TypeError):
        return None

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        return None

    return user


async def get_context_value(request: Request, data):
    db = request.scope["state"]["db"]
    return {"request": request, "db": db, "user": await _resolve_user(request, db)}


class GraphQLSessionMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        db = SessionLocal()
        scope.setdefault("state", {})["db"] = db

        try:
            await self.app(scope, receive, send)
        finally:
            db.close()
