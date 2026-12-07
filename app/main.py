import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.auth.router import router
from app.config import Settings
from app.graphql.schema import graphql_app
from app.oauth.authorize import router as authorize_router
from app.oauth.discovery import router as discovery_router
from app.oauth.errors import OAuthError, oauth_error_handler
from app.oauth.jwks import router as jwks_router
from app.oauth.router import router as oauth_router
from app.oauth.userinfo import router as userinfo_router
from app.redis_client import close_redis
from app.web.admin_router import router as web_admin_router
from app.web.consent_router import router as web_consent_router
from app.web.deps import WebRedirectException
from app.web.router import router as web_router
from app.web.templates_env import render_page

logger = logging.getLogger(__name__)
settings = Settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.settings = settings
    yield
    await close_redis()


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.state.settings = settings

is_prod = settings.environment.lower() == "production"
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie=settings.session_cookie_name,
    max_age=settings.session_ttl_min * 60,
    https_only=is_prod,
    same_site="lax",
)

app.add_exception_handler(OAuthError, oauth_error_handler)


@app.exception_handler(WebRedirectException)
async def web_redirect_handler(request: Request, exc: WebRedirectException):
    return RedirectResponse(url=exc.location, status_code=exc.status_code)


@app.exception_handler(HTTPException)
async def custom_http_exception_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/web"):
        code = exc.status_code
        template_map = {
            status.HTTP_401_UNAUTHORIZED: "errors/401.html",
            status.HTTP_403_FORBIDDEN: "errors/403.html",
            status.HTTP_404_NOT_FOUND: "errors/404.html",
        }
        tpl = template_map.get(code, "errors/500.html" if code >= 500 else "errors/403.html")
        return await render_page(
            request,
            tpl,
            {
                "status_code": code,
                "detail": exc.detail or "Доступ ограничен или страница не найдена.",
            },
            status_code=code,
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def custom_validation_exception_handler(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/web"):
        field_errors: dict[str, list[str]] = {}
        for err in exc.errors():
            loc = err.get("loc") or ()
            key = str(loc[-1]) if loc else "__all__"
            field_errors.setdefault(key, []).append(str(err.get("msg") or "Ошибка валидации"))
        return await render_page(
            request,
            "errors/403.html",
            {
                "status_code": status.HTTP_422_UNPROCESSABLE_ENTITY,
                "detail": "Ошибка проверки отправленных данных.",
                "validation_errors": field_errors,
            },
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors()},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s: %s", request.url.path, exc)
    if request.url.path.startswith("/web"):
        return await render_page(
            request,
            "errors/500.html",
            {
                "status_code": status.HTTP_500_INTERNAL_SERVER_ERROR,
                "detail": "Внутренняя ошибка сервера. Попробуйте позже.",
            },
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error"},
    )


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(router)
app.include_router(authorize_router)
app.include_router(jwks_router)
app.include_router(discovery_router)
app.include_router(userinfo_router)
app.include_router(oauth_router)

app.include_router(web_router)
app.include_router(web_admin_router)
app.include_router(web_consent_router)

app.mount("/graphql", graphql_app)

_web_static_dir = Path(__file__).parent / "web" / "static"
_web_static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/web/static", StaticFiles(directory=_web_static_dir), name="web_static")
