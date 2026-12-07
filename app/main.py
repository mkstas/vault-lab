from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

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

settings = Settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await close_redis()


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.add_exception_handler(OAuthError, oauth_error_handler)


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(router)
app.include_router(authorize_router)
app.include_router(jwks_router)
app.include_router(discovery_router)
app.include_router(userinfo_router)
app.include_router(oauth_router)
app.mount("/graphql", graphql_app)

_static_dir = Path(__file__).parent / "static"
app.mount("/admin", StaticFiles(directory=_static_dir, html=True), name="admin")
