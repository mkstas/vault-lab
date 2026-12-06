from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.auth.router import router
from app.config import Settings
from app.graphql.schema import graphql_app

settings = Settings()

app = FastAPI(title=settings.app_name)


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(router)
app.mount("/graphql", graphql_app)

_static_dir = Path(__file__).parent / "static"
app.mount("/admin", StaticFiles(directory=_static_dir, html=True), name="admin")
