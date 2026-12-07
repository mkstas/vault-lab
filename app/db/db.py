from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import Settings

_settings = Settings()

engine = create_engine(
    _settings.database_url,
    future=True,
    pool_pre_ping=True,
    pool_recycle=1800,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


get_session = get_db
