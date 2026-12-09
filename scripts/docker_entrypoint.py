import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.chdir(ROOT)


def _run(command: list[str]) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True)


def _flag(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() not in {"0", "false", "no", "off"}


def ensure_keys() -> None:
    key_path = Path(os.getenv("RSA_KEY_PATH", "./keys/rsa_private.pem"))
    if key_path.exists():
        print(f"RSA-ключ уже существует: {key_path}", flush=True)
        return

    command = [sys.executable, "scripts/gen_keys.py", "--path", str(key_path)]
    key_size = os.getenv("RSA_KEY_SIZE")
    if key_size:
        command.extend(["--size", key_size])
    _run(command)


def wait_for_database() -> None:
    from sqlalchemy import create_engine, text

    from app.config import Settings

    engine = create_engine(Settings().database_url, pool_pre_ping=True)
    attempts = int(os.getenv("DB_WAIT_ATTEMPTS", "30"))
    delay = float(os.getenv("DB_WAIT_DELAY_SEC", "2"))
    last_error: Exception | None = None

    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            print(f"База данных готова (попытка {attempt}).", flush=True)
            engine.dispose()
            return
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            print(
                f"База данных недоступна (попытка {attempt}/{attempts}): "
                f"{type(exc).__name__}",
                flush=True,
            )
            time.sleep(delay)

    engine.dispose()
    raise SystemExit(f"Не удалось подключиться к базе данных: {last_error}")


def main() -> None:
    ensure_keys()
    wait_for_database()

    _run([sys.executable, "-m", "alembic", "upgrade", "head"])

    if _flag("BOOTSTRAP_DEMO"):
        _run([sys.executable, "scripts/bootstrap_demo.py"])

    host = os.getenv("UVICORN_HOST", "0.0.0.0")
    port = os.getenv("UVICORN_PORT", "8000")
    print(f"Запуск uvicorn на {host}:{port}", flush=True)
    os.execvp(
        "uvicorn",
        [
            "uvicorn",
            "app.main:app",
            "--host",
            host,
            "--port",
            port,
            "--proxy-headers",
        ],
    )


if __name__ == "__main__":
    main()
