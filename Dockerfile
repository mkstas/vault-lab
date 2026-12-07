FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home --uid 10001 vault

COPY --chown=vault:vault . .

RUN mkdir -p /app/keys && chown -R vault:vault /app

USER vault

EXPOSE 8000 8001

CMD ["python", "scripts/docker_entrypoint.py"]
