# Vault

Учебный backend-сервис (лабораторная работа №2): костяк GraphQL-сервиса с базовой аутентификацией.

## Что реализовано

- **FastAPI** — HTTP-приложение и REST-эндпоинты аутентификации.
- **Ariadne (schema-first GraphQL)** — схема в app/graphql/schema.graphql, резолверы/контекст/директивы в pp/graphql/.
- **SQLAlchemy 2.x** — модели users, o_auth_clients, audit_events (аннотированный стиль Mapped/mapped_column).
- **Alembic** — миграции схемы БД.
- **Argon2id + pepper + zxcvbn** — безопасное хэширование паролей и проверка стойкости (score >= 3).
- **JWT (HS256)** — access-токены (sub, iat, exp, jti, yp).
- **Аудит** — запись значимых событий в таблицу audit_events.
- **Мини-админка** — статическая страница /admin (vanilla JS + GraphQL).

## Структура проекта

`	ext
vault-lab/
├── .env.example
├── .gitignore
├── README.md
├── requirements.txt
├── run.py
├── alembic.ini
├── alembic/
│   ├── env.py
│   └── versions/
├── app/
│   ├── main.py            # FastAPI app, подключение /auth, /graphql, /admin
│   ├── config.py          # Настройки из .env (pydantic-settings)
│   ├── db/                # Engine, SessionLocal, get_db
│   ├── models/            # SQLAlchemy-модели
│   ├── core/              # Пароли, JWT, зависимости авторизации
│   ├── auth/              # REST /auth/register, /auth/login, /auth/me
│   ├── graphql/           # schema.graphql, resolvers, context, directives
│   ├── audit/             # Сервис записи аудита
│   └── static/            # Мини-админка (index.html, app.js, app.css)
└── tests/                 # pytest-тесты
`

## Установка

`bash
git clone <URL_РЕПОЗИТОРИЯ>
cd vault-lab
python -m venv .venv

# Windows PowerShell:

.venv\Scripts\Activate.ps1

# Linux/macOS:

# source .venv/bin/activate

pip install -r requirements.txt
`

## Настройка окружения

Скопируйте пример и заполните секреты:

`bash

# Windows PowerShell

Copy-Item .env.example .env

# Linux/macOS

# cp .env.example .env

`

Обязательно задайте свои значения:

- JWT_SECRET — длинная случайная строка (секрет подписи JWT)
- PASSWORD_PEPPER — длинная случайная строка (pepper для паролей)

Пример .env (без реальных секретов):
`env
APP_NAME=Vault
ENVIRONMENT=development
DATABASE_URL=sqlite:///./vault.db
JWT_SECRET=replace_with_a_long_random_string
JWT_ALGORITHM=HS256
ACCESS_TOKEN_TTL_MIN=60
PASSWORD_PEPPER=replace_with_another_long_random_string
PASSWORD_MIN_LENGTH=12
`

## Запуск

Примените миграции и запустите приложение:

`bash
alembic upgrade head
python run.py
`

После запуска:

- GraphQL Playground: http://127.0.0.1:8000/graphql
- Мини-админка: http://127.0.0.1:8000/admin
- REST auth: http://127.0.0.1:8000/auth/*

## GraphQL (пример)

Запрос текущего пользователя (нужен заголовок Authorization: Bearer <token>):

`graphql
query {
  me {
    id
    email
    isAdmin
    isActive
    createdAt
  }
}
`

Пример ответа:
`json
{
  \"data\": {
    \"me\": {
      \"id\": \"1\",
      \"email\": \"alice@example.com\",
      \"isAdmin\": false,
      \"isActive\": true,
      \"createdAt\": \"2026-04-06T12:00:00\"
    }
  }
}
`

## Тесты

`bash
pytest -q
`

## Примечания по безопасности

- .env и файлы БД (\*.db) не коммитятся в репозиторий (см. .gitignore).
- Пароли не логируются и не сохраняются в открытом виде (только Argon2id-хэш).
- Pepper хранится отдельно от БД (в .env).
