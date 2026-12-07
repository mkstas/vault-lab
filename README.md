# Vault — OAuth2 / OIDC-провайдер

Сервис авторизации с поддержкой OAuth2, PKCE S256, OIDC, асимметричной подписью JWT (RS256 + JWKS), refresh token rotation, отзывом и интроспекцией токенов в Redis, а также GraphQL-админкой.

## Быстрый запуск через Docker Compose

**Создать файл окружения:**

```bash
cp .env.example .env
```

**Запуск всех сервисов:**

```bash
docker compose up --build -d
```

**Работа приложения:**

- Demo RP: <http://127.0.0.1:8001>
- Vault: <http://127.0.0.1:8000>
- GraphQL: <http://127.0.0.1:8000/graphql>
- Админка: <http://127.0.0.1:8000/admin>
- OIDC Discovery: <http://127.0.0.1:8000/.well-known/openid-configuration>
- JWKS: <http://127.0.0.1:8000/.well-known/jwks.json>

**Учётные данные по умолчанию:**

- Администратор: `admin@example.com` / `VaultAdminPassphrase42!`
- Пользователь: `user@example.com` / `VaultUserPassphrase42!`
- OAuth-клиент: `demo-rp` (public, PKCE S256, `http://127.0.0.1:8001/callback`)

**Управление контейнерами:**

```bash
docker compose logs -f vault
docker compose down
docker compose down -v
```
