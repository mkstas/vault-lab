# Vault — OAuth2 / OIDC-провайдер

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
- Личный кабинет: <http://127.0.0.1:8000/web/account>
- Админ-консоль: <http://127.0.0.1:8000/web/admin>
- GraphQL: <http://127.0.0.1:8000/graphql>
- OIDC Discovery: <http://127.0.0.1:8000/.well-known/openid-configuration>
- JWKS: <http://127.0.0.1:8000/.well-known/jwks.json>

## Веб-интерфейс

- `/web/login` — вход по email и паролю (обычная POST-форма с CSRF-защитой и flash-сообщениями).
- `/web/register` — регистрация нового пользователя с проверкой парольной политики.
- `/web/account` — профиль, доступы приложений с возможностью отзыва, список активных браузерных сессий (`/web/account/sessions`) и смена пароля с инвалидацией других сессий (`/web/account/security`).
- `/web/admin` — админ-консоль (дашборд, `/web/admin/users`, `/web/admin/clients`, `/web/admin/audit` с фильтрами и выгрузкой CSV).
- `/web/consent` — экран согласия OAuth2 («Приложение X запрашивает доступ»), открываемый при первом запросе прав. Повторные запросы с уже выданными правами подтверждаются автоматически; отозвать доступ можно в профиле.

**Ключевые особенности безопасности и архитектуры:**

- **Cookie-сессии и OAuth-токены разделены**: браузерные сессии хранятся в БД (`WebSession`), передаются в подписанной `HttpOnly` + `SameSite=Lax` cookie (`vault_session`) и не используют `localStorage` или JWT.
- **Отдельный секрет сессий**: `SESSION_SECRET` в `.env` задаётся независимо от `JWT_SECRET` и `PASSWORD_PEPPER`.
- **Выдача прав администратора**: после регистрации пользователя в приложении его можно повысить скриптом:

```bash
python scripts/make_admin.py --email user@example.com
```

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
