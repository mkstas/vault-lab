# Vault

## Установка и запуск

```bash
pip install -r requirements.txt
cp .env.example .env
```

```bash
alembic upgrade head
python run.py
```

Эндпоинты после запуска:

- REST auth: `http://127.0.0.1:8000/auth/*`
- GraphQL: `http://127.0.0.1:8000/graphql`
- Админ-панель: `http://127.0.0.1:8000/admin`

## Инициализация администратора

```bash
# С передачей пароля в аргументе
python -m bin.create_admin --email admin@example.com --password "CorrectHorseBatteryStaple42!"

# С интерактивным вводом пароля (рекомендуется)
python -m bin.create_admin --email admin@example.com
```

## Тесты

```bash
pytest -q
```
