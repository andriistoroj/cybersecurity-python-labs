# ЛР №3 — Варіант 3: Реєстр вразливостей робочих станцій

Сервіс обліку знахідок перевірки робочих станцій (FastAPI + SQLite без ORM).

- Категорії: `os`, `browser`, `office`.
- `value` — навчальна оцінка небезпеки, одиниця `score`, діапазон 0–10 включно, поріг 8.0.
- `status`: `new`, `in_progress`, `done`.

## Встановлення
```bash
source .venv/Scripts/activate
pip install -r requirements.txt
```

## Початкове заповнення бази
```bash
python -m labs.lab03.seed
```
Повторний запуск повідомляє, що база вже містить дані, і нічого не змінює.

## Запуск API
```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```
Swagger UI: http://127.0.0.1:8000/docs

## Приклади запитів
```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"
curl -i -X POST "http://127.0.0.1:8000/records" -H "Content-Type: application/json" \
  -d '{"code":"V03-TEST","title":"Навчальна знахідка","category_id":1,"value":7.5,"status":"new"}'
```

## Структура
`main.py` — застосунок, `routers/` — маршрути, `repository.py` — SQL-запити,
`schemas.py` — Pydantic-моделі, `database.py` + `schema.sql` — база, `seed.py` + `data/seed.json` — початкові дані.
