# Лабораторна робота №3. Варіант 10

**Предметна область:** облік навантаження серверних ресурсів.
Категорії: `cpu`, `memory`, `disk`. Поле `value` це використання ресурсу
у відсотках (0-100). Статуси: `new`, `in_progress`, `done`.
Навчальний поріг: 80.0 %.

## Встановлення
    pip install -r requirements.txt

## Початкове заповнення (3 категорії, 8 записів)
    python -m labs.lab03.seed

## Запуск API
    uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000

Swagger UI: http://127.0.0.1:8000/docs

## Приклади запитів
    curl -i "http://127.0.0.1:8000/ping"
    curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"
    curl -i -X POST "http://127.0.0.1:8000/records" -H "Content-Type: application/json" -d '{"code":"V10-TEST","title":"Тестове вимірювання","category_id":1,"value":75.5,"status":"new"}'

## Структура
- `main.py` - застосунок FastAPI, обробка помилок
- `database.py` - з'єднання та створення таблиць
- `schema.sql` - готова схема
- `repository.py` - SQL-запити
- `schemas.py` - Pydantic-моделі
- `config.py` - налаштування варіанта
- `seed.py` - початкове заповнення
- `routers/` - маршрути categories і records
- `data/seed.json` - початкові дані