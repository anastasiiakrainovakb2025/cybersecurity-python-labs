"""Шар доступу до даних: усі SQL-запити лише тут.

[ЗАХИСТ] Усі значення передаються через параметри (? або :name),
а не вставляються в рядок SQL, тому SQL-ін'єкція неможлива.
Кожна функція сама відкриває і закриває з'єднання.
"""

import sqlite3
from contextlib import closing

from labs.lab03.database import get_connection


class RepositoryError(Exception):
    """Базова помилка шару даних (без залежності від FastAPI)."""


class NotFoundError(RepositoryError):
    """Запис або категорію не знайдено (-> HTTP 404)."""


class DuplicateError(RepositoryError):
    """Порушення унікальності (-> HTTP 409)."""


class CategoryNotEmptyError(RepositoryError):
    """Категорія містить записи (-> HTTP 409)."""


# [ЗАХИСТ] JOIN: до запису додаємо назву категорії
RECORD_SELECT = """
SELECT r.id, r.code, r.title, r.category_id,
       c.name AS category_name, r.value, r.status
FROM records AS r
JOIN categories AS c ON c.id = r.category_id
"""


def _open_connection() -> sqlite3.Connection:
    """З'єднання, де рядки доступні за назвами стовпців."""
    connection = get_connection()
    connection.row_factory = sqlite3.Row
    return connection


def _is_unique_violation(exc: sqlite3.IntegrityError) -> bool:
    return "UNIQUE constraint failed" in str(exc)


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> dict | None:
    row = connection.execute(RECORD_SELECT + " WHERE r.id = ?", (record_id,)).fetchone()
    return dict(row) if row else None


def _require_category(connection: sqlite3.Connection, category_id: int) -> None:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("Категорію не знайдено")


def _insert_record(connection: sqlite3.Connection, data: dict) -> int:
    """Вставка одного запису БЕЗ commit (commit робить викликач)."""
    try:
        cursor = connection.execute(
            "INSERT INTO records (code, title, category_id, value, status) "
            "VALUES (:code, :title, :category_id, :value, :status)",
            data,
        )
    except sqlite3.IntegrityError as exc:
        if _is_unique_violation(exc):
            raise DuplicateError("Запис із таким code вже існує") from exc
        raise
    return cursor.lastrowid


# ---------------------------- Категорії ----------------------------


def list_categories() -> list[dict]:
    """Усі категорії за зростанням id."""
    with closing(_open_connection()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def create_category(name: str) -> dict:
    """Створити категорію."""
    with closing(_open_connection()) as connection:
        try:
            # [ЗАХИСТ] with connection: commit при успіху, rollback при винятку
            # (але з'єднання НЕ закриває - його закриває closing)
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
        except sqlite3.IntegrityError as exc:
            if _is_unique_violation(exc):
                raise DuplicateError("Категорія з такою назвою вже існує") from exc
            raise
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(_open_connection()) as connection:
        try:
            with connection:
                _require_category(connection, category_id)
                used = connection.execute(
                    "SELECT COUNT(*) FROM records WHERE category_id = ?",
                    (category_id,),
                ).fetchone()[0]
                if used > 0:
                    raise CategoryNotEmptyError("Категорія містить записи")
                connection.execute(
                    "DELETE FROM categories WHERE id = ?", (category_id,)
                )
        except sqlite3.IntegrityError as exc:
            # Запасний захист: ON DELETE RESTRICT у самій базі
            raise CategoryNotEmptyError("Категорія містить записи") from exc


# ----------------------------- Записи ------------------------------


def get_record(record_id: int) -> dict:
    """Один запис за id."""
    with closing(_open_connection()) as connection:
        record = _fetch_record(connection, record_id)
        if record is None:
            raise NotFoundError("Запис не знайдено")
        return record


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    """Список записів із фільтрами (через AND) і поділом на сторінки."""
    # [ЗАХИСТ] Динамічний SQL: у рядок потрапляють ЛИШЕ наші власні
    # фрагменти умов, а всі значення йдуть окремим списком params
    conditions: list[str] = []
    params: list = []
    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        # instr - буквальний пошук підрядка з урахуванням регістру
        # (% та _ не є шаблонами, на відміну від LIKE)
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    sql = RECORD_SELECT
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    # [ЗАХИСТ] Сортування за id - стабільний порядок для пагінації
    sql += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(_open_connection()) as connection:
        rows = connection.execute(sql, params).fetchall()
        return [dict(row) for row in rows]


def create_record(data: dict) -> dict:
    """Створити один запис."""
    with closing(_open_connection()) as connection, connection:
        _require_category(connection, data["category_id"])
        new_id = _insert_record(connection, data)
        return _fetch_record(connection, new_id)


def update_record(record_id: int, data: dict) -> dict:
    """Повна заміна змінюваних полів запису (id незмінний)."""
    with closing(_open_connection()) as connection:
        try:
            with connection:
                # Явно перевіряємо існування, а не покладаємось на UPDATE
                if _fetch_record(connection, record_id) is None:
                    raise NotFoundError("Запис не знайдено")
                _require_category(connection, data["category_id"])
                connection.execute(
                    "UPDATE records SET code = :code, title = :title, "
                    "category_id = :category_id, value = :value, "
                    "status = :status WHERE id = :record_id",
                    {**data, "record_id": record_id},
                )
                return _fetch_record(connection, record_id)
        except sqlite3.IntegrityError as exc:
            if _is_unique_violation(exc):
                raise DuplicateError("Запис із таким code вже існує") from exc
            raise


def delete_record(record_id: int) -> None:
    """Видалити запис."""
    with closing(_open_connection()) as connection, connection:
        if _fetch_record(connection, record_id) is None:
            raise NotFoundError("Запис не знайдено")
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: list[dict]) -> list[dict]:
    """Пакетне додавання В ОДНІЙ ТРАНЗАКЦІЇ.

    [ЗАХИСТ] Один `with connection` на весь пакет = один commit в кінці.
    Якщо будь-який елемент викликає виняток (дублікат, немає категорії),
    автоматично виконується rollback і НІЧОГО не зберігається.
    Окремого commit() після кожного елемента немає.
    """
    with closing(_open_connection()) as connection, connection:
        new_ids: list[int] = []
        for item in items:
            _require_category(connection, item["category_id"])
            new_ids.append(_insert_record(connection, item))
        return [_fetch_record(connection, record_id) for record_id in new_ids]