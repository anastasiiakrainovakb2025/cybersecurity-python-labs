"""Початкове заповнення бази з data/seed.json (одна транзакція)."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from labs.lab03.database import get_connection, initialize_database
from labs.lab03.schemas import CategoryCreate, RecordCreate

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


class SeedCategory(CategoryCreate):
    """Категорія з JSON: у початкових даних id задається явно."""

    id: int = Field(gt=0)


class SeedData(BaseModel):
    """Структура seed.json: два масиви."""

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory]
    records: list[RecordCreate]


def load_seed() -> SeedData:
    """Прочитати та перевірити JSON (ті самі правила, що й в API)."""
    raw = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    return SeedData.model_validate(raw)


def seed_database() -> int:
    """Заповнити порожню базу. Повертає код завершення (0 - успіх)."""
    try:
        data = load_seed()
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Помилка початкових даних: {exc}")
        return 1

    initialize_database()  # таблиці створюємо ДО транзакції додавання
    with closing(get_connection()) as connection:
        categories_count = connection.execute(
            "SELECT COUNT(*) FROM categories"
        ).fetchone()[0]
        records_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        # [ЗАХИСТ] Повторний запуск нічого не змінює і не створює дублікатів
        if categories_count or records_count:
            print("База вже містить дані - заповнення пропущено.")
            return 0

        try:
            # [ЗАХИСТ] Усе в ОДНІЙ транзакції: або всі 3+8 рядків, або нічого
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (:id, :name)",
                    [item.model_dump() for item in data.categories],
                )
                connection.executemany(
                    "INSERT INTO records (code, title, category_id, value, status) "
                    "VALUES (:code, :title, :category_id, :value, :status)",
                    [item.model_dump() for item in data.records],
                )
        except sqlite3.Error as exc:
            print(f"Помилка заповнення, зміни скасовано: {exc}")
            return 1

    print(
        f"Додано {len(data.categories)} категорії та {len(data.records)} записів."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(seed_database())