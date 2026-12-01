"""Pydantic-моделі запитів і відповідей (перевірка вхідних даних)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03 import config

# Дозволені статуси
Status = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Модель створення категорії."""

    # [ЗАХИСТ] str_strip_whitespace - обрізає пробіли;
    # extra="forbid" - невідомі поля в JSON дають помилку 422
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40, description="Назва категорії")


class CategoryRead(CategoryCreate):
    """Категорія у відповіді (з id від бази)."""

    id: int


class RecordCreate(BaseModel):
    """Модель створення запису. Поля id тут немає: його дає база."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40, description="Унікальний код")
    title: str = Field(min_length=3, max_length=120, description="Назва запису")
    category_id: int = Field(gt=0, description="Ідентифікатор категорії")
    # [ЗАХИСТ] Варіант 10: float у діапазоні 0..100, без inf та NaN
    value: float = Field(
        ge=config.VALUE_MIN,
        le=config.VALUE_MAX,
        allow_inf_nan=False,
        description="Використання ресурсу, % (0-100)",
    )
    status: Status = Field(description="Стан: new, in_progress або done")


class RecordReplace(RecordCreate):
    """Повна заміна запису (PUT): усі змінювані поля обов'язкові."""


class RecordRead(RecordCreate):
    """Запис у відповіді: додатково id та category_name (з JOIN)."""

    id: int
    category_name: str


class StudentInfo(BaseModel):
    """Відповідь GET /student."""

    student_name: str
    group_name: str
    variant_number: int