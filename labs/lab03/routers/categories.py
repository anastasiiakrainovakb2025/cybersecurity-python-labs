"""Маршрути для категорій."""

from typing import Annotated

from fastapi import APIRouter, Path, Response

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["categories"])

# [ЗАХИСТ] Параметр ШЛЯХУ (path parameter), має бути додатним цілим
CategoryId = Annotated[
    int, Path(gt=0, description="Ідентифікатор категорії (додатне ціле число)")
]


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
)
def list_categories() -> list[dict]:
    """Повертає всі категорії за зростанням id."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=201,
    summary="Створити категорію",
    responses={409: {"description": "Категорія з такою назвою вже існує"}},
)
def create_category(payload: CategoryCreate) -> dict:  # payload - ТІЛО запиту
    """Створює категорію. Назва має бути унікальною."""
    return repository.create_category(payload.name)


@router.delete(
    "/{category_id}",
    status_code=204,
    summary="Видалити порожню категорію",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Категорія містить записи"},
    },
)
def delete_category(category_id: CategoryId) -> Response:
    """Видаляє категорію, якщо в ній немає записів."""
    repository.delete_category(category_id)
    # [ЗАХИСТ] 204 No Content - успіх без тіла відповіді
    return Response(status_code=204)