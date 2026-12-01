"""Маршрути для записів (вимірювань серверних ресурсів)."""

from typing import Annotated

from fastapi import APIRouter, Body, Path, Query, Response

from labs.lab03 import config, repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, Status

router = APIRouter(prefix="/records", tags=["records"])

RecordId = Annotated[
    int, Path(gt=0, description="Ідентифікатор запису (додатне ціле число)")
]

NOT_FOUND = {404: {"description": "Запис або категорію не знайдено"}}
CONFLICT = {409: {"description": "Запис із таким code вже існує"}}


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів з фільтрами",
)
def list_records(
    # [ЗАХИСТ] Усе нижче - параметри ЗАПИТУ (query parameters)
    category_id: Annotated[
        int | None, Query(gt=0, description="Лише записи цієї категорії")
    ] = None,
    status: Annotated[
        Status | None, Query(description="Лише записи з цим статусом")
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=config.VALUE_MIN,
            le=config.VALUE_MAX,
            allow_inf_nan=False,
            description="Лише записи, де value >= min_value (0-100)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title (з урахуванням регістру)",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=config.MAX_LIMIT, description="Максимум записів (1-100)"),
    ] = config.DEFAULT_LIMIT,
    offset: Annotated[int, Query(ge=0, description="Скільки пропустити")] = 0,
) -> list[dict]:
    """Фільтри поєднуються через AND, сортування за id."""
    return repository.list_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    summary="Пакетне створення записів (атомарно)",
    responses={
        404: {"description": "Одна з категорій не існує"},
        409: {"description": "Дублікат code (у базі або в пакеті)"},
    },
)
def create_records_bulk(
    records: Annotated[
        list[RecordCreate],
        Body(min_length=1, max_length=config.MAX_BATCH_SIZE),
    ],
) -> list[dict]:
    """Приймає від 1 до 100 записів. Зберігається все або нічого."""
    # Pydantic уже перевірив ВЕСЬ масив до звернення до бази
    return repository.create_records_bulk([item.model_dump() for item in records])


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис за id",
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId) -> dict:
    """Повертає один запис разом з category_name."""
    return repository.get_record(record_id)


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    summary="Створити запис",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    """Створює запис. Поле id задає база, клієнт його не передає."""
    return repository.create_record(payload.model_dump())


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повна заміна запису",
    responses={**NOT_FOUND, **CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    """Замінює всі змінювані поля. id залишається тим самим."""
    return repository.update_record(record_id, payload.model_dump())


@router.delete(
    "/{record_id}",
    status_code=204,
    summary="Видалити запис",
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> Response:
    """Видаляє запис за id."""
    repository.delete_record(record_id)
    return Response(status_code=204)