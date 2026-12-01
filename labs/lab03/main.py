"""FastAPI-застосунок: підключення маршрутів і обробка помилок."""

import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from labs.lab03 import config, repository
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import StudentInfo
from shared import student as student_module

logger = logging.getLogger("lab03")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """[ЗАХИСТ] При старті створюємо відсутні таблиці (дані не чіпаємо)."""
    initialize_database()
    yield


app = FastAPI(
    title=config.API_TITLE,
    description=config.API_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


# ---- Перетворення винятків шару даних на HTTP-відповіді ----
# [ЗАХИСТ] Репозиторій не знає про HTTP; коди відповідей визначаються тут


def _json_error(status_code: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": message})


@app.exception_handler(repository.NotFoundError)
async def handle_not_found(_: Request, exc: repository.NotFoundError) -> JSONResponse:
    return _json_error(404, str(exc))


@app.exception_handler(repository.DuplicateError)
async def handle_duplicate(_: Request, exc: repository.DuplicateError) -> JSONResponse:
    return _json_error(409, str(exc))


@app.exception_handler(repository.CategoryNotEmptyError)
async def handle_not_empty(
    _: Request, exc: repository.CategoryNotEmptyError
) -> JSONResponse:
    return _json_error(409, str(exc))


@app.exception_handler(sqlite3.Error)
async def handle_sqlite_error(_: Request, exc: sqlite3.Error) -> JSONResponse:
    # [ЗАХИСТ] Технічні деталі - у лог, клієнту - загальне повідомлення
    # (без SQL, шляхів до файлів і трасування стека)
    logger.error("Помилка бази даних: %s", exc, exc_info=exc)
    return _json_error(500, "Внутрішня помилка сервера")


# ---- Службові маршрути ----


@app.get("/ping", tags=["service"], summary="Перевірка доступності API")
def ping() -> dict:
    """Повертає {"status": "ok"}."""
    return {"status": "ok"}


def _student_value(names: tuple[str, ...], default: str = "не задано") -> str:
    """Взяти перше наявне значення зі shared/student.py."""
    for name in names:
        if hasattr(student_module, name):
            return str(getattr(student_module, name))
    return default


@app.get(
    "/student",
    response_model=StudentInfo,
    tags=["service"],
    summary="Дані студента зі shared/student.py",
)
def get_student() -> StudentInfo:
    """Повертає ПІБ, групу та номер варіанта."""
    return StudentInfo(
        student_name=_student_value(
            ("STUDENT_NAME", "FULL_NAME", "STUDENT_FULL_NAME", "NAME")
        ),
        group_name=_student_value(("GROUP_NAME", "GROUP", "STUDENT_GROUP")),
        variant_number=int(
            getattr(student_module, "VARIANT_NUMBER", config.VARIANT_NUMBER)
        ),
    )