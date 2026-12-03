from typing import Annotated

from fastapi import APIRouter, Body, Path, Query, Response

from labs.lab03 import repository
from labs.lab03.config import (
    BULK_MAX,
    PAGE_LIMIT_DEFAULT,
    PAGE_LIMIT_MAX,
    VALUE_MAX,
    VALUE_MIN,
)
from labs.lab03.schemas import (
    RecordCreate,
    RecordRead,
    RecordReplace,
    RecordStatus,
)

router = APIRouter(prefix="/records", tags=["records"])

RecordId = Annotated[int, Path(gt=0, description="Ідентифікатор запису")]

NOT_FOUND = {404: {"description": "Запис або категорію не знайдено"}}
CONFLICT = {409: {"description": "Запис із таким code вже існує"}}


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів із фільтрами",
    operation_id="list_records",
)
def list_records(
    category_id: Annotated[
        int | None, Query(gt=0, description="Лише записи категорії")
    ] = None,
    status: Annotated[
        RecordStatus | None, Query(description="Лише записи зі статусом")
    ] = None,
    min_value: Annotated[
        float | None,
        Query(ge=VALUE_MIN, le=VALUE_MAX, description="value >= min_value"),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Підрядок у title з урахуванням регістру",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=PAGE_LIMIT_MAX, description="Кількість записів"),
    ] = PAGE_LIMIT_DEFAULT,
    offset: Annotated[
        int, Query(ge=0, description="Кількість пропущених записів")
    ] = 0,
) -> list[dict]:
    return repository.list_records(
        category_id, status, min_value, q, limit, offset
    )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    summary="Пакетне створення записів",
    operation_id="create_records_bulk",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_records_bulk(
    items: Annotated[
        list[RecordCreate], Body(min_length=1, max_length=BULK_MAX)
    ],
) -> list[dict]:
    return repository.create_records_bulk(
        [item.model_dump() for item in items]
    )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис",
    operation_id="get_record",
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId) -> dict:
    return repository.get_record(record_id)


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    summary="Створити запис",
    operation_id="create_record",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    return repository.create_record(payload.model_dump())


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Замінити змінювані поля запису",
    operation_id="replace_record",
    responses={**NOT_FOUND, **CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    return repository.replace_record(record_id, payload.model_dump())


@router.delete(
    "/{record_id}",
    status_code=204,
    response_class=Response,
    summary="Видалити запис",
    operation_id="delete_record",
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> Response:
    repository.delete_record(record_id)
    return Response(status_code=204)
