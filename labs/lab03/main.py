from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from labs.lab03 import repository
from labs.lab03.config import APP_DESCRIPTION, APP_TITLE, STUDENT_INFO
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingRead, StudentRead


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(repository.NotFoundError)
def handle_not_found(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": str(error)})


@app.exception_handler(repository.ConflictError)
def handle_conflict(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(status_code=409, content={"detail": str(error)})


@app.exception_handler(repository.DatabaseError)
def handle_database_error(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"detail": "Внутрішня помилка сервера"},
    )


@app.get(
    "/ping",
    response_model=PingRead,
    summary="Перевірка доступності API",
    operation_id="ping",
    tags=["service"],
)
def ping() -> dict:
    return {"status": "ok"}


@app.get(
    "/student",
    response_model=StudentRead,
    summary="Дані студента та варіант",
    operation_id="student",
    tags=["service"],
)
def student() -> dict:
    return STUDENT_INFO
