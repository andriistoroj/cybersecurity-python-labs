import logging
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Any

from labs.lab03.database import get_connection

logger = logging.getLogger(__name__)

Connection = sqlite3.Connection

RECORD_SELECT = (
    "SELECT r.id, r.code, r.title, r.category_id, "
    "c.name AS category_name, r.value, r.status "
    "FROM records AS r "
    "JOIN categories AS c ON c.id = r.category_id"
)


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


class DatabaseError(Exception):
    pass


def _conflict_message(error: sqlite3.IntegrityError) -> str:
    text = str(error)
    if "records.code" in text:
        return "Запис з таким code вже існує"
    if "categories.name" in text:
        return "Категорія з такою назвою вже існує"
    if "FOREIGN KEY" in text:
        return "Операція порушує зв'язок між категорією та записами"
    return "Дані порушують обмеження бази"


@contextmanager
def _transaction() -> Iterator[Connection]:
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        except sqlite3.IntegrityError as error:
            logger.warning("Integrity error: %s", error)
            raise ConflictError(_conflict_message(error)) from error
        except sqlite3.Error as error:
            logger.exception("Database error")
            raise DatabaseError("Помилка роботи з базою даних") from error


def _category_exists(connection: Connection, category_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    return row is not None


def _require_category(connection: Connection, category_id: int) -> None:
    if not _category_exists(connection, category_id):
        raise NotFoundError("Категорію не знайдено")


def _fetch_record(connection: Connection, record_id: int) -> dict[str, Any]:
    row = connection.execute(
        f"{RECORD_SELECT} WHERE r.id = ?", (record_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("Запис не знайдено")
    return dict(row)


def _insert_record(connection: Connection, data: dict[str, Any]) -> int:
    cursor = connection.execute(
        "INSERT INTO records (code, title, category_id, value, status) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            data["code"],
            data["title"],
            data["category_id"],
            data["value"],
            data["status"],
        ),
    )
    return int(cursor.lastrowid)


def create_category(name: str) -> dict[str, Any]:
    with _transaction() as connection:
        cursor = connection.execute(
            "INSERT INTO categories (name) VALUES (?)", (name,)
        )
        row = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return dict(row)


def list_categories() -> list[dict[str, Any]]:
    with _transaction() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def delete_category(category_id: int) -> None:
    with _transaction() as connection:
        _require_category(connection, category_id)
        used = connection.execute(
            "SELECT COUNT(*) FROM records WHERE category_id = ?",
            (category_id,),
        ).fetchone()[0]
        if used:
            raise ConflictError("Категорія містить записи")
        connection.execute(
            "DELETE FROM categories WHERE id = ?", (category_id,)
        )


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    with _transaction() as connection:
        _require_category(connection, data["category_id"])
        record_id = _insert_record(connection, data)
        return _fetch_record(connection, record_id)


def get_record(record_id: int) -> dict[str, Any]:
    with _transaction() as connection:
        return _fetch_record(connection, record_id)


def list_records(
    category_id: int | None,
    status: str | None,
    min_value: float | None,
    title_part: str | None,
    limit: int,
    offset: int,
) -> list[dict[str, Any]]:
    conditions: list[str] = []
    params: list[Any] = []
    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if title_part is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(title_part)
    query = RECORD_SELECT
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    with _transaction() as connection:
        rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def replace_record(record_id: int, data: dict[str, Any]) -> dict[str, Any]:
    with _transaction() as connection:
        _fetch_record(connection, record_id)
        _require_category(connection, data["category_id"])
        connection.execute(
            "UPDATE records SET code = ?, title = ?, category_id = ?, "
            "value = ?, status = ? WHERE id = ?",
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
                record_id,
            ),
        )
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    with _transaction() as connection:
        _fetch_record(connection, record_id)
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with _transaction() as connection:
        for category_id in sorted({item["category_id"] for item in items}):
            _require_category(connection, category_id)
        codes = [item["code"] for item in items]
        if len(codes) != len(set(codes)):
            raise ConflictError("Пакет містить повторювані значення code")
        created_ids = [_insert_record(connection, item) for item in items]
        return [_fetch_record(connection, new_id) for new_id in created_ids]
