import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from labs.lab03.database import get_connection, initialize_database
from labs.lab03.schemas import CategoryCreate, RecordCreate

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


class SeedError(Exception):
    pass


def load_seed(path: Path = SEED_PATH) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise SeedError(f"Файл {path.name} не знайдено") from error
    except (OSError, json.JSONDecodeError) as error:
        raise SeedError(
            f"Не вдалося прочитати {path.name}: {error}"
        ) from error
    validate_seed(data)
    return data


def validate_seed(data: Any) -> None:
    if not isinstance(data, dict):
        raise SeedError("Корінь JSON має бути об'єктом")
    categories = data.get("categories")
    records = data.get("records")
    if not isinstance(categories, list) or not isinstance(records, list):
        raise SeedError("Потрібні масиви categories і records")
    category_ids = set()
    for item in categories:
        if not isinstance(item, dict) or not isinstance(item.get("id"), int):
            raise SeedError("Кожна категорія має містити цілий id")
        if item["id"] <= 0:
            raise SeedError("id категорії має бути додатним")
        try:
            CategoryCreate.model_validate({"name": item.get("name")})
        except ValidationError as error:
            raise SeedError(f"Некоректна категорія: {error}") from error
        category_ids.add(item["id"])
    for item in records:
        try:
            record = RecordCreate.model_validate(item)
        except ValidationError as error:
            raise SeedError(f"Некоректний запис: {error}") from error
        if record.category_id not in category_ids:
            raise SeedError(
                f"Запис {record.code} посилається на невідому категорію"
            )


def is_database_empty(connection: sqlite3.Connection) -> bool:
    for table in ("categories", "records"):
        query = f"SELECT COUNT(*) FROM {table}"
        if connection.execute(query).fetchone()[0]:
            return False
    return True


def seed_database() -> str:
    initialize_database()
    data = load_seed()
    with closing(get_connection()) as connection:
        if not is_database_empty(connection):
            return "База вже містить дані, початкове заповнення пропущено"
        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(c["id"], c["name"].strip()) for c in data["categories"]],
                )
                connection.executemany(
                    "INSERT INTO records "
                    "(code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            r["code"].strip(),
                            r["title"].strip(),
                            r["category_id"],
                            r["value"],
                            r["status"],
                        )
                        for r in data["records"]
                    ],
                )
        except sqlite3.Error as error:
            raise SeedError(
                f"Заповнення скасовано, жодних змін не збережено: {error}"
            ) from error
    return (
        f"Додано категорій: {len(data['categories'])}, "
        f"записів: {len(data['records'])}"
    )


def main() -> int:
    try:
        print(seed_database())
    except SeedError as error:
        print(f"Помилка: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
