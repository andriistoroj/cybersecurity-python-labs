"""CLI ЛР №4: запис CVE з NVD або локального файла та JSON-звіт."""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def cve_id_type(value: str) -> str:
    """Перевіряє повний збіг ідентифікатора з CVE-YYYY-NNNN..."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            f"неправильний ідентифікатор CVE: {value!r} "
            "(очікується формат CVE-YYYY-NNNN)"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD і JSON-звіт за варіантом.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=cve_id_type,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="шлях до локальної JSON-відповіді NVD (без мережі)",
    )
    return parser


def load_response(path: Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD і повертає об'єкт."""
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def is_valid_variant(value: object) -> bool:
    """Перевіряє, що номер варіанта — ціле число 1–15, а не bool."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= 15
    )


class PayloadError(Exception):
    """Помилка отримання або читання відповіді з поясненням для stderr."""


def read_local_payload(path: Path) -> Any:
    """Читає локальну відповідь; помилки перетворює на PayloadError."""
    try:
        return load_response(path)
    except FileNotFoundError:
        raise PayloadError(f"файл не знайдено: {path}") from None
    except UnicodeDecodeError:
        raise PayloadError(f"файл не є текстом UTF-8: {path}") from None
    except json.JSONDecodeError as exc:
        raise PayloadError(
            f"некоректний JSON у файлі {path} (рядок {exc.lineno})"
        ) from None
    except OSError as exc:
        raise PayloadError(
            f"не вдалося прочитати файл {path}: {exc.strerror}"
        ) from None


def fetch_remote_payload(cve_id: str) -> Any:
    """Отримує відповідь NVD; помилки перетворює на PayloadError."""
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.JSONDecodeError:
        raise PayloadError("відповідь NVD не є коректним JSON") from None
    except requests.exceptions.Timeout:
        raise PayloadError("перевищено час очікування NVD API") from None
    except requests.exceptions.ConnectionError:
        raise PayloadError("не вдалося з'єднатися з NVD API") from None
    except requests.exceptions.HTTPError as exc:
        response = exc.response
        status = response.status_code if response is not None else "невідомо"
        raise PayloadError(
            f"NVD API повернув HTTP-помилку, статус {status}"
        ) from None
    except api_client.UnexpectedStatusError as exc:
        raise PayloadError(
            f"NVD API повернув неочікуваний статус {exc.status_code}"
        ) from None
    except requests.exceptions.RequestException:
        raise PayloadError("помилка виконання HTTP-запиту до NVD") from None


def error(message: str) -> None:
    """Виводить повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI; повертає код завершення 0, 1 або 2."""
    if not is_valid_variant(VARIANT_NUMBER):
        error("VARIANT_NUMBER має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR
    args = build_parser().parse_args(argv)

    try:
        if args.input is not None:
            payload = read_local_payload(args.input)
        else:
            payload = fetch_remote_payload(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except PayloadError as exc:
        error(str(exc))
        return EXIT_DATA_ERROR
    except ValueError as exc:
        error(f"некоректна структура даних: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
