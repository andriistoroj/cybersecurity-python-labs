"""Розбір HTML-сторінок варіанта на первинні записи (Beautiful Soup)."""

from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"
PAGE_FILES = ("page_1.html", "page_2.html")
RAW_COLUMNS = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)


class InputDataError(Exception):
    """Вхідний каталог або файл відсутній чи не читається як UTF-8."""


class PageStructureError(Exception):
    """На сторінці немає контейнера або карток очікуваної структури."""


def _field_text(card: Tag, selector: str) -> str:
    """Текст першого елемента всередині картки або "" за його відсутності."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attribute(element: Tag | None, name: str) -> str:
    """Значення атрибута як рядок або "" за відсутності елемента/атрибута."""
    if element is None:
        return ""
    value = element.get(name)
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(value)
    return str(value)


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Перетворити текст HTML на первинні записи.

    Функція не читає файлів і не перетворює числа: x та y лишаються
    рядками з десятковими комами й позначками пропусків. Картки шукаються
    лише всередині контейнера main#measurements, тому службові елементи
    поза ним до таблиці не потрапляють.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: немає контейнера {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері {CONTAINER_SELECTOR} "
            f"немає карток {CARD_SELECTOR}"
        )

    records: list[dict[str, object]] = []
    for card_index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": _attribute(card, "data-id"),
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def read_html(path: Path) -> str:
    """Прочитати HTML-файл як UTF-8 зі зрозумілими помилками."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise InputDataError(f"файл не знайдено: {path}") from None
    except UnicodeDecodeError:
        raise InputDataError(
            f"файл не є коректним текстом UTF-8: {path}"
        ) from None
    except OSError as exc:
        raise InputDataError(
            f"не вдалося прочитати файл {path}: {exc.strerror}"
        ) from None


def load_pages(input_dir: Path) -> pd.DataFrame:
    """Прочитати page_1.html і page_2.html та скласти первинну таблицю."""
    if not input_dir.is_dir():
        raise InputDataError(f"вхідний каталог не знайдено: {input_dir}")
    records: list[dict[str, object]] = []
    for file_name in PAGE_FILES:
        html = read_html(input_dir / file_name)
        records.extend(parse_page(html, file_name))
    return pd.DataFrame(records, columns=list(RAW_COLUMNS))
