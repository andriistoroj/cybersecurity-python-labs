"""CLI ЛР5: HTML-сторінки варіанта -> очищені дані та аналітичний звіт."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from labs.lab05 import analysis, parsing
from shared.formatting import print_student_header
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_STRUCTURE_ERROR = 3
EXIT_NO_VALID_ROWS = 4
EXIT_CALCULATION_ERROR = 5
EXIT_OUTPUT_NOT_EMPTY = 6
EXIT_WRITE_ERROR = 7

OUTPUT_FILES = (
    "clean.csv",
    "rejected.csv",
    "group_summary.csv",
    "summary.json",
)


@dataclass(frozen=True)
class VariantSettings:
    domain: str
    unit: str
    x_meaning: str
    y_meaning: str
    threshold: int


# Реалізовано лише власний варіант (VARIANT_NUMBER із shared/student.py).
VARIANTS = {
    3: VariantSettings(
        domain="Книжковий каталог",
        unit="видання",
        x_meaning="кількість сторінок",
        y_meaning="ціна, грн",
        threshold=500,
    ),
}


class OutputDirError(Exception):
    """Каталог результатів непорожній або не є каталогом."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description=(
            "Розбір двох HTML-сторінок варіанта, очищення даних, групові "
            "зведення та кореляція Пірсона."
        ),
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог для результатів",
    )
    return parser


def check_output_dir(output_dir: Path) -> None:
    """Дозволити лише відсутній або порожній каталог результатів."""
    if not output_dir.exists():
        return
    if not output_dir.is_dir():
        raise OutputDirError(
            f"шлях результатів існує і не є каталогом: {output_dir}"
        )
    if any(output_dir.iterdir()):
        raise OutputDirError(
            f"каталог результатів непорожній: {output_dir}. "
            "Попередні результати не перезаписано; вкажіть новий "
            "або порожній каталог"
        )


def write_outputs(result: analysis.AnalysisResult, output_dir: Path) -> None:
    """Записати чотири вихідні файли у UTF-8 (CSV без індексу pandas)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    result.clean.to_csv(
        output_dir / "clean.csv",
        index=False,
        encoding="utf-8",
        date_format=analysis.DATE_FORMAT,
    )
    result.rejected.to_csv(
        output_dir / "rejected.csv", index=False, encoding="utf-8"
    )
    result.group_summary.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    text = json.dumps(
        result.summary, ensure_ascii=False, indent=2, allow_nan=False
    )
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = VARIANTS.get(VARIANT_NUMBER)
    if settings is None:
        error(f"налаштування для варіанта {VARIANT_NUMBER} не реалізовано")
        return EXIT_USAGE_ERROR
    print_student_header(STUDENT_NAME, GROUP_NAME, VARIANT_NUMBER)

    try:
        check_output_dir(args.output_dir)
        raw = parsing.load_pages(args.input_dir)
        result = analysis.analyze(
            raw, threshold=settings.threshold, variant=VARIANT_NUMBER
        )
    except OutputDirError as exc:
        error(str(exc))
        return EXIT_OUTPUT_NOT_EMPTY
    except parsing.InputDataError as exc:
        error(str(exc))
        return EXIT_INPUT_ERROR
    except parsing.PageStructureError as exc:
        error(f"неправильна структура сторінки: {exc}")
        return EXIT_STRUCTURE_ERROR
    except analysis.NoValidRowsError as exc:
        error(f"{exc} (вхідний каталог: {args.input_dir})")
        return EXIT_NO_VALID_ROWS
    except analysis.CalculationError as exc:
        error(f"помилка обчислення: {exc}. Файли не записано")
        return EXIT_CALCULATION_ERROR

    try:
        write_outputs(result, args.output_dir)
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        error(
            f"не вдалося записати результати до {args.output_dir}: "
            f"{reason}. Результат неповний"
        )
        return EXIT_WRITE_ERROR

    quality = result.summary["quality"]
    print(
        f"{settings.domain}: одиниця — {settings.unit}; "
        f"x — {settings.x_meaning}; y — {settings.y_meaning}; "
        f"T = {settings.threshold}"
    )
    print(
        "Рядків: первинних {raw_count}, відхилених {rejected_count}, "
        "повторів {duplicate_count}, чистих {clean_count}, "
        "пропусків y {missing_y_count}".format(**quality)
    )
    print(f"Успіх: записано {len(OUTPUT_FILES)} файли до {args.output_dir}:")
    for name in OUTPUT_FILES:
        print(f"  {args.output_dir / name}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
