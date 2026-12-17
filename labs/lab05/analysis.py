"""Очищення первинної таблиці, групові зведення, NumPy та кореляція."""

import math
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

ALLOWED_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = ("", "—")
DATE_FORMAT = "%Y-%m-%d"
DATE_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
MIN_PAIRS = 3

STATUS_OK = "ok"
STATUS_INSUFFICIENT = "insufficient_data"
STATUS_CONSTANT = "constant_input"

CLEAN_COLUMNS = list(RAW_COLUMNS)
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class CalculationError(Exception):
    """Обчислення дало NaN, нескінченність або порушило баланс рядків."""


class NoValidRowsError(Exception):
    """Після очищення не лишилося жодного придатного рядка."""


@dataclass
class CleaningResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


@dataclass
class AnalysisResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict[str, Any]


def _text(series: pd.Series) -> pd.Series:
    """Рядкове представлення стовпця без пробілів на краях."""
    return series.fillna("").astype(str).str.strip()


def parse_numbers(text: pd.Series) -> pd.Series:
    """Перетворити текст із десятковою комою або крапкою на числа.

    Текст, який не є числом, стає пропуском (errors="coerce"), тому
    дозволеність пропуску потрібно визначати за первинним текстом.
    """
    normalized = _text(text).str.replace(",", ".", regex=False)
    return pd.to_numeric(normalized, errors="coerce").astype("float64")


def _number_problem(
    name: str, text: pd.Series, number: pd.Series
) -> pd.Series:
    """Причина непридатності числового поля або "" для правильного."""
    reason = pd.Series("", index=text.index, dtype="object")
    not_number = number.isna()
    not_finite = number.notna() & ~np.isfinite(number)
    negative = number.notna() & np.isfinite(number) & (number < 0)
    quoted = "'" + text + "'"
    reason[negative] = f"від'ємне значення {name}: " + quoted[negative]
    reason[not_finite] = (
        f"{name} не є скінченним числом: " + quoted[not_finite]
    )
    reason[not_number] = f"{name} не є числом: " + quoted[not_number]
    return reason


def _first_reason(rules: list[tuple[pd.Series, pd.Series]]) -> pd.Series:
    """Для кожного рядка взяти першу причину за порядком правил."""
    index = rules[0][0].index
    reason = pd.Series("", index=index, dtype="object")
    for mask, text in rules:
        target = mask & (reason == "")
        reason[target] = text[target]
    return reason


def clean_records(raw: pd.DataFrame) -> CleaningResult:
    """Застосувати правила розділу 3.3 у визначеному порядку."""
    raw = raw.reset_index(drop=True)
    record_id = _text(raw["record_id"])
    observed_text = _text(raw["observed_at"])
    group = _text(raw["group"])
    x_text = _text(raw["x"])
    y_text = _text(raw["y"])

    # 1. Обов'язкові поля.
    observed_at = pd.to_datetime(
        observed_text, format=DATE_FORMAT, errors="coerce"
    )
    bad_date = ~observed_text.str.fullmatch(DATE_PATTERN) | observed_at.isna()
    # 2. Числові поля: x обов'язковий, y може бути дозволеним пропуском.
    x = parse_numbers(x_text)
    y_missing = y_text.isin(MISSING_Y_MARKERS)
    y = parse_numbers(y_text).where(~y_missing)
    x_problem = _number_problem("x", x_text, x)
    y_problem = _number_problem("y", y_text, y).where(~y_missing, "")

    reason = _first_reason(
        [
            (
                record_id == "",
                pd.Series("порожній record_id", index=raw.index),
            ),
            (
                bad_date,
                "неправильна дата observed_at: '" + observed_text + "'",
            ),
            (~group.isin(ALLOWED_GROUPS), "невідома група: '" + group + "'"),
            (x_problem != "", x_problem),
            (y_problem != "", y_problem),
        ]
    )

    # 3. Відхилення непридатних рядків з їхніми первинними полями.
    rejected_mask = reason != ""
    rejected = raw.loc[rejected_mask, list(RAW_COLUMNS)].copy()
    rejected["reason"] = reason[rejected_mask]
    rejected = rejected.reset_index(drop=True)[REJECTED_COLUMNS]

    valid = pd.DataFrame(
        {
            "source_file": raw["source_file"],
            "card_index": raw["card_index"].astype("int64"),
            "record_id": record_id,
            "observed_at": observed_at,
            "group": group,
            "x": x,
            "y": y,
        }
    )[~rejected_mask]

    # 4. Дублікати за record_id: лишається перша поява в порядку карток.
    clean = valid.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)[CLEAN_COLUMNS]

    quality = {
        "raw_count": int(len(raw)),
        "rejected_count": int(len(rejected)),
        "duplicate_count": int(len(valid) - len(clean)),
        "clean_count": int(len(clean)),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    balance = (
        quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    )
    if quality["raw_count"] != balance:
        raise CalculationError(
            "порушено рівність raw_count = rejected_count + "
            "duplicate_count + clean_count"
        )
    return CleaningResult(clean=clean, rejected=rejected, quality=quality)


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Групове зведення y; above_count рахує лише відомі y >= threshold."""
    data = clean.assign(above=clean["y"] >= threshold)
    summary = data.groupby("group").agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
        above_count=("above", "sum"),
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary = summary.reset_index().sort_values("group")
    for column in ("rows", "known_y", "missing_y", "above_count"):
        summary[column] = summary[column].astype("int64")
    return summary.reset_index(drop=True)[SUMMARY_COLUMNS]


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("масив y містить нескінченні значення")
    mean_y = float(np.mean(values))
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise CalculationError(
            "середнє або стандартне відхилення y не є скінченним числом"
        )
    return {"mean_y": mean_y, "std_y": std_y}


def correlation(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Коефіцієнт Пірсона для повних пар (x, y) зі статусом."""
    complete = x.notna() & y.notna()
    x_pairs = x[complete].to_numpy(dtype=float)
    y_pairs = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": STATUS_INSUFFICIENT}
    if np.unique(x_pairs).size < 2 or np.unique(y_pairs).size < 2:
        return {"pairs": pairs, "r": None, "status": STATUS_CONSTANT}
    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт Пірсона не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": STATUS_OK}


def correlation_report(clean: pd.DataFrame) -> dict[str, Any]:
    """Кореляція для всього набору та окремо для кожної групи."""
    by_group = {
        str(name): correlation(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {
        "overall": correlation(clean["x"], clean["y"]),
        "by_group": by_group,
    }


def analyze(
    raw: pd.DataFrame, threshold: float, variant: int
) -> AnalysisResult:
    """Повний аналіз первинної таблиці без запису файлів."""
    cleaned = clean_records(raw)
    if cleaned.quality["clean_count"] == 0:
        raise NoValidRowsError("після очищення не лишилося придатних рядків")
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": cleaned.quality,
        "numpy_summary": numpy_summary(cleaned.clean),
        "correlation": correlation_report(cleaned.clean),
    }
    return AnalysisResult(
        clean=cleaned.clean,
        rejected=cleaned.rejected,
        group_summary=summarize_groups(cleaned.clean, threshold),
        summary=summary,
    )
