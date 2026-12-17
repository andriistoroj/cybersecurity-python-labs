"""Автоматизовані перевірки ЛР5 (розділ 6.3 методички)."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import main as cli
from labs.lab05.analysis import (
    STATUS_CONSTANT,
    STATUS_INSUFFICIENT,
    STATUS_OK,
    analyze,
    clean_records,
    correlation,
)
from labs.lab05.parsing import (
    RAW_COLUMNS,
    PageStructureError,
    parse_page,
)

VARIANT_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_03"


def make_card(
    record_id: str = "T-001",
    date: str = "2026-10-19",
    group: str = "group-1",
    x: str = "10",
    y: str = "100,00",
) -> str:
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f"<h2>Спостереження <span>1</span></h2>"
        f'<time datetime="{date}">Дата: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>'
        f'<span class="y"> {y} </span>'
        "</article>"
    )


def make_page(*cards: str, outside: str = "") -> str:
    return (
        "<html><body>"
        f"{outside}"
        f'<main id="measurements">{"".join(cards)}</main>'
        "</body></html>"
    )


def raw_frame(rows: list[dict[str, object]]) -> pd.DataFrame:
    base = {
        "source_file": "page_1.html",
        "observed_at": "2026-10-19",
        "group": "group-1",
    }
    records = [
        {**base, "card_index": index, **row}
        for index, row in enumerate(rows, start=1)
    ]
    return pd.DataFrame(records, columns=list(RAW_COLUMNS))


# --- Розбір HTML -----------------------------------------------------------


def test_card_inside_container_is_parsed_and_outside_is_skipped():
    outside = (
        '<aside><span class="y">999999</span></aside>'
        '<article class="measurement" data-id="OUT-1">'
        '<span class="x">1</span></article>'
    )
    html = make_page(make_card(record_id="IN-1"), outside=outside)

    records = parse_page(html, "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "IN-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "10",
            "y": "100,00",
        }
    ]


def test_missing_y_element_becomes_empty_string():
    card = (
        '<article class="measurement" data-id="T-2">'
        '<time datetime="2026-10-19"></time>'
        '<span class="group">group-2</span><span class="x">5</span>'
        "</article>"
    )
    records = parse_page(make_page(card), "page_2.html")
    assert records[0]["y"] == ""
    assert records[0]["group"] == "group-2"


def test_page_without_container_raises_structure_error():
    with pytest.raises(PageStructureError):
        parse_page("<html><body><p>немає даних</p></body></html>", "p.html")


def test_container_without_cards_raises_structure_error():
    with pytest.raises(PageStructureError):
        parse_page(make_page(), "p.html")


# --- Очищення --------------------------------------------------------------


def test_decimal_comma_is_converted_to_number():
    result = clean_records(
        raw_frame([{"record_id": "A", "x": "12,5", "y": " 1234,5 "}])
    )
    assert result.clean.loc[0, "x"] == pytest.approx(12.5)
    assert result.clean.loc[0, "y"] == pytest.approx(1234.5)


def test_missing_y_is_kept_and_wrong_y_text_is_rejected():
    raw = raw_frame(
        [
            {"record_id": "A", "x": "1", "y": "—"},
            {"record_id": "B", "x": "2", "y": ""},
            {"record_id": "C", "x": "3", "y": "abc"},
        ]
    )
    result = clean_records(raw)

    assert list(result.clean["record_id"]) == ["A", "B"]
    assert result.clean["y"].isna().all()
    assert list(result.rejected["record_id"]) == ["C"]
    assert result.rejected.loc[0, "y"] == "abc"
    assert result.rejected.loc[0, "reason"] != ""
    assert result.quality["missing_y_count"] == 2


@pytest.mark.parametrize(
    ("row", "fragment"),
    [
        ({"record_id": "  ", "x": "1", "y": "1"}, "record_id"),
        (
            {"record_id": "A", "observed_at": "2026-02-30", "x": "1"},
            "дата",
        ),
        ({"record_id": "A", "observed_at": "2026-1-5", "x": "1"}, "дата"),
        ({"record_id": "A", "group": "group-5", "x": "1"}, "група"),
        ({"record_id": "A", "x": "-1", "y": "1"}, "від'ємне значення x"),
        ({"record_id": "A", "x": "", "y": "1"}, "x не є числом"),
        ({"record_id": "A", "x": "1", "y": "inf"}, "скінченним"),
        ({"record_id": "A", "x": "1", "y": "NaN"}, "y не є числом"),
    ],
    ids=[
        "empty-record-id",
        "impossible-date",
        "short-date-format",
        "unknown-group",
        "negative-x",
        "missing-x",
        "infinite-y",
        "nan-y",
    ],
)
def test_invalid_rows_are_rejected_with_reason(row, fragment):
    result = clean_records(raw_frame([{"y": "1", **row}]))
    assert result.quality["clean_count"] == 0
    assert fragment in result.rejected.loc[0, "reason"]


def test_zero_is_a_known_value():
    result = clean_records(
        raw_frame([{"record_id": "A", "x": "0", "y": "0,00"}])
    )
    assert result.clean.loc[0, "x"] == 0
    assert result.clean.loc[0, "y"] == 0
    assert result.quality["missing_y_count"] == 0


# --- Повторення ID ---------------------------------------------------------


def test_first_valid_duplicate_is_kept_and_counted_separately():
    raw = raw_frame(
        [
            {"record_id": "A", "x": "bad", "y": "1"},
            {"record_id": "A", "x": "1", "y": "10"},
            {"record_id": "A", "x": "2", "y": "20"},
            {"record_id": "B", "x": "3", "y": "30"},
        ]
    )
    result = clean_records(raw)

    assert result.quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 0,
    }
    first = result.clean[result.clean["record_id"] == "A"].iloc[0]
    assert first["x"] == 1
    assert first["card_index"] == 2


# --- Контрольний приклад із розділу 6.2 ------------------------------------


def test_control_example_from_section_6_2():
    raw = raw_frame(
        [
            {"record_id": "R1", "x": "1", "y": "10"},
            {"record_id": "R2", "x": "2", "y": ""},
            {"record_id": "R3", "x": "3", "y": "30"},
        ]
    )

    result = analyze(raw, threshold=30, variant=1)

    summary = result.group_summary.to_dict(orient="records")
    assert summary == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20.0),
            "median_y": pytest.approx(20.0),
            "above_count": 1,
        }
    ]
    assert result.summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {
            "mean_y": pytest.approx(20.0),
            "std_y": pytest.approx(10.0),
        },
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": STATUS_INSUFFICIENT},
            "by_group": {
                "group-1": {
                    "pairs": 2,
                    "r": None,
                    "status": STATUS_INSUFFICIENT,
                }
            },
        },
    }


# --- Кореляція -------------------------------------------------------------


def test_reverse_pairs_give_correlation_close_to_minus_one():
    result = correlation(
        pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0])
    )
    assert result["status"] == STATUS_OK
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_column_gives_constant_input():
    result = correlation(
        pd.Series([100.0, 100.0, 100.0]), pd.Series([1.0, 2.0, 3.0])
    )
    assert result == {"pairs": 3, "r": None, "status": STATUS_CONSTANT}


def test_pairs_are_selected_with_one_mask():
    x = pd.Series([1.0, np.nan, 3.0, 4.0])
    y = pd.Series([2.0, 5.0, np.nan, 8.0])
    result = correlation(x, y)
    assert result["pairs"] == 2
    assert result["status"] == STATUS_INSUFFICIENT


# --- Повний запуск на даних варіанта 3 (розділ 6.1) ------------------------


def test_full_run_on_variant_data(tmp_path, capsys):
    out_dir = tmp_path / "run"

    code = cli.main(
        ["--input-dir", str(VARIANT_DIR), "--output-dir", str(out_dir)]
    )

    assert code == cli.EXIT_OK
    assert sorted(p.name for p in out_dir.iterdir()) == sorted(
        cli.OUTPUT_FILES
    )
    summary = json.loads((out_dir / "summary.json").read_text("utf-8"))
    assert summary["variant"] == 3
    assert summary["threshold"] == 500
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == (
        STATUS_CONSTANT
    )
    groups = pd.read_csv(out_dir / "group_summary.csv")
    assert list(groups["rows"]) == [9, 9, 8, 8]
    assert list(groups["known_y"]) == [8, 8, 8, 8]
    assert "Успіх" in capsys.readouterr().out


def test_non_empty_output_dir_is_not_overwritten(tmp_path, capsys):
    (tmp_path / "old.txt").write_text("попередній результат", "utf-8")

    code = cli.main(
        ["--input-dir", str(VARIANT_DIR), "--output-dir", str(tmp_path)]
    )

    assert code == cli.EXIT_OUTPUT_NOT_EMPTY
    assert [p.name for p in tmp_path.iterdir()] == ["old.txt"]
    assert "непорожній" in capsys.readouterr().err


def test_missing_input_dir_gives_input_error(tmp_path, capsys):
    code = cli.main(
        [
            "--input-dir",
            str(tmp_path / "nope"),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )

    assert code == cli.EXIT_INPUT_ERROR
    assert not (tmp_path / "out").exists()
    err = capsys.readouterr().err
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_utf8_gives_input_error(tmp_path, capsys):
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    (in_dir / "page_1.html").write_bytes(b"\xff\xfe\x00bad")
    (in_dir / "page_2.html").write_text(make_page(make_card()), "utf-8")

    code = cli.main(
        ["--input-dir", str(in_dir), "--output-dir", str(tmp_path / "out")]
    )

    assert code == cli.EXIT_INPUT_ERROR
    assert "UTF-8" in capsys.readouterr().err


def test_wrong_structure_gives_structure_error(tmp_path):
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    for name in ("page_1.html", "page_2.html"):
        (in_dir / name).write_text("<html><body></body></html>", "utf-8")

    code = cli.main(
        ["--input-dir", str(in_dir), "--output-dir", str(tmp_path / "out")]
    )

    assert code == cli.EXIT_STRUCTURE_ERROR
    assert not (tmp_path / "out").exists()


def test_no_valid_rows_gives_error(tmp_path):
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    page = make_page(make_card(x="-5"))
    for name in ("page_1.html", "page_2.html"):
        (in_dir / name).write_text(page, "utf-8")

    code = cli.main(
        ["--input-dir", str(in_dir), "--output-dir", str(tmp_path / "out")]
    )

    assert code == cli.EXIT_NO_VALID_ROWS
    assert not (tmp_path / "out").exists()


def test_all_missing_y_gives_null_summary(tmp_path):
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    cards = [make_card(record_id=f"M-{i}", x=str(i), y="—") for i in range(4)]
    for name in ("page_1.html", "page_2.html"):
        (in_dir / name).write_text(make_page(*cards), "utf-8")
    out_dir = tmp_path / "out"

    assert (
        cli.main(["--input-dir", str(in_dir), "--output-dir", str(out_dir)])
        == cli.EXIT_OK
    )

    summary = json.loads((out_dir / "summary.json").read_text("utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"]["status"] == STATUS_INSUFFICIENT
    groups = pd.read_csv(out_dir / "group_summary.csv")
    assert groups.loc[0, "above_count"] == 0
    assert pd.isna(groups.loc[0, "mean_y"])
