"""Автоматизовані перевірки лабораторної роботи №5 (без звернень до мережі)."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import main as cli
from labs.lab05.analysis import (
    clean_table,
    correlation,
    correlation_report,
    group_summary,
    numpy_summary,
    quality_metrics,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_10"


def card(record_id="T-1", day="2026-10-19", group="group-1", x="1", y="10"):
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f'<time datetime="{day}">Дата</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span><span class="y"> {y} </span></article>'
    )


def page(*cards: str) -> str:
    return (
        '<html><body><aside><span class="y">999999</span></aside>'
        f'<main id="measurements">{"".join(cards)}</main></body></html>'
    )


def raw_table(rows: list[dict]) -> pd.DataFrame:
    records = []
    for index, row in enumerate(rows, start=1):
        record = {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": f"T-{index}",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "1",
            "y": "1",
        }
        record.update(row)
        records.append(record)
    return pd.DataFrame(records, columns=RAW_COLUMNS)


# ---------------------------------------------------------------- розбір HTML
def test_card_inside_container_is_parsed_and_outside_is_skipped():
    records = parse_page(page(card(x="5", y=" 12,5 ")), "page_1.html")
    assert len(records) == 1
    assert records[0] == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "T-1",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "5",
        "y": "12,5",
    }
    assert all(r["y"] != "999999" for r in records)


def test_missing_element_gives_empty_string():
    html = page(
        '<article class="measurement" data-id="A"><span class="x">1</span></article>'
    )
    record = parse_page(html, "page_1.html")[0]
    assert record["y"] == "" and record["group"] == "" and record["observed_at"] == ""


def test_missing_container_is_structure_error():
    with pytest.raises(PageStructureError):
        parse_page("<html><body><p>немає даних</p></body></html>", "page_1.html")


# ---------------------------------------------------------------- очищення
def test_decimal_comma_missing_y_and_bad_y():
    raw = raw_table([{"x": "2,5", "y": "3,75"}, {"y": "—"}, {"y": ""}, {"y": "abc"}])
    clean, rejected, duplicates = clean_table(raw)
    assert clean["x"].tolist()[0] == pytest.approx(2.5)
    assert clean["y"].tolist()[0] == pytest.approx(3.75)
    assert clean["y"].isna().sum() == 2  # пропуски збережено, не замінено нулем
    assert len(rejected) == 1
    assert rejected.loc[0, "y"] == "abc"
    assert rejected.loc[0, "reason"] != ""
    assert duplicates == 0


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("record_id", "  "),
        ("observed_at", "2026-02-30"),
        ("observed_at", "19.10.2026"),
        ("group", "group-5"),
        ("x", ""),
        ("x", "-1"),
        ("x", "nan"),
        ("y", "inf"),
    ],
)
def test_invalid_rows_are_rejected(field, value):
    clean, rejected, _ = clean_table(raw_table([{field: value}, {}]))
    assert len(rejected) == 1 and len(clean) == 1


def test_zero_is_valid_value():
    clean, rejected, _ = clean_table(raw_table([{"x": "0", "y": "0"}]))
    assert rejected.empty
    assert clean.loc[0, "y"] == 0.0


def test_duplicate_id_keeps_first_valid_occurrence():
    raw = raw_table(
        [
            {"record_id": "D-1", "y": "5"},
            {"record_id": "D-1", "y": "7", "source_file": "page_2.html"},
            {"record_id": "D-2"},
        ]
    )
    clean, rejected, duplicates = clean_table(raw)
    assert duplicates == 1
    assert clean["record_id"].tolist() == ["D-1", "D-2"]
    assert clean.loc[0, "y"] == 5.0 and clean.loc[0, "card_index"] == 1
    assert quality_metrics(raw, clean, rejected, duplicates)["raw_count"] == 3


# ---------------------------------------------------------------- контрольний приклад 6.2
def test_control_example():
    raw = raw_table([{"x": "1", "y": "10"}, {"x": "2", "y": ""}, {"x": "3", "y": "30"}])
    clean, rejected, duplicates = clean_table(raw)
    quality = quality_metrics(raw, clean, rejected, duplicates)
    assert quality == {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    }
    summary = group_summary(clean, threshold=30)
    row = summary.iloc[0]
    assert row["group"] == "group-1"
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1  # межа порога включна, пропуск не враховано
    numbers = numpy_summary(clean)
    assert numbers["mean_y"] == pytest.approx(20.0)
    assert numbers["std_y"] == pytest.approx(10.0)
    corr = correlation_report(clean)
    assert corr["overall"] == {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert corr["by_group"]["group-1"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_group_without_known_y():
    clean, _, _ = clean_table(raw_table([{"y": ""}, {"y": "—"}]))
    row = group_summary(clean, threshold=1).iloc[0]
    assert (
        pd.isna(row["mean_y"]) and pd.isna(row["median_y"]) and row["above_count"] == 0
    )
    assert numpy_summary(clean) == {"mean_y": None, "std_y": None}


# ---------------------------------------------------------------- кореляція
def test_negative_correlation():
    result = correlation(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1.0)
    assert np.isclose(result["r"], -1.0)


def test_constant_input_status():
    result = correlation(pd.Series([5.0, 5.0, 5.0]), pd.Series([1.0, 2.0, 3.0]))
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_are_taken_from_same_rows():
    x = pd.Series([1.0, None, 3.0, 4.0])
    y = pd.Series([2.0, 5.0, None, 8.0])
    assert correlation(x, y)["pairs"] == 2


# ---------------------------------------------------------------- запуск програми
def test_full_run_on_variant_data(tmp_path, capsys):
    out = tmp_path / "run"
    code = cli.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])
    assert code == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(cli.OUTPUT_FILES)
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]
    assert "Готово" in capsys.readouterr().out


def test_non_empty_output_dir_is_not_overwritten(tmp_path, capsys):
    (tmp_path / "old.txt").write_text("попередній результат", encoding="utf-8")
    code = cli.main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)])
    assert code != 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ["old.txt"]
    assert "не порожній" in capsys.readouterr().err


def test_missing_input_file(tmp_path, capsys):
    code = cli.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    )
    assert code != 0
    assert not (tmp_path / "out").exists()
    assert "файл не знайдено" in capsys.readouterr().err


def test_invalid_utf8(tmp_path, capsys):
    (tmp_path / "page_1.html").write_bytes(b"\xff\xfe\x00bad")
    (tmp_path / "page_2.html").write_text(page(card()), encoding="utf-8")
    code = cli.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    )
    assert code != 0
    assert "UTF-8" in capsys.readouterr().err
