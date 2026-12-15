"""Очищення первинної таблиці, групові зведення, NumPy та кореляція."""

import math
import re
from datetime import date

import numpy as np
import pandas as pd
from scipy import stats

VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = ("", "—")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
MIN_PAIRS = 3


class CalculationError(Exception):
    """Обчислення повернуло NaN або нескінченність."""


# ---------------------------------------------------------------- очищення
def _is_valid_date(text: str) -> bool:
    """Реальна календарна дата точно у форматі YYYY-MM-DD."""
    if not DATE_PATTERN.fullmatch(text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _to_number(column: pd.Series) -> pd.Series:
    """Рядки -> числа: прибирає пробіли, замінює кому крапкою; помилка -> NaN."""
    prepared = column.astype("string").str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(prepared, errors="coerce")


def _bad_number(values: pd.Series) -> pd.Series:
    """Маска непридатних чисел: не число, NaN, нескінченність або від'ємне."""
    finite = np.isfinite(values.to_numpy(dtype="float64"))
    return ~pd.Series(finite, index=values.index) | (values < 0)


def clean_table(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, int]:
    """Застосовує правила очищення.

    Повертає (чиста таблиця, відхилені рядки з колонкою reason, кількість дублікатів).
    """
    table = raw.copy()
    for column in ("record_id", "observed_at", "group", "x", "y"):
        table[column] = table[column].fillna("").astype(str).str.strip()

    reason = pd.Series("", index=table.index, dtype="object")

    def mark(mask: pd.Series, text: str) -> None:
        reason.loc[mask & (reason == "")] = text

    # 1. Обов'язкові поля
    mark(table["record_id"] == "", "порожній record_id")
    mark(~table["observed_at"].map(_is_valid_date), "некоректна дата observed_at")
    mark(~table["group"].isin(VALID_GROUPS), "невідома група")

    # 2. Числа: x обов'язковий, y може бути дозволеним пропуском
    x_num = _to_number(table["x"])
    mark(table["x"] == "", "відсутнє значення x")
    mark(_bad_number(x_num), "x не є скінченним невід'ємним числом")

    y_missing = table["y"].isin(MISSING_Y_MARKERS)
    y_num = _to_number(table["y"])
    mark(~y_missing & _bad_number(y_num), "y не є скінченним невід'ємним числом")

    # 3. Відхилені рядки
    rejected_mask = reason != ""
    rejected = raw.loc[rejected_mask].copy()
    rejected["reason"] = reason[rejected_mask]
    rejected = rejected.reset_index(drop=True)

    # 4. Придатні рядки та дублікати (перша поява в порядку page_1, page_2)
    valid = table.loc[~rejected_mask].copy()
    valid["x"] = x_num[~rejected_mask].astype("float64")
    valid["y"] = (
        y_num[~rejected_mask].where(~y_missing[~rejected_mask]).astype("float64")
    )
    valid["observed_at"] = pd.to_datetime(valid["observed_at"], format="%Y-%m-%d")

    before = len(valid)
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )
    duplicate_count = before - len(clean)
    return clean, rejected, duplicate_count


def quality_metrics(
    raw: pd.DataFrame, clean: pd.DataFrame, rejected: pd.DataFrame, duplicate_count: int
) -> dict[str, int]:
    """Показники якості з перевіркою балансу рядків."""
    metrics = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": int(duplicate_count),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    total = (
        metrics["rejected_count"] + metrics["duplicate_count"] + metrics["clean_count"]
    )
    if metrics["raw_count"] != total:
        raise ValueError(
            "порушено баланс: raw_count != rejected_count + duplicate_count + clean_count"
        )
    return metrics


# ---------------------------------------------------------------- зведення
def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами: кількості, середнє, медіана та above_count (y >= T)."""
    grouped = clean.groupby("group", sort=True)
    summary = grouped.agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = grouped["y"].apply(
        lambda s: int((s.dropna() >= threshold).sum())
    )
    summary = summary.reset_index()
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    summary = summary[columns].sort_values("group").reset_index(drop=True)
    for column in ("rows", "known_y", "missing_y", "above_count"):
        summary[column] = summary[column].astype(int)
    return summary


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype="float64")
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("масив y містить нескінченні значення")
    mean_y = float(np.mean(values))
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise CalculationError(
            "середнє або стандартне відхилення не є скінченним числом"
        )
    return {"mean_y": mean_y, "std_y": std_y}


# ---------------------------------------------------------------- кореляція
def correlation(x: pd.Series, y: pd.Series) -> dict[str, object]:
    """Коефіцієнт Пірсона за повними парами (x, y) з одного рядка."""
    mask = x.notna() & y.notna()
    x_pairs = x[mask].to_numpy(dtype="float64")
    y_pairs = y[mask].to_numpy(dtype="float64")
    pairs = int(mask.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.unique(x_pairs).size < 2 or np.unique(y_pairs).size < 2:
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": "ok"}


def correlation_report(clean: pd.DataFrame) -> dict[str, object]:
    """Кореляція для всього набору та для кожної групи."""
    by_group = {
        str(name): correlation(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {"overall": correlation(clean["x"], clean["y"]), "by_group": by_group}


def build_summary(
    variant: int,
    threshold: float,
    quality: dict[str, int],
    numbers: dict[str, float | None],
    corr: dict[str, object],
) -> dict[str, object]:
    """Структура summary.json (лише вбудовані типи Python)."""
    return {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numbers,
        "correlation": corr,
    }


def analyze(raw: pd.DataFrame, variant: int, threshold: float) -> dict[str, object]:
    """Повний аналіз первинної таблиці без запису файлів."""
    clean, rejected, duplicate_count = clean_table(raw)
    if clean.empty:
        raise ValueError("після очищення не залишилося придатних рядків")
    quality = quality_metrics(raw, clean, rejected, duplicate_count)
    groups = group_summary(clean, threshold)
    numbers = numpy_summary(clean)
    corr = correlation_report(clean)
    summary = build_summary(variant, threshold, quality, numbers, corr)
    return {"clean": clean, "rejected": rejected, "groups": groups, "summary": summary}
