"""Аналітичний звіт за двома HTML-сторінками (лабораторна робота №5)."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import CalculationError, analyze
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

PAGE_FILES = ("page_1.html", "page_2.html")
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")

# Налаштування лише свого варіанта (розділ 5 методичних вказівок)
VARIANT_SETTINGS = {
    10: {
        "domain": "Енергоспоживання: добове спостереження будівлі",
        "x": "Кількість активних приладів",
        "y": "Споживання, кВт·год",
        "threshold": 20,
    },
}


class InputError(Exception):
    """Проблема з вхідними файлами або каталогом результатів."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Парсинг HTML і аналіз даних варіанта."
    )
    parser.add_argument(
        "--input-dir", required=True, type=Path, help="каталог з page_1/2.html"
    )
    parser.add_argument(
        "--output-dir", required=True, type=Path, help="новий або порожній каталог"
    )
    return parser


def read_pages(input_dir: Path) -> pd.DataFrame:
    """Читає page_1.html і page_2.html (UTF-8) та повертає первинну таблицю."""
    records: list[dict[str, object]] = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise InputError(f"файл не знайдено: {path}") from None
        except UnicodeDecodeError:
            raise InputError(f"файл не є коректним UTF-8: {path}") from None
        except OSError:
            raise InputError(f"не вдалося прочитати файл: {path}") from None
        records.extend(parse_page(html, name))
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def check_output_dir(output_dir: Path) -> None:
    """Каталог результатів має бути новим або порожнім (без перезапису)."""
    if output_dir.exists():
        if not output_dir.is_dir():
            raise InputError(f"шлях результатів не є каталогом: {output_dir}")
        if any(output_dir.iterdir()):
            raise InputError(
                f"каталог результатів не порожній: {output_dir}; виберіть новий каталог"
            )


def write_outputs(result: dict[str, object], output_dir: Path) -> None:
    """Записує чотири вихідні файли (UTF-8, CSV без індексу)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    clean = result["clean"].copy()
    clean["observed_at"] = clean["observed_at"].dt.strftime("%Y-%m-%d")
    clean.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
    result["rejected"].to_csv(
        output_dir / "rejected.csv", index=False, encoding="utf-8"
    )
    result["groups"].to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    text = json.dumps(result["summary"], ensure_ascii=False, indent=2, allow_nan=False)
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def conclusion(result: dict[str, object], settings: dict[str, object]) -> str:
    """Короткий предметний висновок для консолі."""
    groups = result["groups"]
    best = groups["above_count"].max()
    leaders = ", ".join(groups.loc[groups["above_count"] == best, "group"])
    corr = result["summary"]["correlation"]
    overall = corr["overall"]
    lines = [
        f"Поріг: {settings['y']} >= {settings['threshold']}.",
        f"Найбільше записів, що досягли порога: {leaders} ({best}).",
    ]
    if overall["status"] == "ok":
        lines.append(
            f"Загальний r Пірсона = {overall['r']:.3f} (пар: {overall['pairs']})."
        )
    else:
        lines.append(f"Загальна кореляція: {overall['status']}.")
    for name, item in corr["by_group"].items():
        value = f"r = {item['r']:.3f}" if item["status"] == "ok" else item["status"]
        lines.append(f"  {name}: {value} (пар: {item['pairs']})")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу; повертає код завершення."""
    args = build_parser().parse_args(argv)
    settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        print(
            f"Помилка: немає налаштувань для варіанта {VARIANT_NUMBER}.",
            file=sys.stderr,
        )
        return 2
    try:
        check_output_dir(args.output_dir)
        raw = read_pages(args.input_dir)
        result = analyze(raw, VARIANT_NUMBER, settings["threshold"])
    except InputError as exc:
        print(f"Помилка вхідних даних: {exc}.", file=sys.stderr)
        return 1
    except PageStructureError as exc:
        print(f"Помилка структури сторінки: {exc}.", file=sys.stderr)
        return 1
    except CalculationError as exc:
        print(f"Помилка обчислення: {exc}.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Помилка даних: {exc}.", file=sys.stderr)
        return 1

    try:
        write_outputs(result, args.output_dir)
    except (OSError, ValueError) as exc:
        print(
            f"Помилка запису в {args.output_dir}: {exc}. Результат неповний.",
            file=sys.stderr,
        )
        return 1

    print(conclusion(result, settings))
    print(f"Готово: записано {', '.join(OUTPUT_FILES)} у {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
