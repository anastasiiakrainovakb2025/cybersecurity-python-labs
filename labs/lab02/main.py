"""Точка входу ЛР №2.

Запуск (з кореня репозиторію):
    python -m labs.lab02.main demo
    python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/certificates.json
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from labs.lab02.task1 import demo
from labs.lab02.task2 import run_analyze

# Файл за замовчуванням: labs/lab02/data/data_v10/certificates.json
DEFAULT_CERTS_FILE = Path(__file__).parent / "data" / "data_v10" / "certificates.json"


def non_negative_int(value: str) -> int:
    """Тип для argparse: ціле число >= 0. Помилка -> argparse сам покаже підказку."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} не є цілим числом") from None
    if number < 0:
        raise argparse.ArgumentTypeError("значення не може бути від'ємним")
    return number


def iso_date(value: str) -> date:
    """Тип для argparse: дата у форматі РРРР-ММ-ДД."""
    try:
        datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc).date()
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{value!r}: очікується формат РРРР-ММ-ДД"
        ) from None


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: ООП-демонстрація та монітор SSL/TLS сертифікатів (варіант 10).",
    )
    # required=True: команду (demo або analyze) треба вказати обов'язково
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="Демонстрація класів із Завдання 1")

    analyze = subparsers.add_parser("analyze", help="Аналіз термінів дії сертифікатів")
    analyze.add_argument(
        "--certs-data",
        type=Path,  # argparse сам перетворить рядок на Path
        default=DEFAULT_CERTS_FILE,
        help="шлях до JSON із сертифікатами (за замовчуванням: data_v10/certificates.json)",
    )
    analyze.add_argument(
        "--days-warning",
        type=non_negative_int,
        default=30,
        help="попереджати, якщо до закінчення лишилось не більше N днів (за замовчуванням: 30)",
    )
    analyze.add_argument(
        "--output-report",
        type=Path,
        default=None,
        help="куди зберегти звіт (за замовчуванням: ssl_expiry_report.<format> поруч з даними)",
    )
    analyze.add_argument(
        "--format",
        choices=("json", "csv"),  # будь-що інше argparse відхилить сам
        default=None,
        help="формат звіту; якщо не вказано - за розширенням --output-report, інакше json",
    )
    analyze.add_argument(
        "--today",
        type=iso_date,
        default=None,
        help="(необов'язково) вважати 'сьогодні' цією датою РРРР-ММ-ДД, для відтворюваних результатів",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Розбирає аргументи та запускає потрібну команду."""
    args = build_parser().parse_args(argv)

    # Формат логів: [INFO] текст / [WARNING] текст / [ERROR] текст
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

    if args.command == "demo":
        demo()
        return 0
    return run_analyze(
        certs_data=args.certs_data,
        days_warning=args.days_warning,
        output_report=args.output_report,
        fmt=args.format,
        today=args.today,
    )


if __name__ == "__main__":
    sys.exit(main())
