"""Завдання 2 (варіант 10). Монітор термінів дії SSL/TLS сертифікатів.

Що робить утиліта:
    1. Читає JSON із даними сертифікатів (domain, issuer, validFrom, validTo, keyLength).
    2. Рахує, скільки днів лишилось до закінчення терміну дії (datetime + timedelta).
    3. Знаходить сертифікати, що скоро спливають, уже прострочені або мають
       застарілий алгоритм підпису (регулярний вираз re).
    4. Рахує сертифікати за видавцями (collections.Counter).
    5. Зберігає звіт у JSON/CSV і виводить сповіщення через logging.warning.
"""

from __future__ import annotations

import csv
import json
import logging
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------------
# Константи
# ----------------------------------------------------------------------------
STATUS_OK = "OK"
STATUS_WARNING = "WARNING"
STATUS_EXPIRED = "EXPIRED"

# Застарілі алгоритми підпису: MD2/MD4/MD5 та SHA-1.
# (?!\d) - після "sha1" не повинна йти цифра, інакше "sha1" збігся б з "sha128..."
# IGNORECASE - не зважаємо на регістр: "SHA1withRSA" = "sha1WithRSAEncryption"
WEAK_SIGNATURE_PATTERN = re.compile(r"(md[245]|sha-?1(?!\d))", re.IGNORECASE)

MIN_RSA_KEY_BITS = 2048  # RSA-ключі коротші за це вважаємо слабкими
DATE_FORMAT = "%Y-%m-%d"
REQUIRED_FIELDS = ("domain", "issuer", "validFrom", "validTo", "keyLength")

CSV_COLUMNS = [
    "domain",
    "issuer",
    "valid_from",
    "valid_to",
    "days_left",
    "status",
    "signature_algorithm",
    "key_length",
    "weak_signature",
    "weak_key",
    "notes",
]


class CertDataError(Exception):
    """Помилка читання або розбору файлу із сертифікатами."""


# ----------------------------------------------------------------------------
# Класи даних
# ----------------------------------------------------------------------------
@dataclass
class Certificate:
    """Сертифікат, прочитаний із JSON."""

    domain: str
    issuer: str
    valid_from: date
    valid_to: date
    key_length: int
    signature_algorithm: str = "unknown"

    def days_left(self, today: date) -> int:
        """Скільки днів до закінчення. Від'ємне число = уже прострочений."""
        delta: timedelta = self.valid_to - today
        return delta.days

    def has_weak_signature(self) -> bool:
        """Чи застарілий алгоритм підпису (перевірка регулярним виразом)."""
        return WEAK_SIGNATURE_PATTERN.search(self.signature_algorithm) is not None

    def has_weak_key(self) -> bool:
        """RSA-ключ коротший за 2048 біт. Для ECDSA 256 біт - це нормально."""
        return (
            "rsa" in self.signature_algorithm.lower()
            and self.key_length < MIN_RSA_KEY_BITS
        )


@dataclass
class AuditEntry:
    """Результат перевірки одного сертифіката (рядок звіту)."""

    domain: str
    issuer: str
    valid_from: str
    valid_to: str
    days_left: int
    status: str
    signature_algorithm: str
    key_length: int
    weak_signature: bool
    weak_key: bool
    notes: list[str] = field(default_factory=list)


# ----------------------------------------------------------------------------
# Читання даних
# ----------------------------------------------------------------------------
def _parse_date(value: Any, field_name: str) -> date:
    """Перетворює рядок "РРРР-ММ-ДД" на date або кидає ValueError."""
    if not isinstance(value, str):
      raise TypeError(f"поле {field_name} має бути рядком")
    try:
       return datetime.strptime(value, DATE_FORMAT).replace(tzinfo=timezone.utc).date()
    except ValueError:
        raise ValueError(f"поле {field_name}: невірна дата {value!r}") from None


def _parse_certificate(raw: Any) -> Certificate:
    """Перетворює один JSON-об'єкт на Certificate. Помилка -> ValueError."""
    if not isinstance(raw, dict):
       raise TypeError("запис має бути JSON-об'єктом")
    missing = [name for name in REQUIRED_FIELDS if name not in raw]
    if missing:
        raise ValueError(f"відсутні поля: {', '.join(missing)}")

    key_length = raw["keyLength"]
    # bool в Python - це підклас int, тому окремо виключаємо True/False
    if (
        isinstance(key_length, bool)
        or not isinstance(key_length, int)
        or key_length <= 0
    ):
        raise ValueError(f"keyLength має бути додатним цілим, отримано {key_length!r}")

    valid_from = _parse_date(raw["validFrom"], "validFrom")
    valid_to = _parse_date(raw["validTo"], "validTo")
    if valid_to < valid_from:
        raise ValueError("validTo раніше за validFrom")

    return Certificate(
        domain=str(raw["domain"]),
        issuer=str(raw["issuer"]),
        valid_from=valid_from,
        valid_to=valid_to,
        key_length=key_length,
        signature_algorithm=str(raw.get("signatureAlgorithm", "unknown")),
    )


def load_certificates(path: Path) -> list[Certificate]:
    """Читає файл. Некоректні записи пропускає (з logging.error), решту повертає."""
    if not path.is_file():
        raise CertDataError(f"Файл не знайдено: {path}")
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as error:
        raise CertDataError(f"Файл {path} не є коректним JSON: {error}") from error
    except OSError as error:
        raise CertDataError(f"Не вдалося прочитати {path}: {error}") from error

    if not isinstance(data, list):
        raise CertDataError("Очікувався JSON-масив сертифікатів")

    certificates: list[Certificate] = []
    for index, raw in enumerate(data, start=1):
        try:
            certificates.append(_parse_certificate(raw))
        except ValueError as error:
            logger.error("Запис №%d пропущено: %s", index, error)
    return certificates


# ----------------------------------------------------------------------------
# Аналіз
# ----------------------------------------------------------------------------
def classify(cert: Certificate, today: date, days_warning: int) -> AuditEntry:
    """Визначає статус сертифіката та формує примітки."""
    days_left = cert.days_left(today)
    notes: list[str] = []

    if days_left < 0:
        status = STATUS_EXPIRED
        notes.append(f"прострочений {-days_left} дн. тому")
    elif days_left <= days_warning:
        status = STATUS_WARNING
        notes.append(f"спливає через {days_left} дн.")
    else:
        status = STATUS_OK

    weak_signature = cert.has_weak_signature()
    weak_key = cert.has_weak_key()
    if weak_signature:
        notes.append("застарілий алгоритм підпису")
    if weak_key:
        notes.append(f"короткий RSA-ключ ({cert.key_length} біт)")

    return AuditEntry(
        domain=cert.domain,
        issuer=cert.issuer,
        valid_from=cert.valid_from.isoformat(),
        valid_to=cert.valid_to.isoformat(),
        days_left=days_left,
        status=status,
        signature_algorithm=cert.signature_algorithm,
        key_length=cert.key_length,
        weak_signature=weak_signature,
        weak_key=weak_key,
        notes=notes,
    )


def count_by_issuer(certificates: list[Certificate]) -> Counter[str]:
    """Скільки сертифікатів видав кожен видавець."""
    return Counter(cert.issuer for cert in certificates)


def build_summary(entries: list[AuditEntry]) -> dict[str, int]:
    """Підсумкові лічильники для звіту."""
    return {
        "total": len(entries),
        "ok": sum(1 for e in entries if e.status == STATUS_OK),
        "warning": sum(1 for e in entries if e.status == STATUS_WARNING),
        "expired": sum(1 for e in entries if e.status == STATUS_EXPIRED),
        "weak_algorithm": sum(1 for e in entries if e.weak_signature),
        "weak_key": sum(1 for e in entries if e.weak_key),
    }


# ----------------------------------------------------------------------------
# Виведення та збереження
# ----------------------------------------------------------------------------
def print_table(entries: list[AuditEntry]) -> None:
    """Друкує таблицю статусів сертифікатів."""
    header = f"{'Domain':<30}{'Issuer':<16}{'Days Left':<12}{'Status':<10}Signature Alg"
    print(header)
    print("-" * 90)
    for e in entries:
        weak = " (WEAK)" if e.weak_signature or e.weak_key else ""
        print(
            f"{e.domain:<30}{e.issuer:<16}{str(e.days_left) + ' days':<12}"
            f"{e.status:<10}{e.signature_algorithm}{weak}"
        )


def print_issuer_stats(issuers: Counter[str]) -> None:
    """Друкує статистику за видавцями (від найчастіших)."""
    for issuer, count in issuers.most_common():
        print(f"{issuer:<16}: {count}")


def emit_warnings(entries: list[AuditEntry], days_warning: int) -> None:
    """Сповіщення через logging.warning."""
    for e in entries:
        if e.status != STATUS_OK or e.weak_signature or e.weak_key:
            logger.warning("%s [%s]: %s", e.domain, e.status, "; ".join(e.notes))

    summary = build_summary(entries)
    if summary["expired"]:
        logger.warning("%d certificate(s) EXPIRED!", summary["expired"])
    if summary["warning"]:
        logger.warning(
            "%d certificate(s) expiring within %d days!",
            summary["warning"],
            days_warning,
        )
    if summary["weak_algorithm"] or summary["weak_key"]:
        logger.warning(
            "%d certificate(s) use weak signature algorithm, %d have weak key length!",
            summary["weak_algorithm"],
            summary["weak_key"],
        )


def save_report(
    path: Path,
    fmt: str,
    entries: list[AuditEntry],
    issuers: Counter[str],
    today: date,
    days_warning: int,
) -> None:
    """Зберігає звіт у JSON або CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        report = {
            "generated_for_date": today.isoformat(),
            "days_warning": days_warning,
            "summary": build_summary(entries),
            "issuer_statistics": dict(issuers.most_common()),
            "certificates": [asdict(e) for e in entries],
        }
        with path.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
    elif fmt == "csv":
        # newline="" потрібен модулю csv, щоб не було зайвих порожніх рядків у Windows
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            for e in entries:
                row = asdict(e)
                row["notes"] = "; ".join(e.notes)  # список -> один рядок
                writer.writerow(row)
    else:
        raise ValueError(f"Непідтримуваний формат: {fmt}")


# ----------------------------------------------------------------------------
# Головна функція режиму analyze
# ----------------------------------------------------------------------------
def run_analyze(
    certs_data: Path,
    days_warning: int,
    output_report: Path | None,
    fmt: str | None,
    today: date | None = None,
) -> int:
    """Виконує аналіз. Повертає код завершення: 0 - успіх, 1 - помилка."""
    # Формат: явно заданий, або за розширенням файлу звіту, або json за замовчуванням
    if fmt is None:
        fmt = output_report.suffix.lstrip(".").lower() if output_report else "json"
        if fmt not in ("json", "csv"):
            fmt = "json"
    if output_report is None:
        output_report = certs_data.parent / f"ssl_expiry_report.{fmt}"
    # today можна задати вручну (для відтворюваних результатів), інакше - сьогодні
    today = today or datetime.now(timezone.utc).date()

    logger.info("Loading SSL certificates data from %s...", certs_data)
    try:
        certificates = load_certificates(certs_data)
    except CertDataError as error:
        logger.error("%s", error)
        return 1
    logger.info("Audited %d domain certificates.", len(certificates))

    entries = [classify(cert, today, days_warning) for cert in certificates]
    entries.sort(key=lambda e: e.days_left)  # найтермінівші зверху
    issuers = count_by_issuer(certificates)

    print("\n=== Certificate Expiry & Safety Status ===")
    print_table(entries)
    print("\n=== Issuer Statistics ===")
    print_issuer_stats(issuers)
    print()

    emit_warnings(entries, days_warning)

    try:
        save_report(output_report, fmt, entries, issuers, today, days_warning)
    except OSError as error:
        logger.error("Не вдалося зберегти звіт %s: %s", output_report, error)
        return 1
    logger.info("Report saved to %s", output_report)
    return 0
