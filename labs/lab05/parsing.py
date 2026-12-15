"""Розбір HTML-сторінок у первинні записи (без аналізу чисел)."""

from bs4 import BeautifulSoup

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(Exception):
    """Сторінка не має очікуваного контейнера або карток."""


def _text(card, selector: str) -> str:
    """Текст елемента всередині картки; порожній рядок, якщо елемента немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attr(card, selector: str, name: str) -> str:
    """Значення атрибута елемента картки; порожній рядок, якщо його немає."""
    element = card if selector == "" else card.select_one(selector)
    if element is None:
        return ""
    value = element.get(name)
    return "" if value is None else str(value).strip()


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Перетворює текст HTML на список первинних записів.

    Шукаються лише картки article.measurement всередині main#measurements.
    Поля x і y залишаються рядками (з десятковими комами та позначками пропусків).
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records: list[dict[str, object]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attr(card, "", "data-id"),
                "observed_at": _attr(card, "time", "datetime"),
                "group": _text(card, ".group"),
                "x": _text(card, ".x"),
                "y": _text(card, ".y"),
            }
        )
    return records
