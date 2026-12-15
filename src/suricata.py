"""Построчное чтение событий из журнала Suricata EVE."""

import json
import logging
from pathlib import Path


def load_events(path: Path) -> list[dict]:
    """Вернуть события, пропуская пустые и повреждённые строки."""
    events = []
    try:
        # Читаем байты, чтобы ошибка кодировки испортила только одну строку.
        with path.open("rb") as file:
            for number, line in enumerate(file, start=1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except (ValueError, RecursionError):
                    logging.warning("Строка %s пропущена: повреждён JSON.", number)
                    continue

                if (not isinstance(event, dict) or not isinstance(event.get("event_type"), str)
                        or not event["event_type"].strip()):
                    logging.warning("Строка %s пропущена: нет типа события.", number)
                    continue
                events.append(event)
    except OSError as error:
        logging.error("Не удалось прочитать журнал %s (%s).", path, error)

    return events
