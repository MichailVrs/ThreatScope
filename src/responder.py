"""Локальное реагирование. Сетевые настройки компьютера не меняются."""

import logging

import pandas as pd


def choose_action(level: str, complete: bool) -> str:
    """Выбрать одно действие для IP за минуту, не пересчитывая риск."""
    if not complete:
        return "manual_review"
    if level == "Критический":
        return "simulate_block"
    if level == "Высокий":
        return "urgent_review"
    if level == "Средний":
        return "warn"
    if level == "Низкий":
        return "log"
    raise ValueError(f"Неизвестный уровень риска: {level}")


MESSAGES = {
    "log": "Наблюдение",
    "warn": "Предупреждение. Обратите внимание на активность IP",
    "urgent_review": "Срочно проверьте события Suricata и отчёт VirusTotal",
    "simulate_block": "Имитация блокировки IP. Доступ не ограничен",
    "manual_review": "Проверьте вручную. Нет отчёта VirusTotal, оценка предварительная",
}


def respond(summary: pd.DataFrame, show_all: bool = False) -> pd.DataFrame:
    """Записать все решения в журнал и вывести требующие внимания в консоль."""
    result = summary.copy()
    result["action"] = [
        choose_action(row.risk_level, row.risk_complete)
        for row in result.itertuples()
    ]

    # Сначала показываем самые важные события внутри каждой минуты.
    ordered = result.sort_values(["minute", "risk_score"], ascending=[True, False])
    for row in ordered.itertuples():
        score = str(row.risk_score)
        if not row.risk_complete:
            score = f"{row.risk_score}–{row.risk_upper}"
        message = (
            f"{row.minute:%d.%m.%Y %H:%M} UTC | {row.src_ip} | "
            f"{row.risk_level} ({score}) | {MESSAGES[row.action]}"
        )
        logging.info("Действие %s | %s", row.action, message)
        if show_all or row.action != "log":
            print(message)
    return result
