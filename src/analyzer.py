"""Группировка DNS-запросов и предупреждений по клиентам и минутам."""

import logging
from datetime import datetime, timezone
from ipaddress import ip_address

import pandas as pd


def event_row(event: dict) -> dict | None:
    """Выбрать нужные поля одного события. Остальные типы событий игнорируем."""
    kind = event["event_type"]
    if kind not in ("dns", "alert"):
        return None

    details = event.get(kind)
    if not isinstance(details, dict):
        raise ValueError(f"нет объекта {kind}")

    severity = None
    if kind == "dns":
        if not details.get("type"):
            raise ValueError("не указан тип DNS-сообщения")
        if details.get("type") not in ("request", "query"):
            return None  # Ответ DNS не является новым запросом.
    else:
        severity = details.get("severity")
        if type(severity) is not int or not 1 <= severity <= 255:
            raise ValueError("некорректный приоритет предупреждения")

    if not isinstance(event.get("src_ip"), str):
        raise ValueError("нет IP-адреса отправителя")
    time = datetime.fromisoformat(event["timestamp"])
    if time.tzinfo is None:
        raise ValueError("время без часового пояса")
    minute = time.astimezone(timezone.utc).replace(second=0, microsecond=0)

    return {
        "minute": minute,
        "src_ip": str(ip_address(event["src_ip"])),
        "is_request": kind == "dns",
        "is_alert": kind == "alert",
        "severity": severity,
    }


def analyze_events(events: list[dict], dns_limit: int, severity_limit: int) -> pd.DataFrame:
    """Сформировать одну строку на каждый IP в каждой календарной минуте UTC."""
    rows = []
    for number, event in enumerate(events, start=1):
        try:
            row = event_row(event)
        except (KeyError, TypeError, ValueError, OverflowError) as error:
            logging.warning("Событие %s пропущено (%s).", number, error)
            continue
        if row is not None:
            rows.append(row)

    if not rows:
        return pd.DataFrame(columns=[
            "minute", "src_ip", "dns_requests", "alerts", "severity", "reason"
        ])

    df = pd.DataFrame(rows)
    # В сумме True даёт 1, False даёт 0. Наименьший severity важнее остальных.
    summary = df.groupby(["minute", "src_ip"], as_index=False).agg(
        dns_requests=("is_request", "sum"),
        alerts=("is_alert", "sum"),
        severity=("severity", "min"),
    )

    reasons = []
    for row in summary.itertuples():
        flags = []
        if row.dns_requests >= dns_limit:
            flags.append("частые DNS-запросы")
        if pd.notna(row.severity) and row.severity <= severity_limit:
            flags.append(f"предупреждение с приоритетом {int(row.severity)}")
        reasons.append(", ".join(flags))
    summary["reason"] = reasons
    return summary


def add_reputation(summary: pd.DataFrame, reports: dict) -> pd.DataFrame:
    """Сопоставить результаты с IP каждой строки, сохраняя события без отчёта."""
    result = summary.copy()
    for field in ("malicious", "suspicious"):
        counts = {ip: stats[field] for ip, stats in reports.items()}
        result[field] = result["src_ip"].map(counts).astype("Int64")
    return result
