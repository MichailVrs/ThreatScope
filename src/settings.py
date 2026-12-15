"""Параметры запуска и проверка настроек ThreatScope."""

import argparse
import json
from pathlib import Path

from src.risk import validate_thresholds


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Анализ Suricata и оценка риска. По умолчанию работает без сети.",
        allow_abbrev=False,
    )
    parser.add_argument("--config", type=Path, default=Path("config.json"),
                        help="Файл настроек (по умолчанию config.json)")
    parser.add_argument("--log", help="Путь к журналу Suricata EVE")
    parser.add_argument("--output", help="Папка для отчёта и графиков")
    parser.add_argument("--dns-limit", type=int, help="Порог DNS-запросов за минуту, от 1")
    parser.add_argument("--severity-limit", type=int, help="Порог severity, от 1 до 255")
    parser.add_argument("--live", action="store_true",
                        help="Запросить у VirusTotal отчёты по публичным IP отправителей")
    mail = parser.add_mutually_exclusive_group()
    mail.add_argument("--email-preview", action="store_true",
                      help="Показать текст письма в консоли без отправки")
    mail.add_argument("--email", action="store_true",
                      help="Отправить одно письмо о высоких и критических рисках через SMTP")
    return parser.parse_args(argv)


def load_settings(root: Path, args) -> dict:
    """Загрузить JSON, применить параметры к текущему запуску и проверить результат."""
    with (root / args.config).open(encoding="utf-8-sig") as file:
        settings = json.load(file)
    if not isinstance(settings, dict):
        raise ValueError("Ожидался JSON-объект с настройками")

    overrides = {
        "suricata_log": args.log,
        "output_dir": args.output,
        "dns_requests_per_minute": args.dns_limit,
        "max_alert_severity": args.severity_limit,
    }
    for key, value in overrides.items():
        if value is not None:
            settings[key] = value

    # Старые файлы настроек без этих двух полей тоже можно использовать.
    settings.setdefault("output_dir", "output")
    settings.setdefault("virustotal_timeout_seconds", 10)
    for key in ("suricata_log", "virustotal_sample", "output_dir"):
        value = settings[key]
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            raise ValueError(f"{key} должен содержать путь")
        settings[key] = root / value

    for key, maximum in (("dns_requests_per_minute", None), ("max_alert_severity", 255),
                         ("virustotal_max_requests", 4), ("virustotal_timeout_seconds", None)):
        value = settings[key]
        if type(value) is not int or value < 1 or (maximum and value > maximum):
            limit = f" до {maximum}" if maximum else ""
            raise ValueError(f"{key} должен быть целым числом от 1{limit}")
    validate_thresholds(settings["risk_thresholds"])
    return settings
