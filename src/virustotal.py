"""Учебные примеры и получение готовых отчётов об IP через VirusTotal API v3."""

import json
import logging
import os
from ipaddress import ip_address
from pathlib import Path

import requests
from dotenv import dotenv_values


def parse_report(report: dict) -> tuple[str, dict]:
    """Извлечь IP и счётчики из одного ответа. Пропущенные значения не равны нулю."""
    data = report["data"]
    if data["type"] != "ip_address" or not isinstance(data["id"], str):
        raise ValueError("Ожидался отчёт об IP")
    ip = str(ip_address(data["id"]))
    stats = data["attributes"]["last_analysis_stats"]
    counts = {}
    for field in ("malicious", "suspicious"):
        value = stats[field]
        # В сводке счётчики хранятся в целочисленных столбцах pandas Int64.
        if type(value) is not int or not 0 <= value <= 2**63 - 1:
            raise ValueError("Некорректный счётчик")
        counts[field] = value
    return ip, counts


def load_samples(path: Path) -> dict:
    """Прочитать учебные отчёты и построить словарь с IP в качестве ключей."""
    results = {}
    try:
        with path.open(encoding="utf-8-sig") as file:
            reports = json.load(file)["reports"]
        if not isinstance(reports, list):
            raise ValueError("Ожидался список reports")
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        logging.warning("Не удалось прочитать учебные отчёты VirusTotal из %s.", path)
        return results

    for number, report in enumerate(reports, start=1):
        try:
            ip, counts = parse_report(report)
            results[ip] = counts
        except (KeyError, TypeError, ValueError):
            logging.warning("Пропущен некорректный учебный отчёт №%s.", number)
    return results


def read_api_key(env_path: Path) -> str:
    """Сначала проверить окружение, затем локальный .env."""
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if key:
        return key
    try:
        settings = dotenv_values(env_path, encoding="utf-8-sig", interpolate=False)
        return (settings.get("VIRUSTOTAL_API_KEY") or "").strip()
    except (OSError, UnicodeError):
        logging.warning("Не удалось прочитать .env.")
        return ""


def fetch_reports(ips, api_key: str, limit: int, timeout: int = 10) -> dict:
    """Запросить каждый публичный адрес один раз. При сбое сохранить уже полученное."""
    results = {}
    if not api_key or not api_key.isascii() or not api_key.isprintable():
        logging.warning("Для --live задайте VIRUSTOTAL_API_KEY в .env. Запросов не было.")
        return results

    attempts = 0
    for ip in dict.fromkeys(ips):
        try:
            address = ip_address(ip)
        except ValueError:
            logging.warning("VirusTotal: пропущен некорректный IP.")
            continue
        if not address.is_global or address.is_multicast or "%" in ip:
            logging.info("Пропуск %s: нужен публичный адрес.", ip)
            continue
        if attempts >= limit:
            logging.warning("Достигнут предел запросов за запуск (%s).", limit)
            break
        attempts += 1
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        try:
            response = requests.get(
                url, headers={"x-apikey": api_key}, timeout=timeout, allow_redirects=False
            )
        except OverflowError:
            logging.warning("VirusTotal: слишком большое время ожидания. Запросы остановлены.")
            break
        except requests.Timeout:
            logging.warning("VirusTotal: время ожидания для %s истекло.", ip)
            continue
        except requests.RequestException:
            logging.warning("VirusTotal: ошибка соединения для %s.", ip)
            continue

        if response.status_code == 429:
            logging.warning("VirusTotal: исчерпана квота (429). Запросы остановлены.")
            break
        if response.status_code in (401, 403):
            logging.warning("VirusTotal: проверьте ключ и права доступа (%s).", response.status_code)
            break
        if response.status_code != 200:
            logging.warning("VirusTotal: отчёт для %s недоступен (HTTP %s).", ip, response.status_code)
            continue
        try:
            report_ip, counts = parse_report(response.json())
            if report_ip != ip:
                raise ValueError("IP не совпадает с запрошенным")
            results[ip] = counts
        except (KeyError, ValueError, TypeError, RecursionError):
            logging.warning("VirusTotal: некорректный отчёт для %s.", ip)
    return results
