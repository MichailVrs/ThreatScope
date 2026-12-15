"""Одно почтовое уведомление за запуск. Предпросмотр работает без SMTP."""

import logging
import os
import smtplib
import ssl
from email.errors import HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path

from dotenv import dotenv_values

from src.responder import MESSAGES


def build_message(report: dict) -> EmailMessage | None:
    """Используем готовые решения responder, чтобы не дублировать пороги риска."""
    alerts = [
        row for row in report["results"]
        if row["risk_complete"] and row["action"] in ("urgent_review", "simulate_block")
    ]
    if not alerts:
        return None

    mode = "Учебные данные" if report["virustotal_mode"] == "sample" else "API VirusTotal"
    message = EmailMessage()
    message["Subject"] = f"[ThreatScope] {mode} | Высокий и критический риск ({len(alerts)})"
    message["Date"] = formatdate(localtime=True)
    lines = [f"Источник репутации IP — {mode}.", "Время событий указано в UTC."]
    for row in sorted(alerts, key=lambda item: item["risk_score"], reverse=True):
        lines.extend([
            "",
            f'{row["src_ip"]} | {row["risk_level"]} риск | {row["risk_score"]}/100',
            f'{row["minute"]} | DNS-запросов {row["dns_requests"]}, '
            f'предупреждений {row["alerts"]}, срабатываний VirusTotal {row["malicious"]}.',
            MESSAGES[row["action"]],
        ])
    message.set_content("\n".join(lines))
    return message


def send_message(message: EmailMessage, env_path: Path) -> None:
    """Передать письмо по защищённому соединению. Логин служит адресом отправителя."""
    local = dotenv_values(env_path, encoding="utf-8-sig", interpolate=False)

    def setting(name: str) -> str:
        return os.getenv(name) or local.get(name) or ""

    host = setting("SMTP_HOST").strip()
    port = int(setting("SMTP_PORT") or "465")
    user = setting("SMTP_USER").strip()
    password = setting("SMTP_PASSWORD")
    recipient = setting("EMAIL_TO").strip()
    if not host or not password.strip() or port not in (465, 587):
        raise ValueError("Проверьте параметры SMTP")
    for address in (user, recipient):
        if not address.isascii() or not address.isprintable() or address.count("@") != 1:
            raise ValueError("Нужен один почтовый адрес")
        parsed = Address(addr_spec=address)
        if not parsed.username or not parsed.domain:
            raise ValueError("Неполный почтовый адрес")
    message["From"] = user
    message["To"] = recipient

    context = ssl.create_default_context()
    if port == 465:
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if port == 587:
            smtp.starttls(context=context)
        smtp.login(user, password)
        smtp.send_message(message)


def notify(report: dict, env_path: Path, *, preview: bool) -> bool:
    """Пропустить пустую сводку или показать и обработать результат отправки."""
    message = build_message(report)
    if message is None:
        print("Email: нет полных оценок высокого или критического уровня. Письмо не требуется.")
        return True
    if preview:
        print("\nПредпросмотр письма | Без отправки")
        print(message["Subject"])
        print(message.get_content())
        return True

    # Не записываем в журнал ответы сервера, адреса и данные для входа.
    try:
        send_message(message, env_path)
    except (ValueError, HeaderParseError):
        logging.error("Email: проверьте SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD и EMAIL_TO.")
        return False
    except smtplib.SMTPAuthenticationError:
        logging.error("Email: сервер отклонил вход. Проверьте логин и пароль приложения.")
        return False
    except OSError as error:
        logging.error("Email: не удалось подтвердить отправку (%s). Отчёт сохранён.",
                      type(error).__name__)
        return False
    print("Email: SMTP-сервер принял письмо.")
    logging.info("SMTP-сервер принял письмо.")
    return True
