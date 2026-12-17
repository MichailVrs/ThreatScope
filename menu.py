"""Интерактивный запуск ThreatScope из PyCharm или терминала."""

import os
import subprocess
import sys
from pathlib import Path

import main as app
from src.settings import load_settings, parse_args


MENU = """
ThreatScope | Мониторинг сетевых угроз
-------------------------------------
  1  Анализ журнала с учебными ответами VirusTotal
  2  Проверка IP через API VirusTotal
  3  Предпросмотр письма без отправки
  4  Отправка учебной сводки по почте
  5  Текущие настройки
  6  Открыть папку с результатами
  0  Выход
"""


def show_settings(config: dict) -> None:
    """Показать параметры анализа без ключей и почтовых данных."""
    levels = config["risk_thresholds"]
    print("\nНастройки анализа из config.json")
    print("Журнал для пунктов 1, 3 и 4:", config["suricata_log"])
    print("Журнал для пункта 2:", app.ROOT / "data/eve_public.json")
    print("Учебные ответы VirusTotal:", config["virustotal_sample"])
    print("Порог DNS за минуту:", config["dns_requests_per_minute"])
    print("Максимальное значение severity для отбора:", config["max_alert_severity"])
    print(f"Пороги риска: средний от {levels['medium']}, высокий от {levels['high']}, "
          f"критический от {levels['critical']}")
    print(f"VirusTotal: до {config['virustotal_max_requests']} запросов за запуск, "
          f"таймаут {config['virustotal_timeout_seconds']} с")
    print("Результаты меню:", config["output_dir"] / "menu")


def open_results(folder: Path) -> None:
    """Открыть папку системным файловым менеджером."""
    if not folder.is_dir():
        print("Папка результатов ещё не создана. Запустите анализ в пункте 1.")
        return
    print("Папка результатов:", folder)
    try:
        if sys.platform == "win32":
            os.startfile(folder)
        else:
            command = "open" if sys.platform == "darwin" else "xdg-open"
            subprocess.run([command, str(folder)], check=True)
    except (OSError, subprocess.CalledProcessError):
        print("Откройте папку вручную по указанному пути.")


def confirm(question: str) -> bool:
    answer = input(f"{question} Введите «да» для подтверждения: ")
    return answer.strip().casefold() == "да"


def run_menu() -> None:
    last_output = None
    while True:
        print(MENU)
        choice = input("Выберите пункт [0–6]: ").strip()
        if choice == "0":
            return
        if choice not in ("1", "2", "3", "4", "5", "6"):
            print("Введите одну цифру от 0 до 6.")
            continue

        try:
            config = load_settings(app.ROOT, parse_args([]))
        except (OSError, KeyError, ValueError, RecursionError) as error:
            print(f"Проверьте config.json ({error}).")
            continue

        if choice == "5":
            show_settings(config)
            continue
        if choice == "6":
            open_results(last_output or config["output_dir"])
            continue

        # Отдельные папки сохраняют исходные примеры и разделяют два источника репутации.
        folder = config["output_dir"] / "menu" / ("api" if choice == "2" else "sample")
        args = ["--output", str(folder)]
        if choice == "2":
            if not confirm("Передать публичные IP из data/eve_public.json в VirusTotal?"):
                print("Запрос отменён.")
                continue
            args.extend(["--live", "--log", "data/eve_public.json"])
        elif choice == "3":
            args.append("--email-preview")
        elif choice == "4":
            print("Источник событий:", config["suricata_log"])
            if not confirm("Отправить настоящее письмо с результатами анализа на адрес EMAIL_TO?"):
                print("Отправка отменена.")
                continue
            args.append("--email")

        # main.py выполняет тот же анализ, что и при запуске с параметрами.
        status = app.main(args)
        if status in (0, 3):  # При ошибке SMTP отчёт уже сохранён.
            last_output = folder
        if status:
            print(f"Код завершения операции — {status}. Подробности выше и в logs/threatscope.log.")


if __name__ == "__main__":
    try:
        run_menu()
    except (EOFError, KeyboardInterrupt):
        print("\nВыход из ThreatScope.")
