"""Подготовка общего набора данных для JSON и двух графиков."""

import json
from pathlib import Path
from shutil import copy2
from tempfile import TemporaryDirectory

import pandas as pd

from src.charts import plot_risk_distribution, plot_top_ips


LEVELS = ("Низкий", "Средний", "Высокий", "Критический")


def build_report(summary: pd.DataFrame, event_count: int, source: str,
                 live: bool, thresholds: dict) -> dict:
    """Сохранить одну оценку на IP за минуту и подсчитать итоги за весь журнал."""
    dns = summary.groupby("src_ip")["dns_requests"].sum()
    top_ips = dns[dns > 0].nlargest(5)

    # Предварительные оценки не включаем в четыре группы полных оценок.
    complete = summary[summary["risk_complete"]]
    counts = complete["risk_level"].value_counts()
    distribution = {level: int(counts.get(level, 0)) for level in LEVELS}
    incomplete = len(summary) - len(complete)

    rows = summary.sort_values(["minute", "risk_score"], ascending=[True, False]).copy()
    rows["minute"] = rows["minute"].map(lambda minute: minute.isoformat())
    # Nullable Int64 сохраняет целые числа и позволяет представить пропуск как null.
    for column in ("severity", "vt_points", "malicious", "suspicious"):
        rows[column] = rows[column].astype("Int64")

    return {
        "source": source,
        "virustotal_mode": "api" if live else "sample",
        "risk_thresholds": thresholds,
        "totals": {
            "events_read": event_count,
            "unique_ips": int(summary["src_ip"].nunique()),
            "dns_requests": int(dns.sum()),
            "alerts": int(summary["alerts"].sum()),
            "assessments": len(summary),
            "incomplete": incomplete,
        },
        "top_ips": {ip: int(count) for ip, count in top_ips.items()},
        "risk_distribution": distribution,
        "results": rows.to_dict(orient="records"),
    }


def save_report(report: dict, path: Path) -> None:
    """Сохранить читаемый JSON в UTF-8. Не допускать невалидных значений NaN."""
    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2, allow_nan=False)
        file.write("\n")


def save_results(report: dict, output: Path) -> None:
    """Подготовить все три файла до замены предыдущих результатов."""
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as directory:
        temp = Path(directory)
        save_report(report, temp / "report.json")
        plot_top_ips(report, temp / "top_ips.png")
        plot_risk_distribution(report, temp / "risk_distribution.png")

        # Если один из файлов занят, возвращаем уже заменённые файлы.
        backups = temp / "previous"
        backups.mkdir()
        replaced = []
        try:
            for name in ("top_ips.png", "risk_distribution.png", "report.json"):
                target = output / name
                if target.is_dir():
                    raise IsADirectoryError(f"Вместо файла найдена папка {target}")
                if target.exists():
                    copy2(target, backups / name)
                (temp / name).replace(target)
                replaced.append(name)
        except OSError:
            for name in reversed(replaced):
                previous = backups / name
                if previous.exists():
                    previous.replace(output / name)
                else:
                    (output / name).unlink(missing_ok=True)
            raise
