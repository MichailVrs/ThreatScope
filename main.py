"""ThreatScope. Оценка риска, локальное реагирование и уведомления по почте."""

import logging
from pathlib import Path

from src.analyzer import add_reputation, analyze_events
from src.notifier import notify
from src.reporter import build_report, save_results
from src.responder import respond
from src.risk import add_risk
from src.settings import load_settings, parse_args
from src.suricata import load_events
from src.virustotal import fetch_reports, load_samples, read_api_key


ROOT = Path(__file__).resolve().parent


def setup_logging(path: Path) -> bool:
    """Сохранять историю запусков и показывать ошибки в консоли."""
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    handlers = [console]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(path, encoding="utf-8"))
    except OSError as error:
        print(f"Журнал недоступен ({error}). Все действия будут видны в консоли.")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=handlers,
        force=True,
    )
    return len(handlers) > 1


def print_risk(group):
    """Показать оценку и её составляющие за одну минуту."""
    print("\nРиск по IP за минуту. Вклад каждого фактора указан в баллах.")
    print(f"{'IP отправителя':<16} {'VT':>4} {'Алерт':>6} {'DNS':>4} {'Итог':>9}  Уровень")
    for row in group.sort_values("risk_score", ascending=False).itertuples():
        if row.risk_complete:
            vt = str(int(row.vt_points))
            total = str(row.risk_score)
            level = row.risk_level
        else:
            vt = "—"
            total = f"{row.risk_score}–{row.risk_upper}"
            level = f"{row.risk_level} (предварительно, нет отчёта VT)"
        print(f"{row.src_ip:<16} {vt:>4} {row.alert_points:>6} {row.dns_points:>4} "
              f"{total:>9}  {level}")


def main(argv=None) -> int:
    args = parse_args(argv)
    log_available = setup_logging(ROOT / "logs" / "threatscope.log")
    try:
        config = load_settings(ROOT, args)
    except (OSError, KeyError, ValueError, RecursionError) as error:
        logging.error("Проверьте настройки в %s и параметры запуска (%s).", args.config, error)
        return 2

    path = config["suricata_log"]
    output = config["output_dir"]
    dns_limit = config["dns_requests_per_minute"]
    severity_limit = config["max_alert_severity"]
    thresholds = config["risk_thresholds"]
    mode = "API VirusTotal" if args.live else "учебные данные"
    logging.info("Начало анализа | %s | %s | DNS >= %s | severity <= %s",
                 mode, path.name, dns_limit, severity_limit)
    events = load_events(path)
    summary = analyze_events(events, dns_limit, severity_limit)
    print("ThreatScope | Suricata + VirusTotal")
    print(f"Прочитано событий: {len(events)}")
    if summary.empty:
        print("Нет подходящих DNS-запросов или предупреждений для анализа.")
        print("Новые отчёты не созданы. Предыдущие файлы оставлены без изменений.")
        logging.warning("Нет данных для анализа. Новые отчёты не созданы.")
        return 1

    ips = summary["src_ip"].unique()
    if args.live:
        print("VirusTotal: API v3, учебные ответы отключены")
        reports = fetch_reports(ips, read_api_key(ROOT / ".env"),
                                config["virustotal_max_requests"],
                                config["virustotal_timeout_seconds"])
    else:
        print("VirusTotal: учебные данные, без запросов к API")
        reports = load_samples(config["virustotal_sample"])
    summary = add_reputation(summary, reports)
    summary = add_risk(summary, thresholds)
    matched = len(set(ips) & set(reports))
    print(f"IP с данными VirusTotal: {matched} из {len(ips)}")
    logging.info("Событий: %s | IP с данными VirusTotal: %s из %s", len(events), matched, len(ips))
    print(f"DNS-запросов: {summary['dns_requests'].sum()}")
    print(f"Предупреждений: {summary['alerts'].sum()}")
    print(f"Уникальных IP отправителей: {summary['src_ip'].nunique()}")
    print(f"Пороги Suricata: DNS за минуту >= {dns_limit} или severity <= {severity_limit}")

    for minute, group in summary.groupby("minute"):
        print(f"\n{minute:%d.%m.%Y %H:%M} UTC")
        print(f"{'IP отправителя':<16} {'DNS':>4} {'Алерты':>7} {'severity':>9} {'malicious':>10} {'suspicious':>11}  Причина по Suricata")
        for row in group.itertuples():
            malicious = row.malicious if row.src_ip in reports else "—"
            suspicious = row.suspicious if row.src_ip in reports else "—"
            severity = int(row.severity) if row.alerts else "—"
            print(f"{row.src_ip:<16} {row.dns_requests:>4} {row.alerts:>7} {severity:>9} "
                  f"{malicious:>10} {suspicious:>11}  {row.reason or '—'}")
        print_risk(group)

    flagged = summary[summary["reason"] != ""]
    print(f"\nIP для проверки по Suricata: {flagged['src_ip'].nunique()}")
    if not summary["risk_complete"].all():
        print("Без отчёта VirusTotal указан диапазон. Предварительный уровень рассчитан по нижней границе.")

    print("\nЛокальное реагирование | Реальных блокировок нет")
    summary = respond(summary, show_all=not log_available)
    quiet = int((summary["action"] == "log").sum())
    print(f"Решений: {len(summary)}. Из них только наблюдение: {quiet}.")

    report = build_report(summary, len(events), path.name, args.live, thresholds)
    report["suricata_thresholds"] = {"dns_requests_per_minute": dns_limit,
                                     "max_alert_severity": severity_limit}
    try:
        save_results(report, output)
    except (OSError, ValueError) as error:
        logging.error("Не удалось сохранить все результаты в %s (%s).", output, error)
        return 1
    print(f"Результаты сохранены в {output}")
    print("report.json · top_ips.png · risk_distribution.png")
    logging.info("Сохранены JSON и два графика в %s", output)
    logging.info("Анализ завершён | Решений: %s | Только наблюдение: %s", len(summary), quiet)
    if args.email or args.email_preview:
        if not notify(report, ROOT / ".env", preview=args.email_preview):
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
