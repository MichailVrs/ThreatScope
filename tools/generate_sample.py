"""Создать учебный журнал EVE без сетевых запросов и случайных значений."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


LOG_PATH = Path(__file__).resolve().parents[1] / "data" / "eve.json"
START = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)

# IP клиента, число запросов за минуту, имя в первом запросе, приоритет.
# None означает, что для этого клиента предупреждения нет.
CLIENTS = [
    ("192.0.2.10", 3, "portal.test", None),
    ("192.0.2.20", 6, "notice.test", 3),
    ("192.0.2.30", 8, "review.test", 2),
    ("192.0.2.40", 10, "urgent.test", 1),
]


def build_events():
    events = []
    number = 0
    max_count = max(client[1] for client in CLIENTS)
    for step in range(max_count):
        for ip, count, first_domain, severity in CLIENTS:
            if step >= count:
                continue

            number += 1
            timestamp = START + timedelta(seconds=number * 2)
            domain = first_domain if step == 0 else "portal.test"
            common = {
                "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                "flow_id": 1000 + number,
                "src_ip": ip,
                "src_port": 50000 + number,
                "dest_ip": "198.51.100.53",
                "dest_port": 53,
                "proto": "UDP",
            }

            request = common.copy()
            request["event_type"] = "dns"
            request["dns"] = {
                "version": 3,
                "type": "request",
                "id": number,
                "queries": [{"rrname": domain, "rrtype": "A"}],
            }
            events.append(request)

            # Для трёх клиентов первый запрос также вызывает учебное правило.
            if step == 0 and severity is not None:
                alert = common.copy()
                alert["event_type"] = "alert"
                alert["alert"] = {
                    "action": "allowed",
                    "gid": 1,
                    "signature_id": 1000000 + severity,
                    "rev": 1,
                    "signature": f"TRAINING DNS query for {domain}",
                    "category": "Training",
                    "severity": severity,
                }
                events.append(alert)
    return events


def main():
    events = build_events()
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Режим x создаёт новый файл и защищает существующий от перезаписи.
        with LOG_PATH.open("x", encoding="utf-8") as file:
            for event in events:
                file.write(json.dumps(event, ensure_ascii=False) + "\n")
    except FileExistsError:
        print(f"Файл уже существует и оставлен без изменений: {LOG_PATH}")
        return
    print(f"Записано событий: {len(events)}. Файл: {LOG_PATH}")


if __name__ == "__main__":
    main()
