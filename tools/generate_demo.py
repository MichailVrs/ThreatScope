"""Воспроизводимый пример Suricata EVE и вымышленных ответов VirusTotal."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random


DATA = Path(__file__).resolve().parents[1] / "data"
START = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
MINUTES = 20
CLIENTS = (7, 13, 18, 26, 34, 41, 52, 56, 68, 72, 83, 91,
           104, 119, 124, 133, 147, 158, 169, 182, 196, 207, 215, 231)
DOMAINS = ("portal.test", "mail.test", "cdn.test", "calendar.test",
           "search.test", "files.test", "updates.test", "chat.test")

# Отдельные эпизоды на фоне обычной активности.
# (Последний октет IP, минута) -> (число запросов, приоритет предупреждения).
EPISODES = {
    (7, 0): (3, None),
    (133, 2): (6, 3),
    (56, 3): (8, 2),
    (196, 4): (14, None),  # Частые запросы при обновлении программ.
    (41, 5): (4, 3),
    (83, 6): (2, None),
    (83, 7): (7, 2),
    (83, 8): (13, 1),
    (83, 9): (3, None),
    (119, 10): (5, 2),
    (26, 11): (9, 3),
    (147, 12): (11, None),
    (215, 13): (6, 2),
    (215, 14): (9, 1),
    (56, 15): (12, 2),
    (182, 16): (3, 3),
    (104, 17): (11, 1),
    (196, 18): (8, None),
    (72, 19): (2, None),
}

# Вымышленные счётчики (malicious, suspicious) постоянны для каждого IP.
VERDICTS = {13: (0, 1), 26: (2, 1), 41: (1, 0), 56: (4, 2), 83: (6, 2),
            91: (0, 2), 104: (3, 1), 119: (2, 0), 133: (1, 1), 147: (0, 1),
            158: (3, 0), 182: (2, 1), 207: (1, 2), 215: (8, 3)}


def build_events() -> list[dict]:
    rng = Random(20261211)
    activity = {}
    for client in CLIENTS:
        # У каждого клиента своя нагрузка и паузы между обращениями.
        for minute in rng.sample(range(MINUTES), rng.randint(3, 5)):
            activity[client, minute] = (rng.choice([1, 1, 2, 2, 3, 4, 5, 6]), None)
    activity.update(EPISODES)

    events = []
    for (client, minute), (count, severity) in sorted(activity.items()):
        seconds = sorted(rng.sample(range(59), count))
        for index, second in enumerate(seconds):
            time = START + timedelta(minutes=minute, seconds=second,
                                     milliseconds=rng.randrange(1000))
            domain = "updates.test" if client == 196 else rng.choice(DOMAINS)
            alert = severity is not None and index == count // 2
            if alert:
                domain = f"signal-{severity}.test"
            common = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                "flow_id": 10000 + len(events),
                "src_ip": f"192.0.2.{client}", "src_port": rng.randint(49152, 65535),
                "dest_ip": "198.51.100.53", "dest_port": 53, "proto": "UDP",
            }
            query_id = rng.randrange(65536)
            query_type = rng.choice(["A", "AAAA"])
            web_request = not alert and rng.random() < 0.15
            events.append({**common, "event_type": "dns", "dns": {
                "version": 3, "type": "request", "id": query_id,
                "queries": [{"rrname": domain, "rrtype": "A" if web_request else query_type}],
            }})
            if alert:
                # Предупреждение и вызвавший его запрос относятся к одному потоку.
                events.append({**common, "event_type": "alert", "alert": {
                    "action": "allowed", "gid": 1, "signature_id": 1000000 + severity,
                    "rev": 1, "signature": f"TRAINING DNS query for {domain}",
                    "category": "Training", "severity": severity,
                }})
            elif web_request:
                # Фоновый веб-трафик не должен увеличивать число DNS-запросов.
                events.append({
                    "timestamp": (time + timedelta(milliseconds=150)).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                    "flow_id": 10000 + len(events), "event_type": "http",
                    "src_ip": common["src_ip"], "src_port": rng.randint(49152, 65535),
                    "dest_ip": f"203.0.113.{DOMAINS.index(domain) + 1}",
                    "dest_port": 80, "proto": "TCP",
                    "http": {"hostname": domain, "url": "/", "http_method": "GET", "status": 200},
                })
    return sorted(events, key=lambda event: event["timestamp"])


def build_reports() -> dict:
    reports = []
    for client in CLIENTS:
        malicious, suspicious = VERDICTS.get(client, (0, 0))
        reports.append({"data": {
            "type": "ip_address", "id": f"192.0.2.{client}",
            "attributes": {"last_analysis_stats": {
                "malicious": malicious, "suspicious": suspicious,
            }},
        }})
    return {"description": "Учебные ответы VirusTotal. Все вердикты вымышлены.",
            "reports": reports}


def main():
    events = build_events()
    DATA.mkdir(parents=True, exist_ok=True)
    journal = DATA / "eve_demo.json"
    reports = DATA / "virustotal_demo.json"
    journal.write_text("".join(json.dumps(event) + "\n" for event in events),
                       encoding="utf-8", newline="\n")
    reports.write_text(json.dumps(build_reports(), ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8", newline="\n")
    print(f"Созданы {journal.name} и {reports.name}. Событий: {len(events)}, IP: {len(CLIENTS)}.")


if __name__ == "__main__":
    main()
