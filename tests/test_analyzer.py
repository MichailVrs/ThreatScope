"""Небольшие примеры для проверки правил Suricata без файлов и сети."""

import unittest

from src.analyzer import analyze_events


def dns(ip="192.0.2.10", timestamp="2026-12-11T10:00:00+00:00", kind="request"):
    return {
        "event_type": "dns",
        "src_ip": ip,
        "timestamp": timestamp,
        "dns": {"type": kind},
    }


class AnalyzerTests(unittest.TestCase):
    def test_dns_answer_is_not_a_request(self):
        events = [dns(), dns(kind="response"), {"event_type": "flow"}]
        result = analyze_events(events, dns_limit=2, severity_limit=2)
        self.assertEqual(len(result), 1)
        self.assertEqual(result.iloc[0]["dns_requests"], 1)
        self.assertEqual(result.iloc[0]["reason"], "")

    def test_dns_threshold_is_inclusive_and_per_ip(self):
        events = [dns(), dns(), dns(ip="192.0.2.20")]
        result = analyze_events(events, dns_limit=2, severity_limit=2).set_index("src_ip")
        self.assertEqual(result.at["192.0.2.10", "reason"], "частые DNS-запросы")
        self.assertEqual(result.at["192.0.2.20", "reason"], "")

    def test_minute_boundary_in_utc(self):
        events = [
            dns(timestamp="2026-12-11T10:00:01+00:00"),
            dns(timestamp="2026-12-11T13:00:59+03:00"),
            dns(timestamp="2026-12-11T10:01:00+00:00"),
        ]
        result = analyze_events(events, dns_limit=2, severity_limit=2)
        counts = {row.minute.isoformat(): row.dns_requests for row in result.itertuples()}
        self.assertEqual(counts, {"2026-12-11T10:00:00+00:00": 2,
                                  "2026-12-11T10:01:00+00:00": 1})

    def test_most_important_alert_at_threshold(self):
        events = [
            {"event_type": "alert", "src_ip": "192.0.2.10",
             "timestamp": "2026-12-11T10:00:00+00:00", "alert": {"severity": priority}}
            for priority in (3, 2, 3)
        ]
        row = analyze_events(events, dns_limit=10, severity_limit=2).iloc[0]
        self.assertEqual(row["alerts"], 3)
        self.assertEqual(row["severity"], 2)
        self.assertEqual(row["reason"], "предупреждение с приоритетом 2")

    def test_invalid_ip_and_time_do_not_hide_valid_request(self):
        events = [dns(ip="invalid"), dns(timestamp="2026-12-11T10:00:00"), dns()]
        with self.assertLogs(level="WARNING") as messages:
            result = analyze_events(events, dns_limit=2, severity_limit=2)
        self.assertEqual(len(messages.records), 2)
        self.assertEqual(result["src_ip"].tolist(), ["192.0.2.10"])
        self.assertEqual(result["dns_requests"].tolist(), [1])

    def test_no_relevant_events(self):
        result = analyze_events([dns(kind="response"), {"event_type": "flow"}], 10, 2)
        self.assertTrue(result.empty)
