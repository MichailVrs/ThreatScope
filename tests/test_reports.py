"""Проверки итогового отчёта и графиков на локальных данных."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image

from src.analyzer import add_reputation, analyze_events
from src.charts import plot_risk_distribution, plot_top_ips
from src.reporter import build_report, save_report
from src.responder import respond
from src.risk import add_risk
from src.suricata import load_events
from src.virustotal import load_samples


ROOT = Path(__file__).resolve().parents[1]
THRESHOLDS = {"medium": 25, "high": 50, "critical": 75}


def example_report(events):
    reports = load_samples(ROOT / "data/virustotal_sample.json")
    summary = add_reputation(analyze_events(events, 10, 2), reports)
    with redirect_stdout(StringIO()):
        summary = respond(add_risk(summary, THRESHOLDS))
    return build_report(summary, len(events), "example.json", False, THRESHOLDS)


class ReportTests(unittest.TestCase):
    def test_sample_totals_and_details(self):
        report = example_report(load_events(ROOT / "data/eve.json"))
        self.assertEqual(report["totals"], {
            "events_read": 30, "unique_ips": 4, "dns_requests": 27,
            "alerts": 3, "assessments": 4, "incomplete": 0,
        })
        self.assertEqual(list(report["risk_distribution"].values()), [1, 1, 1, 1])
        self.assertEqual(list(report["top_ips"].values()), [10, 8, 6, 3])
        self.assertEqual(report["results"][0]["action"], "simulate_block")
        for row in report["results"]:
            self.assertEqual(row["risk_score"], row["vt_points"] + row["alert_points"] + row["dns_points"])

    def test_missing_data_in_saved_json(self):
        report = example_report(load_events(ROOT / "data/eve_public.json"))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            save_report(report, path)
            saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["totals"]["incomplete"], 1)
        self.assertEqual(sum(saved["risk_distribution"].values()), 0)
        row = saved["results"][0]
        self.assertIsNone(row["malicious"])
        self.assertIsNone(row["vt_points"])
        self.assertEqual((row["risk_score"], row["risk_upper"]), (2, 52))
        self.assertEqual(row["action"], "manual_review")

    def test_two_minutes_one_ip(self):
        event = load_events(ROOT / "data/eve.json")[0]
        events = [event, dict(event, timestamp="2026-12-11T10:01:00+00:00")]
        report = example_report(events)
        self.assertEqual(report["top_ips"], {"192.0.2.10": 2})
        self.assertEqual(report["risk_distribution"]["Низкий"], 2)
        self.assertEqual(report["totals"]["unique_ips"], 1)

    def test_top_five_is_not_the_total(self):
        event = load_events(ROOT / "data/eve.json")[0]
        events = [dict(event, src_ip=f"192.0.2.{i}") for i in range(1, 7) for _ in range(i)]
        report = example_report(events)
        self.assertEqual(list(report["top_ips"].values()), [6, 5, 4, 3, 2])
        self.assertEqual(report["totals"]["dns_requests"], 21)

    def test_png_files_when_only_alerts(self):
        events = load_events(ROOT / "data/eve.json")
        report = example_report([e for e in events if e["event_type"] == "alert"])
        self.assertEqual(report["top_ips"], {})
        with TemporaryDirectory() as directory:
            for plot in (plot_top_ips, plot_risk_distribution):
                path = Path(directory) / f"{plot.__name__}.png"
                plot(report, path)
                with Image.open(path) as image:
                    self.assertEqual(image.format, "PNG")
                    self.assertEqual(image.size, (1500, 840))
                    image.verify()
