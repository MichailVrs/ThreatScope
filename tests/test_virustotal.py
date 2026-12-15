"""Автономные проверки интеграции. Сетевые вызовы заменены тестовыми ответами."""

import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pandas as pd
import requests

from src.analyzer import add_reputation
from src.virustotal import fetch_reports, load_samples


ROOT = Path(__file__).resolve().parents[1]


def example_response(ip):
    response = Mock(status_code=200)
    stats = {"malicious": 0, "suspicious": 1}
    response.json.return_value = {
        "data": {"type": "ip_address", "id": ip, "attributes": {"last_analysis_stats": stats}}
    }
    return response


class VirusTotalTests(unittest.TestCase):
    def test_match_by_ip_and_keep_missing(self):
        reports = load_samples(ROOT / "data/virustotal_sample.json")
        rows = pd.DataFrame({"src_ip": ["192.0.2.40", "192.0.2.10", "192.0.2.99", "192.0.2.40"]})
        result = add_reputation(rows, reports)
        self.assertEqual(list(result.src_ip), list(rows.src_ip))
        self.assertEqual(result.loc[0, "malicious"], 12)
        self.assertEqual(result.loc[1, "malicious"], 0)
        self.assertTrue(pd.isna(result.loc[2, "malicious"]))
        self.assertEqual(result.loc[3, "suspicious"], 3)

    @patch("src.virustotal.requests.get")
    def test_one_request_for_repeated_public_ip(self, get):
        get.return_value = example_response("1.1.1.1")
        ips = ["192.0.2.10", "10.0.0.1", "127.0.0.1", "1.1.1.1", "1.1.1.1"]
        result = fetch_reports(ips, "test-key", 4)
        get.assert_called_once_with(
            "https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1",
            headers={"x-apikey": "test-key"}, timeout=10, allow_redirects=False
        )
        self.assertEqual(result["1.1.1.1"]["suspicious"], 1)

    @patch("src.virustotal.requests.get")
    def test_rate_limit_keeps_previous_results(self, get):
        get.side_effect = [example_response("1.1.1.1"), Mock(status_code=429)]
        with self.assertLogs(level="WARNING") as messages:
            result = fetch_reports(["1.1.1.1", "8.8.8.8", "9.9.9.9"], "test-key", 4)
        self.assertIn("429", messages.output[0])
        self.assertEqual(get.call_count, 2)
        self.assertEqual(list(result), ["1.1.1.1"])

    @patch("src.virustotal.requests.get")
    def test_no_key_no_requests(self, get):
        with self.assertLogs(level="WARNING"):
            self.assertEqual(fetch_reports(["1.1.1.1"], "", 4), {})
        get.assert_not_called()

    @patch("src.virustotal.requests.get")
    def test_timeout_and_wrong_ip_do_not_become_zero(self, get):
        get.side_effect = [requests.Timeout(), example_response("1.1.1.1")]
        with self.assertLogs(level="WARNING"):
            result = fetch_reports(["1.1.1.1", "8.8.8.8"], "test-key", 4)
        self.assertEqual(result, {})


if __name__ == "__main__":
    unittest.main()
