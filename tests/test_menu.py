"""Проверки меню без сетевых обращений, отправки почты и открытия окон."""

import json
import shutil
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import menu


ROOT = Path(__file__).resolve().parents[1]


class MenuTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))
        self.output = self.root / "results"
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({
            "suricata_log": "data/eve.json",
            "virustotal_sample": "data/virustotal_sample.json",
            "output_dir": "results",
            "virustotal_max_requests": 4,
            "dns_requests_per_minute": 10,
            "max_alert_severity": 2,
            "risk_thresholds": {"medium": 25, "high": 50, "critical": 75},
        }), encoding="utf-8")
        self.enterContext(patch.object(menu.app, "ROOT", self.root))
        self.console = self.enterContext(redirect_stdout(StringIO()))
        self.get = self.enterContext(patch("src.virustotal.requests.get"))
        self.send = self.enterContext(patch("src.notifier.send_message"))

    def choose(self, *answers):
        with patch("builtins.input", side_effect=[*answers, "0"]):
            menu.run_menu()
        return self.console.getvalue()

    def test_analysis_and_preview_use_same_local_report(self):
        (self.root / "data").mkdir()
        for name in ("eve.json", "virustotal_sample.json"):
            shutil.copyfile(ROOT / "data" / name, self.root / "data" / name)
        with patch("main.setup_logging", return_value=True), patch("menu.open_results") as open_dir:
            text = self.choose("1", "3", "6")
        folder = self.output / "menu/sample"
        open_dir.assert_called_once_with(folder)
        self.assertEqual(text.count("Прочитано событий: 30"), 2)
        self.assertEqual(text.count("Предпросмотр письма | Без отправки"), 1)
        self.assertIn("100/100", text)
        self.assertIn("61/100", text)
        for name in ("report.json", "top_ips.png", "risk_distribution.png"):
            self.assertTrue((folder / name).is_file())
            self.assertFalse((self.output / name).exists())
        self.get.assert_not_called()
        self.send.assert_not_called()

    def test_external_actions_require_explicit_confirmation(self):
        with patch("main.main") as run:
            text = self.choose("2", "", "4", "нет", "2", "1", "4", "0")
        run.assert_not_called()
        self.assertIn("Запрос отменён", text)
        self.assertIn("Отправка отменена", text)

    def test_confirmed_actions_and_last_saved_folder(self):
        with patch("main.main", side_effect=[0, 3]) as run, patch("menu.open_results") as open_dir:
            self.choose("2", " ДА ", "6", "4", "да", "6")
        api = self.output / "menu/api"
        sample = self.output / "menu/sample"
        self.assertEqual(run.call_args_list[0].args[0],
                         ["--output", str(api), "--live", "--log", "data/eve_public.json"])
        self.assertEqual(run.call_args_list[1].args[0], ["--output", str(sample), "--email"])
        self.assertEqual([call.args[0] for call in open_dir.call_args_list], [api, sample])

    def test_invalid_input_and_settings_do_not_launch_analysis(self):
        (self.root / ".env").write_text("SMTP_PASSWORD=private-test-value", encoding="utf-8")
        with patch("main.main") as run:
            text = self.choose("12", "", " 5 ")
        self.assertEqual(text.count("Введите одну цифру"), 2)
        self.assertIn("Порог DNS за минуту: 10", text)
        self.assertNotIn("private-test-value", text)
        run.assert_not_called()

    def test_invalid_config_allows_exit(self):
        self.config.write_text("{", encoding="utf-8")
        with patch("main.main") as run:
            self.assertIn("Проверьте config.json", self.choose("1"))
        run.assert_not_called()

    def test_folder_opens_before_analysis_and_handles_missing_file_manager(self):
        self.output.mkdir()
        with patch("menu.sys.platform", "win32"), patch("menu.os.startfile", create=True,
                                                        side_effect=OSError) as start:
            text = self.choose("6")
        start.assert_called_once_with(self.output)
        self.assertIn("вручную", text)
