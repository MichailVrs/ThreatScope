"""Проверки писем на вымышленных адресах. SMTP заменён имитацией."""

import os
import smtplib
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.notifier import build_message, notify


def example_report():
    return {
        "virustotal_mode": "sample",
        "results": [
            {"src_ip": "192.0.2.10", "risk_complete": True, "action": "log"},
            {"src_ip": "192.0.2.20", "risk_complete": True, "action": "warn"},
            {"src_ip": "192.0.2.30", "risk_complete": True, "action": "urgent_review",
             "minute": "2026-12-11T10:00:00+00:00", "risk_level": "Высокий",
             "risk_score": 61, "dns_requests": 8, "alerts": 1, "malicious": 5},
            {"src_ip": "192.0.2.40", "risk_complete": True, "action": "simulate_block",
             "minute": "2026-12-11T10:00:00+00:00", "risk_level": "Критический",
             "risk_score": 100, "dns_requests": 10, "alerts": 1, "malicious": 12},
            {"src_ip": "192.0.2.50", "risk_complete": False, "action": "manual_review"},
        ],
    }


class NotifierTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.env = Path(directory.name) / ".env"
        self.env.write_text(
            "SMTP_HOST=smtp.example.test\nSMTP_USER=sender@example.test\n"
            "SMTP_PASSWORD=test-only\nEMAIL_TO=reader@example.test\n", encoding="utf-8"
        )
        mail_vars = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "EMAIL_TO")
        self.enterContext(patch.dict(os.environ, dict.fromkeys(mail_vars, "")))
        # Почтовые тесты не должны зависеть от системного хранилища сертификатов.
        self.create_context = self.enterContext(patch("src.notifier.ssl.create_default_context"))
        self.tls = self.enterContext(patch("src.notifier.smtplib.SMTP_SSL"))
        self.smtp = self.enterContext(patch("src.notifier.smtplib.SMTP"))
        self.console = self.enterContext(redirect_stdout(StringIO()))
        self.report = example_report()

    def test_preview_before_configuring_mail(self):
        self.assertTrue(notify(self.report, self.env, preview=True))
        body = self.console.getvalue()
        self.assertIn("Учебные данные", body)
        self.assertLess(body.index("100/100"), body.index("61/100"))
        for excluded in ("192.0.2.10", "192.0.2.20", "192.0.2.50", "test-only"):
            self.assertNotIn(excluded, body)
        self.tls.assert_not_called()
        self.smtp.assert_not_called()

    def test_no_eligible_rows_skip_smtp(self):
        self.report["results"] = self.report["results"][:2] + self.report["results"][4:]
        self.assertIsNone(build_message(self.report))
        self.assertTrue(notify(self.report, self.env, preview=False))
        self.tls.assert_not_called()
        self.smtp.assert_not_called()

    def test_one_digest_for_two_actions(self):
        self.report["virustotal_mode"] = "api"
        self.assertTrue(notify(self.report, self.env, preview=False))
        self.create_context.assert_called_once_with()
        self.tls.assert_called_once_with("smtp.example.test", 465, timeout=10,
                                         context=self.create_context.return_value)
        server = self.tls.return_value.__enter__.return_value
        server.login.assert_called_once_with("sender@example.test", "test-only")
        server.send_message.assert_called_once()
        message = server.send_message.call_args.args[0]
        self.assertEqual(message["To"], "reader@example.test")
        self.assertIn("API VirusTotal", message["Subject"])
        self.assertIn("192.0.2.40", message.get_content())
        self.assertIn("192.0.2.30", message.get_content())
        self.assertNotIn("test-only", message.as_string())

    def test_starttls_before_login(self):
        with patch.dict(os.environ, {"SMTP_PORT": "587"}):
            self.assertTrue(notify(self.report, self.env, preview=False))
        server = self.smtp.return_value.__enter__.return_value
        self.create_context.assert_called_once_with()
        server.starttls.assert_called_once_with(context=self.create_context.return_value)
        self.assertEqual([call[0] for call in server.method_calls],
                         ["starttls", "login", "send_message"])

    def test_failed_tls_prevents_login(self):
        server = self.smtp.return_value.__enter__.return_value
        server.starttls.side_effect = smtplib.SMTPNotSupportedError("no TLS")
        with patch.dict(os.environ, {"SMTP_PORT": "587"}), self.assertLogs(level="ERROR"):
            self.assertFalse(notify(self.report, self.env, preview=False))
        server.starttls.assert_called_once_with(context=self.create_context.return_value)
        server.login.assert_not_called()
        server.send_message.assert_not_called()

    def test_missing_settings_or_invalid_recipient(self):
        for settings in ("", "EMAIL_TO=one@example.test,two@example.test", "SMTP_PORT=25"):
            with self.subTest(settings=settings), self.assertLogs(level="ERROR"):
                if not settings:
                    self.env.unlink()
                else:
                    self.env.write_text("SMTP_HOST=smtp.example.test\nSMTP_USER=a@example.test\n"
                                        "SMTP_PASSWORD=test-only\nEMAIL_TO=b@example.test\n"
                                        + settings, encoding="utf-8")
                self.assertFalse(notify(self.report, self.env, preview=False))
        self.tls.assert_not_called()
        self.smtp.assert_not_called()

    def test_server_reply_stays_private(self):
        server = self.tls.return_value.__enter__.return_value
        server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"test-only")
        with self.assertLogs(level="ERROR") as messages:
            self.assertFalse(notify(self.report, self.env, preview=False))
        server.login.assert_called_once_with("sender@example.test", "test-only")
        self.assertNotIn("test-only", str(messages.output))
        server.send_message.assert_not_called()
