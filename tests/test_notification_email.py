import unittest
from unittest import mock

from core.notifications.providers import email


class EmailProviderTest(unittest.TestCase):
    def settings(self, security="starttls"):
        return {"node_name": "node-a", "host": "mail.example.invalid", "port": 587,
                "security": security, "sender": "imageria@example.invalid",
                "recipients": ["ops@example.invalid"]}

    def test_starttls_and_authentication_are_used_when_configured(self):
        smtp = mock.Mock()
        smtp.send_message.return_value = {}
        with mock.patch.object(email.smtplib, "SMTP", return_value=smtp):
            email.send(self.settings(), {"username": "mailer", "password": "secret"}, "full report")
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("mailer", "secret")
        sent = smtp.send_message.call_args.args[0]
        self.assertIn("full report", sent.get_content())
        smtp.quit.assert_called_once()

    def test_relay_without_auth_does_not_attempt_login(self):
        smtp = mock.Mock()
        smtp.send_message.return_value = {}
        with mock.patch.object(email.smtplib, "SMTP", return_value=smtp):
            email.send(self.settings("none"), None, "full report")
        smtp.login.assert_not_called()
        smtp.send_message.assert_called_once()

    def test_authentication_is_never_sent_without_tls(self):
        smtp = mock.Mock()
        smtp.send_message.return_value = {}
        with mock.patch.object(email.smtplib, "SMTP", return_value=smtp):
            with self.assertRaisesRegex(ValueError, "require TLS"):
                email.send(self.settings("none"), {"username": "mailer", "password": "secret"}, "report")
        smtp.send_message.assert_not_called()

    def test_authentication_error_is_permanent_and_sanitized(self):
        smtp = mock.Mock()
        smtp.send_message.return_value = {}
        smtp.login.side_effect = email.smtplib.SMTPAuthenticationError(535, b"secret server response")
        with mock.patch.object(email.smtplib, "SMTP", return_value=smtp):
            with self.assertRaises(email.DeliveryError) as error:
                email.send(self.settings(), {"username": "mailer", "password": "secret"}, "report")
        self.assertFalse(error.exception.temporary)
        self.assertNotIn("secret", str(error.exception))

    def test_recipient_refusal_classifies_temporary_and_permanent(self):
        for code, temporary in ((450, True), (550, False)):
            smtp = mock.Mock()
            smtp.send_message.side_effect = email.smtplib.SMTPRecipientsRefused({"ops@example.invalid": (code, b"private response")})
            with self.subTest(code=code), mock.patch.object(email.smtplib, "SMTP", return_value=smtp):
                with self.assertRaises(email.DeliveryError) as error:
                    email.send(self.settings(), None, "report")
            self.assertEqual(error.exception.temporary, temporary)
            self.assertNotIn("private response", str(error.exception))

    def test_header_injection_is_rejected(self):
        settings = self.settings()
        settings["sender"] = "ops@example.invalid\r\nBcc: other@example.invalid"
        with self.assertRaises(ValueError):
            email.send(settings, None, "report")


if __name__ == "__main__":
    unittest.main()
