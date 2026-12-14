"""SMTP delivery for complete, action-oriented Imageria reports."""
from email.message import EmailMessage
from email.utils import parseaddr
import smtplib
import ssl


class DeliveryError(Exception):
    def __init__(self, message, temporary=True):
        super().__init__(message)
        self.temporary = temporary


def _validate_address(value):
    if not isinstance(value, str) or not value or len(value) > 320 or "\r" in value or "\n" in value:
        raise ValueError("Invalid email address.")
    display, address = parseaddr(value)
    if not address or address.count("@") != 1 or any(ch.isspace() for ch in address) or address != value:
        raise ValueError("Invalid email address.")
    return address


def _message(settings, body):
    sender = _validate_address(settings["sender"])
    recipients = [_validate_address(value) for value in settings["recipients"]]
    node_name = settings["node_name"]
    if "\r" in node_name or "\n" in node_name:
        raise ValueError("Invalid node name.")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message["Subject"] = f"Imageria — {node_name}"
    message.set_content(body)
    return message


def send(settings, credentials, body, *, timeout=10):
    """Send one complete report. Credentials are never logged or returned."""
    message = _message(settings, body)
    host, port, security = settings["host"], settings["port"], settings["security"]
    try:
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            smtp = smtplib.SMTP(host, port, timeout=timeout)
        try:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            if credentials:
                if security == "none":
                    raise ValueError("SMTP credentials require TLS.")
                smtp.login(credentials["username"], credentials["password"])
            refused = smtp.send_message(message) or {}
            if refused:
                codes = [item[0] for item in refused.values()]
                temporary = all(400 <= code < 500 for code in codes)
                raise DeliveryError("SMTP refused one or more recipients.", temporary)
        finally:
            try:
                smtp.quit()
            except (OSError, smtplib.SMTPException):
                pass
    except DeliveryError:
        raise
    except smtplib.SMTPAuthenticationError as exc:
        raise DeliveryError("SMTP authentication failed.", temporary=False) from exc
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [item[0] for item in exc.recipients.values()]
        temporary = bool(codes) and all(400 <= code < 500 for code in codes)
        raise DeliveryError("SMTP refused one or more recipients.", temporary) from exc
    except smtplib.SMTPResponseException as exc:
        raise DeliveryError("SMTP server rejected the message.", temporary=400 <= exc.smtp_code < 500) from exc
    except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
        raise DeliveryError("SMTP connection or delivery failed.", temporary=True) from exc


def verify(settings, credentials, *, timeout=10):
    """Verify SMTP connectivity and optional authentication without sending."""
    host, port, security = settings["host"], settings["port"], settings["security"]
    try:
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            smtp = smtplib.SMTP(host, port, timeout=timeout)
        try:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            if credentials:
                if security == "none":
                    raise ValueError("SMTP credentials require TLS.")
                smtp.login(credentials["username"], credentials["password"])
        finally:
            try:
                smtp.quit()
            except (OSError, smtplib.SMTPException):
                pass
    except smtplib.SMTPAuthenticationError as exc:
        raise DeliveryError("SMTP authentication failed.", temporary=False) from exc
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [item[0] for item in exc.recipients.values()]
        temporary = bool(codes) and all(400 <= code < 500 for code in codes)
        raise DeliveryError("SMTP refused one or more recipients.", temporary) from exc
    except smtplib.SMTPResponseException as exc:
        raise DeliveryError("SMTP server rejected the connection.", temporary=400 <= exc.smtp_code < 500) from exc
    except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
        raise DeliveryError("SMTP connection failed.", temporary=True) from exc
