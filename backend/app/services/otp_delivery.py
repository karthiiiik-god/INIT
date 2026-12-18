"""Pluggable OTP delivery: SMTP or a local development mailbox (never API/log output)."""
from dataclasses import dataclass
from email.message import EmailMessage
import os
from pathlib import Path
import smtplib
import ssl
import time


@dataclass(frozen=True)
class OtpDeliveryResult:
    method: str


class OtpDeliveryError(RuntimeError):
    pass


def _development_mailbox() -> Path:
    configured = os.getenv("SHIELD_DEV_MAILBOX_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2] / ".dev_mailbox"


def discard_development_otp(challenge_id: str) -> None:
    path = _development_mailbox() / f"{challenge_id}.txt"
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def deliver_login_otp(recipient: str, otp: str, challenge_id: str) -> OtpDeliveryResult:
    mode = os.getenv("SHIELD_OTP_MODE", "demo").strip().casefold()
    environment = os.getenv("SHIELD_ENV", "development").strip().casefold()
    if mode == "demo":
        if environment == "production":
            raise OtpDeliveryError("The local development mailbox is disabled in production.")
        # This simulates an out-of-band email inbox. The API and application logs never contain the OTP.
        mailbox = _development_mailbox()
        try:
            mailbox.mkdir(parents=True, exist_ok=True)
            cutoff = time.time() - 600
            message_path = mailbox / f"{challenge_id}.txt"
            message_path.write_text(
                f"To: {recipient}\nSubject: Your SHIELD verification code\n\n"
                f"Your SHIELD verification code is {otp}. It expires in five minutes.\n",
                encoding="utf-8",
            )
            # Keep one easy-to-find local message per recipient; expired messages
            # for other recipients are also pruned. Never log or return the code.
            for old_message in mailbox.glob("*.txt"):
                if old_message == message_path:
                    continue
                try:
                    if old_message.stat().st_mtime < cutoff:
                        old_message.unlink(missing_ok=True)
                        continue
                    with old_message.open("r", encoding="utf-8") as message_file:
                        old_recipient = message_file.readline().strip().removeprefix("To:").strip()
                    if old_recipient.casefold() == recipient.casefold():
                        old_message.unlink(missing_ok=True)
                except OSError:
                    continue
        except OSError as exc:
            raise OtpDeliveryError("The local development mailbox could not save the verification message.") from exc
        return OtpDeliveryResult(method="DEVELOPMENT_MAILBOX")
    if mode != "smtp":
        raise OtpDeliveryError("SHIELD_OTP_MODE must be demo or smtp.")

    host = os.getenv("SHIELD_SMTP_HOST", "").strip()
    sender = os.getenv("SHIELD_SMTP_FROM", "").strip()
    if not host or not sender:
        raise OtpDeliveryError("SMTP OTP delivery requires SHIELD_SMTP_HOST and SHIELD_SMTP_FROM.")
    port = int(os.getenv("SHIELD_SMTP_PORT", "587"))
    username = os.getenv("SHIELD_SMTP_USERNAME", "")
    password = os.getenv("SHIELD_SMTP_PASSWORD", "")
    use_ssl = os.getenv("SHIELD_SMTP_SSL", "0").strip() == "1"

    message = EmailMessage()
    message["Subject"] = "Your SHIELD sign-in code"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(f"Your SHIELD verification code is {otp}. It expires in five minutes. If you did not request it, ignore this message.")
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context()) as server:
                if username:
                    server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
                if username:
                    server.login(username, password)
                server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise OtpDeliveryError("The verification email could not be delivered.") from exc
    return OtpDeliveryResult(method="SMTP")
