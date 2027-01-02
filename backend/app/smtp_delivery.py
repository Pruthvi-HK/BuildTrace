"""Authenticated TLS transport for the account delivery adapter contract."""

import re
import smtplib
import ssl
from dataclasses import dataclass, field
from email.headerregistry import Address
from email.message import EmailMessage

from pydantic import SecretStr
from sqlalchemy import text
from sqlmodel import Session

from backend.app.config import Settings, get_settings
from backend.app.email_delivery import DeliveryUnavailable
from backend.app.models import AccountRecoveryTokenPurpose

_PURPOSE_LABELS = {
    "organization_invitation": "Join your BuildTrace organization",
    AccountRecoveryTokenPurpose.PASSWORD_RECOVERY: "Reset your BuildTrace password",
    AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM: "Verify your BuildTrace account",
    AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION: "Confirm your BuildTrace email change",
    AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION: "Reactivate your BuildTrace account",
    AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION: "Restore your BuildTrace account",
}


@dataclass(frozen=True, slots=True)
class SMTPDeliveryAdapter:
    host: str
    username: str = field(repr=False)
    password: SecretStr = field(repr=False)
    sender: str = field(repr=False)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", self.host) or "." not in self.host:
            raise DeliveryUnavailable("SMTP host must be configured as a DNS name")
        if not self.username or not self.password.get_secret_value():
            raise DeliveryUnavailable("SMTP authentication is required")
        try:
            if not Address(addr_spec=self.sender).domain:
                raise ValueError
        except ValueError:
            raise DeliveryUnavailable("SMTP sender address is invalid") from None

    def send(self, recipient: str, purpose: str, token: str) -> None:
        subject = _PURPOSE_LABELS.get(purpose)
        if subject is None or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
            raise DeliveryUnavailable("Unsupported account delivery payload")
        try:
            address = Address(addr_spec=recipient)
            if not address.domain:
                raise ValueError
            message = EmailMessage()
            message["From"] = Address(addr_spec=self.sender)
            message["To"] = address
            message["Subject"] = subject
            message.set_content(
                f"{subject}\n\nEnter this code in BuildTrace:\n{token}\n\n"
                "Keep this code private. If you did not request it, you can ignore this message."
            )
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            with smtplib.SMTP_SSL(self.host, 465, timeout=5, context=context) as client:
                client.login(self.username, self.password.get_secret_value())
                if client.send_message(message):
                    raise DeliveryUnavailable("SMTP recipient was not accepted")
        except (OSError, ValueError, smtplib.SMTPException):
            raise DeliveryUnavailable("SMTP delivery failed") from None


def configured_delivery(
    session: Session, settings: Settings | None = None
) -> SMTPDeliveryAdapter | None:
    """Resolve configured delivery only after governed activation has committed."""
    settings = settings or get_settings()
    if settings.app_environment != "production":
        return None
    if not all(
        (settings.smtp_host, settings.smtp_username, settings.smtp_password, settings.smtp_sender)
    ):
        return None
    active = session.execute(
        text("""
        SELECT EXISTS (
            SELECT 1 FROM security_protocol_state
            WHERE singleton_id = 1 AND schema_capability = 'account_security_v4'
              AND state = 'active' AND activation_case_id IS NOT NULL
              AND activation_attestation_id IS NOT NULL
        )
    """)
    ).scalar_one()
    if not active:
        return None
    try:
        return SMTPDeliveryAdapter(
            settings.smtp_host,
            settings.smtp_username.get_secret_value(),
            settings.smtp_password,
            settings.smtp_sender,
        )
    except DeliveryUnavailable:
        return None


def issuance_available(
    session: Session, settings: Settings, *, purpose: AccountRecoveryTokenPurpose | None = None
) -> bool:
    return (
        settings.app_environment == "test"
        or (
            settings.app_environment == "development"
            and settings.local_account_claim_delivery
            and purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
        )
        or configured_delivery(session, settings) is not None
    )
