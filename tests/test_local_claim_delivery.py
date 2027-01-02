from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from backend.app import email_delivery, local_claim_delivery, smtp_delivery
from backend.app.config import Settings
from backend.app.email_delivery import DeliveryUnavailable, LocalClaimAdapter
from backend.app.models import AccountRecoveryTokenPurpose

CLAIM = AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM


@pytest.mark.parametrize("environment", ["production", "demonstration", "test"])
def test_local_delivery_cannot_run_outside_development(monkeypatch, environment):
    with pytest.raises(ValidationError, match="Local claim delivery"):
        Settings(
            _env_file=None,
            app_environment=environment,
            local_account_claim_delivery=True,
            jwt_secret="synthetic-test-value-" * 2,
        )
    settings = SimpleNamespace(app_environment=environment, local_account_claim_delivery=True)
    monkeypatch.setattr(email_delivery, "get_settings", lambda: settings)
    monkeypatch.setattr(local_claim_delivery, "get_settings", lambda: settings)
    monkeypatch.setattr(local_claim_delivery.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(local_claim_delivery.sys.stdout, "isatty", lambda: True)
    with pytest.raises(SystemExit, match="disabled"):
        local_claim_delivery.main()
    with pytest.raises(DeliveryUnavailable):
        LocalClaimAdapter().send("fixture@example.org", CLAIM, "synthetic")
    session = Mock()
    with pytest.raises(DeliveryUnavailable):
        email_delivery.deliver_one(session, LocalClaimAdapter())
    assert not session.mock_calls


def test_local_opt_in_authorizes_claims_only():
    settings = SimpleNamespace(app_environment="development", local_account_claim_delivery=True)
    assert smtp_delivery.issuance_available(None, settings, purpose=CLAIM)
    assert not smtp_delivery.issuance_available(None, settings)
    assert not smtp_delivery.issuance_available(
        None, settings, purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    settings.local_account_claim_delivery = False
    assert not smtp_delivery.issuance_available(None, settings, purpose=CLAIM)
