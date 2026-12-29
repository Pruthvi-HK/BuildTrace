import pytest
from test_stage76_integration import run_journey

from frontend.tests.live_account_smoke import run_live_smoke


@pytest.mark.parametrize("mode", ["academic", "corporate"])
def test_stage7_integrated_browser(session, monkeypatch, tmp_path, mode):
    fixture, _ = run_journey(session, monkeypatch, tmp_path, mode)
    run_live_smoke(session, tmp_path, {}, notification_fixture=fixture)
