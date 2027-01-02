"""Interactive local-only inbox for account claims."""

import sys

from sqlmodel import Session

from backend.app.config import get_settings
from backend.app.email_delivery import LocalClaimAdapter, deliver_one


def main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Open an interactive local terminal without redirection.")
    settings = get_settings()
    if settings.app_environment != "development" or not settings.local_account_claim_delivery:
        raise SystemExit("Local claim delivery is disabled.")
    from backend.app.db import engine

    adapter = LocalClaimAdapter()
    with Session(engine) as session:
        deliver_one(session, adapter)
    if adapter.message is None:
        print("No pending local account claim.")
    else:
        print(f"Account: {adapter.message.recipient}")
        print(f"Claim code: {adapter.message.token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
