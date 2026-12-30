"""Allowlisted provider identity observations."""

import re
from datetime import datetime

from pydantic import BaseModel
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session

from backend.app.github_development_models import GitHubContributor


class ContributorProfile(BaseModel):
    provider_id: int
    login: str
    account_type: str


def contributor_profile(value: object) -> ContributorProfile | None:
    if not isinstance(value, dict):
        return None
    identifier, login, kind = value.get("id"), value.get("login"), value.get("type")
    if (
        type(identifier) is not int
        or not 0 < identifier < 2**63
        or not isinstance(login, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\[\]-]{0,99}", login)
        or kind not in ("User", "Bot", "Organization")
    ):
        return None
    return ContributorProfile(provider_id=identifier, login=login, account_type=kind)


def save_contributors(
    session: Session, profiles: list[ContributorProfile], observed_at: datetime, provenance: str
):
    unique = {profile.provider_id: profile for profile in profiles}
    if not unique:
        return
    statement = insert(GitHubContributor).values(
        [
            dict(**unique[key].model_dump(), observed_at=observed_at, provenance=provenance)
            for key in sorted(unique)
        ]
    )
    session.execute(
        statement.on_conflict_do_update(
            index_elements=["provider_id"],
            set_={
                name: getattr(statement.excluded, name)
                for name in ("login", "account_type", "observed_at", "provenance")
            },
            where=statement.excluded.observed_at > GitHubContributor.observed_at,
        )
    )
