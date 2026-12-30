"""Select only GitHub metadata needed for consent and bounded imports."""

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from backend.app.github_contributors import ContributorProfile, contributor_profile
from backend.app.github_provider import PAGE_SIZE, GitHubApp, ProviderFailure, document, instant
from backend.app.github_provider import provider_id as github_id


class Repository(BaseModel):
    id: int
    owner_id: int
    owner: str
    name: str
    full_name: str
    visibility: Literal["public", "private", "internal"]
    default_branch: str

    @property
    def api_path(self) -> str:
        return f"/repos/{self.owner}/{self.name}"


def repository(value: object) -> Repository:
    item = document(value)
    owner = document(item.get("owner"))
    login = owner.get("login")
    name = item.get("name")
    branch = item.get("default_branch")
    visibility = item.get("visibility")
    if (
        not isinstance(login, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}", login)
        or not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name)
        or name in (".", "..")
        or not isinstance(branch, str)
        or not 0 < len(branch) <= 256
        or visibility not in ("public", "private", "internal")
    ):
        raise ProviderFailure()
    return Repository(
        id=github_id(item.get("id")),
        owner_id=github_id(owner.get("id")),
        owner=login,
        name=name,
        full_name=f"{login}/{name}",
        default_branch=branch,
        visibility=visibility,
    )


def records(value: object) -> list[dict]:
    if not isinstance(value, list) or len(value) > PAGE_SIZE:
        raise ProviderFailure()
    return [document(item) for item in value]


def repositories(
    app: GitHubApp, user_token: str, installation_id: int, page: int
) -> tuple[list[Repository], int | None]:
    payload, next_page = app.page(
        f"/user/installations/{github_id(installation_id)}/repositories", user_token, page
    )
    return (
        [
            repository(item)
            for item in records(document(payload).get("repositories"))
            if document(item.get("permissions", {})).get("admin") is True
        ],
        next_page,
    )


def verify_sharing(
    app: GitHubApp, user_token: str, installation_id: int, candidate: Repository
) -> tuple[Repository, int]:
    actor, _ = app.get("/user", user_token)
    repo, _ = app.get(candidate.api_path, user_token)
    repo = document(repo)
    if document(repo.get("permissions", {})).get("admin") is not True:
        raise ProviderFailure(access_lost=True)
    current = repository(repo)
    if current.id != candidate.id or current.owner_id != candidate.owner_id:
        raise ProviderFailure(access_lost=True)
    installation = app.installation_token(installation_id, current.id)
    installed, _ = app.get(current.api_path, installation.value)
    if repository(installed) != current:
        raise ProviderFailure(access_lost=True)
    return current, github_id(document(actor).get("id"))


ResourceType = Literal["commit", "pull_request", "issue", "review"]


class ImportedRecord(BaseModel):
    kind: ResourceType
    external_id: str
    actor_id: int | None
    provider_at: datetime | None
    provenance: Literal["historical_api", "state_snapshot", "webhook"]
    number: int | None = None
    parent_number: int | None = None
    state: str | None = None
    snapshot_at: datetime | None = Field(default=None, exclude=True)
    profile: ContributorProfile | None = Field(default=None, exclude=True)


def normalize(
    kind: ResourceType, items: object, *, pull_number: int | None = None
) -> list[ImportedRecord]:
    result = []
    for item in records(items):
        if kind == "issue" and "pull_request" in item:
            continue
        if kind == "commit":
            sha = item.get("sha")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise ProviderFailure()
            commit = document(item.get("commit"))
            date = document(commit.get("committer") or {}).get("date")
            actor = item.get("committer")
            identifier = sha
            number = state = None
        else:
            identifier = str(github_id(item.get("id")))
            actor = item.get("user")
            date = item.get("submitted_at" if kind == "review" else "created_at")
            number = None if kind == "review" else github_id(item.get("number"))
            state = item.get("state")
            if state not in (
                "open",
                "closed",
                "APPROVED",
                "CHANGES_REQUESTED",
                "COMMENTED",
                "DISMISSED",
                "PENDING",
            ):
                raise ProviderFailure()
        result.append(
            ImportedRecord(
                kind=kind,
                external_id=identifier,
                actor_id=github_id(document(actor).get("id")) if actor is not None else None,
                provider_at=instant(date) if date is not None else None,
                provenance="historical_api" if kind == "commit" else "state_snapshot",
                number=number,
                parent_number=pull_number,
                state=state,
                profile=contributor_profile(actor),
                snapshot_at=instant(item["updated_at"]) if item.get("updated_at") else None,
            )
        )
    return result
