"""Allowlisted fields from authenticated GitHub webhook envelopes."""

import re
from dataclasses import dataclass

from backend.app.github_contributors import contributor_profile
from backend.app.github_provider import ProviderFailure, document, instant, provider_id

ACTIONS = {
    "pull_request": {"opened", "closed", "reopened", "synchronize", "ready_for_review"},
    "issues": {"opened", "closed", "reopened"},
    "pull_request_review": {"submitted", "dismissed"},
    "repository": {"renamed", "deleted", "transferred", "privatized", "archived"},
    "installation": {"deleted", "suspend", "new_permissions_accepted"},
    "installation_repositories": {"removed"},
}
REVOKING = {
    ("repository", "deleted"),
    ("repository", "transferred"),
    ("repository", "privatized"),
    ("repository", "archived"),
    ("installation", "deleted"),
    ("installation", "suspend"),
    ("installation", "new_permissions_accepted"),
    ("installation_repositories", "removed"),
}
MAX_COMMITS = 64


@dataclass
class Envelope:
    installation_id: int
    repository_ids: list[int] | None
    owner_id: int | None
    observation: dict
    revoking: bool


def _timestamp(value):
    return None if value is None else instant(value).isoformat()


def _sha(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ProviderFailure()
    return value


def _push(payload):
    ref = payload.get("ref")
    if not isinstance(ref, str) or not re.fullmatch(r"refs/heads/[^\x00-\x20\x7f]{1,240}", ref):
        if isinstance(ref, str) and ref.startswith("refs/tags/"):
            return None
        raise ProviderFailure()
    commits = payload.get("commits")
    if not isinstance(commits, list):
        raise ProviderFailure()
    flags = {name: payload.get(name) for name in ("created", "deleted", "forced")}
    if any(type(value) is not bool for value in flags.values()):
        raise ProviderFailure()
    return dict(
        ref=ref,
        before=_sha(payload.get("before")),
        after=_sha(payload.get("after")),
        **flags,
        coverage="listed_only",
        truncated=len(commits) > MAX_COMMITS,
        commits=[
            {"sha": _sha(item.get("id")), "at": _timestamp(item.get("timestamp"))}
            for item in map(document, commits[:MAX_COMMITS])
        ],
    )


def _resource(event, payload):
    kind = {"pull_request": "pull_request", "issues": "issue", "pull_request_review": "review"}[
        event
    ]
    item = document(payload.get(kind))
    state = item.get("state")
    states = (
        {"open", "closed"}
        if kind != "review"
        else {
            "approved",
            "changes_requested",
            "commented",
            "dismissed",
            "pending",
        }
    )
    if not isinstance(state, str) or state.lower() not in states:
        raise ProviderFailure()
    result = dict(
        kind=kind,
        external_id=str(provider_id(item.get("id"))),
        snapshot_state=state.lower(),
        resource_updated_at=_timestamp(item.get("updated_at")),
    )
    if kind == "review":
        result["parent_number"] = provider_id(document(payload.get("pull_request")).get("number"))
        result["submitted_at"] = _timestamp(item.get("submitted_at"))
    else:
        result["number"] = provider_id(item.get("number"))
        result["created_at"] = _timestamp(item.get("created_at"))
    return result


def envelope(event: str, payload: dict, app_id: int) -> Envelope | None:
    action = payload.get("action")
    if event != "push" and (
        event not in ACTIONS or not isinstance(action, str) or action not in ACTIONS[event]
    ):
        return None
    if event == "push" and action is not None:
        raise ProviderFailure()
    installation = document(payload.get("installation"))
    if "app_id" in installation and provider_id(installation["app_id"]) != app_id:
        raise ProviderFailure()
    installation_id = provider_id(installation.get("id"))
    revoking = (event, action) in REVOKING
    owner_id = None
    repo_ids = None
    details = {}
    if event == "installation_repositories":
        removed = payload.get("repositories_removed")
        if not isinstance(removed, list) or len(removed) > 500:
            raise ProviderFailure()
        repo_ids = sorted({provider_id(document(row).get("id")) for row in removed})
        if not repo_ids and payload.get("repository_selection") == "selected":
            # GitHub can omit the removed IDs on an all-to-selected transition.
            repo_ids = None
            details["repository_selection"] = "selected"
    elif event != "installation":
        repo = document(payload.get("repository"))
        repo_ids = [provider_id(repo.get("id"))]
        owner_id = provider_id(document(repo.get("owner")).get("id"))
        details["repository_id"] = repo_ids[0]
    if event == "push":
        push = _push(payload)
        if push is None:
            return None
        details.update(push)
    elif event in ("pull_request", "issues", "pull_request_review"):
        details.update(_resource(event, payload))
    sender = payload.get("sender")
    details["actor_id"] = provider_id(document(sender).get("id")) if sender is not None else None
    profile = contributor_profile(sender)
    if profile:
        details["sender"] = profile.model_dump()
    if event in ("pull_request", "issues", "pull_request_review"):
        actor = document(payload[details["kind"]]).get("user")
        if actor is not None:
            details["resource_actor_id"] = provider_id(document(actor).get("id"))
            profile = contributor_profile(actor)
            if profile:
                details["resource_actor"] = profile.model_dump()
    details["action"] = action
    return Envelope(installation_id, repo_ids, owner_id, details, revoking)
