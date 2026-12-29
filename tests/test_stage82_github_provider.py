from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from backend.app.config import Settings
from backend.app.github_imports import normalize, repositories, repository, verify_sharing
from backend.app.github_provider import API, GitHubApp, ProviderFailure


@pytest.fixture(scope="module")
def settings():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return Settings(
        _env_file=None,
        jwt_secret="synthetic-development-test-value",
        github_app_id=11,
        github_app_client_id="synthetic-client",
        github_app_client_secret="synthetic-client-secret",
        github_app_callback_url="https://buildtrace.example/github/callback",
        github_app_private_key=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), trust_env=False)


def test_configuration_rejects_missing_key_and_untrusted_callback(settings):
    assert not settings.github_integration_enabled
    with client(lambda _: pytest.fail("Unexpected provider request")) as transport:
        for overrides in (
            {"github_app_private_key": None},
            {"github_app_callback_url": "http://buildtrace.example/github/callback"},
            {"github_app_callback_url": "https://user@buildtrace.example/github/callback"},
        ):
            with pytest.raises(ProviderFailure):
                GitHubApp(settings.model_copy(update=overrides), transport)


def test_app_jwt_and_repository_bound_expiring_installation_token(settings):
    issued_at = datetime.now(UTC)

    def respond(request):
        assert request.url == f"{API}/app/installations/7/access_tokens"
        assert request.method == "POST"
        assert b'"repository_ids":[31]' in request.content
        claims = jwt.decode(
            request.headers["Authorization"].removeprefix("Bearer "),
            app.key.public_key(),
            algorithms=["RS256"],
        )
        assert claims["iss"] == "synthetic-client"
        assert claims["iat"] < issued_at.timestamp() < claims["exp"]
        return httpx.Response(
            200,
            json={"token": "synthetic_installation_token", "expires_at": expires.isoformat()},
        )

    expires = issued_at + timedelta(hours=1)
    with client(respond) as transport:
        app = GitHubApp(settings, transport)
        token = app.installation_token(7, 31)
        assert token.usable(issued_at)
        assert not token.usable(expires - timedelta(seconds=30))
        assert token.value not in repr(token)
        expires = issued_at - timedelta(seconds=1)
        with pytest.raises(ProviderFailure):
            app.installation_token(7, 31)


def test_pkce_exchange_and_safe_provider_failure(settings):
    def respond(request):
        assert request.url == "https://github.com/login/oauth/access_token"
        assert b"code_verifier=fixture_verifier" in request.content
        assert b"client_secret=" in request.content
        assert not request.url.query
        return httpx.Response(200, json={"error": "synthetic-sensitive-provider-detail"})

    with client(respond) as transport:
        app = GitHubApp(settings, transport)
        url = app.authorization_url("fixture_state", "fixture_challenge")
        assert "code_challenge_method=S256" in url
        assert "synthetic-client-secret" not in url
        with pytest.raises(ProviderFailure) as caught:
            app.exchange("fixture_code", "fixture_verifier")
        assert "synthetic-sensitive-provider-detail" not in str(caught.value)


@pytest.mark.parametrize(
    ("status", "headers", "retry", "lost"),
    [
        (302, {"Location": "https://outside.example/"}, None, False),
        (429, {"Retry-After": "120"}, 120, False),
        (403, {}, 60, False),
        (404, {}, None, True),
    ],
)
def test_transport_does_not_follow_redirects_and_classifies_failures(
    settings, status, headers, retry, lost
):
    requests = []

    def respond(request):
        requests.append(request.url.host)
        return httpx.Response(status, headers=headers)

    with client(respond) as transport:
        with pytest.raises(ProviderFailure) as caught:
            GitHubApp(settings, transport).get("/user", "fixture_token")
    assert requests == ["api.github.com"]
    assert caught.value.retry_after == retry
    assert caught.value.access_lost is lost


def _repo(repo_id, *, admin=True, owner_id=17):
    return {
        "id": repo_id,
        "owner": {"id": owner_id, "login": "workshop"},
        "name": "plans",
        "default_branch": "main",
        "visibility": "private",
        "permissions": {"admin": admin},
    }


def test_discovery_filters_non_admin_and_validates_next_page(settings):
    host = API

    def respond(request):
        assert request.url.path == "/user/installations/7/repositories"
        return httpx.Response(
            200,
            json={"repositories": [_repo(31), _repo(32, admin=False)], "total_count": 400},
            headers={"Link": f'<{host}{request.url.path}?page=2&per_page=25>; rel="next"'},
        )

    with client(respond) as transport:
        app = GitHubApp(settings, transport)
        found, next_page = repositories(app, "fixture_token", 7, 1)
        assert [item.id for item in found] == [31]
        assert next_page == 2
        host = "https://outside.example"
        with pytest.raises(ProviderFailure):
            repositories(app, "fixture_token", 7, 1)


def test_sharing_requires_github_admin_and_installation_identity(settings):
    found = _repo(31)

    def respond(request):
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 93})
        if request.method == "POST":
            return httpx.Response(
                200,
                json={
                    "token": "installation_fixture",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        assert request.url.path == "/repos/workshop/plans"
        return httpx.Response(200, json=found)

    candidate = repository(found)
    with client(respond) as transport:
        app = GitHubApp(settings, transport)
        assert verify_sharing(app, "fixture_token", 7, candidate) == (candidate, 93)
        found = _repo(31, admin=False)
        with pytest.raises(ProviderFailure, match="GitHub request"):
            verify_sharing(app, "fixture_token", 7, candidate)
        found = _repo(31, owner_id=18)
        with pytest.raises(ProviderFailure):
            verify_sharing(app, "fixture_token", 7, candidate)


def test_import_metadata_retains_provenance_without_inventing_history():
    [commit] = normalize("commit", [{"sha": "a" * 40, "commit": {"committer": {}}}])
    assert commit.provider_at is None and commit.actor_id is None
    assert commit.provenance == "historical_api"
    [issue] = normalize(
        "issue",
        [
            {"id": 1, "number": 1, "state": "closed", "body": "private"},
            {"id": 2, "number": 2, "pull_request": {}},
        ],
    )
    assert issue.provenance == "state_snapshot"
    assert issue.state == "closed"
    assert "body" not in issue.model_dump()


def test_timeout_and_invalid_json_are_sanitized(settings):
    def timeout(request):
        raise httpx.ReadTimeout("synthetic-sensitive-timeout", request=request)

    def malformed(_request):
        return httpx.Response(200, content=b"synthetic-sensitive-malformed-json")

    for handler in (timeout, malformed):
        with client(handler) as transport, pytest.raises(ProviderFailure) as caught:
            GitHubApp(settings, transport).get("/user", "fixture_token")
        assert str(caught.value) == "GitHub request could not be completed"


def test_unexpected_installation_identity_in_repository_token_use(settings):
    def respond(request):
        if request.method == "POST":
            return httpx.Response(
                200,
                json={
                    "token": "installation_fixture",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 93})
        payload = (
            _repo(45)
            if request.headers["Authorization"] == "Bearer installation_fixture"
            else _repo(31)
        )
        return httpx.Response(200, json=payload)

    with client(respond) as transport, pytest.raises(ProviderFailure) as caught:
        verify_sharing(GitHubApp(settings, transport), "fixture_token", 7, repository(_repo(31)))
    assert caught.value.access_lost
