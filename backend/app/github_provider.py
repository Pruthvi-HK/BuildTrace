"""GitHub.com transport and short-lived GitHub App authentication."""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from time import monotonic
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from backend.app.config import Settings

API = "https://api.github.com"
WEB = "https://github.com"
PERMISSIONS = {"metadata": "read", "contents": "read", "issues": "read", "pull_requests": "read"}
PAGE_SIZE = 25
MAX_BYTES = 2 * 1024 * 1024


class ProviderFailure(Exception):
    def __init__(self, *, retry_after: int | None = None, access_lost: bool = False):
        super().__init__("GitHub request could not be completed")
        self.retry_after = retry_after
        self.access_lost = access_lost


def provider_id(value: object) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise ProviderFailure()
    return value


def document(value: object) -> dict:
    if not isinstance(value, dict):
        raise ProviderFailure()
    return value


def instant(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise ProviderFailure()
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        raise ProviderFailure() from None
    if result.tzinfo is None:
        raise ProviderFailure()
    return result.astimezone(UTC)


@dataclass(frozen=True)
class InstallationToken:
    value: str = field(repr=False)
    expires_at: datetime

    def usable(self, now: datetime) -> bool:
        return self.expires_at > now + timedelta(seconds=30)


class GitHubApp:
    def __init__(self, settings: Settings, client: httpx.Client):
        self.client = client
        self.app_id = provider_id(settings.github_app_id)
        self.client_id = settings.github_app_client_id
        self.client_secret = settings.github_app_client_secret
        self.callback_url = settings.github_app_callback_url
        if not self.client_id or not self.client_secret or not self.callback_url:
            raise ProviderFailure()
        try:
            callback = urlsplit(self.callback_url)
            if (
                callback.scheme != "https"
                or not callback.hostname
                or callback.username is not None
                or callback.password is not None
                or callback.query
                or callback.fragment
                or callback.path in ("", "/")
            ):
                raise ProviderFailure()
            pem = settings.github_app_private_key
            if not pem:
                raise ProviderFailure()
            key = load_pem_private_key(pem.get_secret_value().encode(), password=None)
        except (ValueError, TypeError):
            raise ProviderFailure() from None
        if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
            raise ProviderFailure()
        self.key = key

    def app_jwt(self, now: datetime) -> str:
        return jwt.encode(
            {
                "iss": self.client_id,
                "iat": int(now.timestamp()) - 60,
                "exp": int(now.timestamp()) + 480,
            },
            self.key,
            algorithm="RS256",
        )

    def authorization_url(self, state: str, challenge: str) -> str:
        query = urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": self.callback_url,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{WEB}/login/oauth/authorize?{query}"

    def exchange(self, code: str, verifier: str) -> InstallationToken:
        payload, _ = self._request(
            "POST",
            WEB,
            "/login/oauth/access_token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret.get_secret_value(),
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": self.callback_url,
            },
        )
        payload = document(payload)
        seconds = payload.get("expires_in")
        if type(seconds) is not int or not 30 < seconds <= 28800:
            raise ProviderFailure()
        return InstallationToken(
            self._token(payload), datetime.now(UTC) + timedelta(seconds=seconds)
        )

    def installation_token(self, installation_id: int, repository_id: int) -> InstallationToken:
        now = datetime.now(UTC)
        payload, _ = self._request(
            "POST",
            API,
            f"/app/installations/{provider_id(installation_id)}/access_tokens",
            self.app_jwt(now),
            json={"repository_ids": [provider_id(repository_id)], "permissions": PERMISSIONS},
        )
        payload = document(payload)
        token = InstallationToken(self._token(payload), instant(payload.get("expires_at")))
        if not token.usable(now) or token.expires_at > now + timedelta(minutes=65):
            raise ProviderFailure()
        return token

    @staticmethod
    def _token(payload: dict) -> str:
        token = payload.get("token") or payload.get("access_token")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_=-]{1,512}", token):
            raise ProviderFailure()
        return token

    def get(self, path: str, token: str, params: dict | None = None):
        return self._request("GET", API, path, token, params=params)

    def page(
        self, path: str, token: str, page: int, *, repository_alias: str | None = None, **filters
    ):
        params = {**filters, "page": page, "per_page": PAGE_SIZE}
        payload, link = self.get(path, token, params)
        cursor = None
        if link:
            for entry in link.split(","):
                target, _, relation = entry.strip().partition(">")
                if relation.strip() != '; rel="next"':
                    continue
                try:
                    url = urlsplit(target.removeprefix("<"))
                    query = parse_qs(url.query, strict_parsing=True, max_num_fields=16)
                except ValueError:
                    raise ProviderFailure() from None
                if (
                    cursor is not None
                    or (url.scheme, url.netloc) != ("https", "api.github.com")
                    or url.path not in (path, repository_alias)
                    or url.fragment
                    or query.get("page") != [str(page + 1)]
                    or any(
                        key != "page" and query.get(key) != [str(value)]
                        for key, value in params.items()
                    )
                ):
                    raise ProviderFailure()
                cursor = page + 1
        return payload, cursor

    def _request(self, method: str, host: str, path: str, token: str | None = None, **kwargs):
        if host == WEB and (path != "/login/oauth/access_token" or method != "POST" or token):
            raise ProviderFailure()
        if host not in (API, WEB) or not re.fullmatch(r"/[A-Za-z0-9_.%/-]+", path):
            raise ProviderFailure()
        if path.startswith("//") or any(part in (".", "..") for part in path.split("/")):
            raise ProviderFailure()
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        if host == API:
            headers["X-GitHub-Api-Version"] = "2026-03-10"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        deadline = monotonic() + 15
        try:
            with self.client.stream(
                method, host + path, headers=headers, timeout=5.0, follow_redirects=False, **kwargs
            ) as response:
                if not response.is_success:
                    raise self._failure(response)
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise ProviderFailure()
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=16384):
                    body.extend(chunk)
                    if len(body) > MAX_BYTES or monotonic() > deadline:
                        raise ProviderFailure()
                return json.loads(body), response.headers.get("Link")
        except (httpx.HTTPError, httpx.StreamError, ValueError, RecursionError):
            raise ProviderFailure() from None

    @staticmethod
    def _failure(response: httpx.Response) -> ProviderFailure:
        headers = response.headers
        retry_after = headers.get("Retry-After", "")
        reset = headers.get("X-RateLimit-Reset", "")
        remaining = headers.get("X-RateLimit-Remaining")
        status = response.status_code
        # GitHub may return 403 for secondary limits without Retry-After.
        if status == 429 or (status == 403 and (retry_after or remaining in (None, "0"))):
            delay = 60
            if retry_after.isascii() and retry_after.isdecimal() and len(retry_after) <= 9:
                delay = max(delay, int(retry_after))
            if remaining == "0" and reset.isascii() and reset.isdecimal() and len(reset) <= 12:
                delay = max(delay, int(reset) - int(datetime.now(UTC).timestamp()))
            return ProviderFailure(retry_after=delay)
        return ProviderFailure(access_lost=status in (401, 403, 404, 410))
