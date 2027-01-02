from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from backend.app.config import Settings, get_settings
from backend.app.production_http import ProductionHTTPPolicy
from deploy import container

API_HOST = "api.example.test"
TRUSTED_PEER = "192.0.2.10"
UNTRUSTED_PEER = "192.0.2.20"
CLAIMED_CLIENT = "198.51.100.7"
RENDER_HOST = "portfolio-fixture.onrender.com"
PAGES_ORIGIN = "https://portfolio-fixture.pages.dev"


def ingress_probe(*, render_free=False):
    app = FastAPI()
    app.add_middleware(CORSMiddleware, allow_origins=[PAGES_ORIGIN])
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=[RENDER_HOST if render_free else API_HOST]
    )
    app.add_middleware(ProductionHTTPPolicy, render_free_ingress=render_free)

    @app.get("/ready")
    def readiness_probe():
        return {"status": "ready"}

    @app.get("/client")
    def client_probe(request: Request):
        return {"client": request.client.host}

    if render_free:

        @app.get("/transport")
        def transport(request: Request):
            return {
                "client": request.client.host,
                "scheme": request.url.scheme,
                "forwarded_headers": [
                    name
                    for name in request.headers
                    if name.startswith(("cf-", "forwarded", "x-forwarded-"))
                ],
            }

        return app
    return ProxyHeadersMiddleware(app, trusted_hosts=TRUSTED_PEER)


def test_direct_request_cannot_forge_proxy_scheme_host_or_client():
    headers = [
        ("CF-Connecting-IP", CLAIMED_CLIENT),
        ("CF-Connecting-IP", "203.0.113.9"),
        ("CF-Visitor", '{"scheme":"https"}'),
        ("Forwarded", f"for={CLAIMED_CLIENT};proto=https;host={API_HOST}"),
        ("X-Forwarded-For", CLAIMED_CLIENT),
        ("X-Forwarded-Proto", "https"),
        ("X-Forwarded-Host", API_HOST),
    ]
    with TestClient(ingress_probe(), client=(UNTRUSTED_PEER, 20000)) as client:
        insecure = client.get(f"http://{API_HOST}/ready", headers=headers)
        wrong_host = client.get("https://wrong.example.test/ready", headers=headers)
        secure = client.get(f"https://{API_HOST}/client", headers=headers)

    assert insecure.status_code == 400
    assert "strict-transport-security" not in insecure.headers
    assert wrong_host.status_code == 400
    assert secure.json() == {"client": UNTRUSTED_PEER}


def test_readiness_requires_https_and_the_canonical_host():
    with TestClient(ingress_probe(), client=(TRUSTED_PEER, 20000)) as client:
        url = f"http://{API_HOST}/ready"
        cf_only = client.get(url, headers={"CF-Visitor": '{"scheme":"https"}'})
        verified_https = client.get(url, headers={"X-Forwarded-Proto": "https"})
        wrong_host = client.get(
            "http://wrong.example.test/ready",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": API_HOST},
        )

    assert cf_only.status_code == 400
    assert verified_https.json() == {"status": "ready"}
    assert "strict-transport-security" in verified_https.headers
    assert wrong_host.status_code == 400


def test_portfolio_session_rate_limit_uses_the_same_bucket_for_any_forwarded_ip(monkeypatch):
    from backend.app import routes
    from backend.app.dependencies import get_session

    app = FastAPI()
    app.add_api_route("/auth/portfolio-session", routes.portfolio_session, methods=["POST"])
    session = Mock()
    app.dependency_overrides[get_session] = lambda: session
    monkeypatch.setattr(
        routes,
        "get_settings",
        lambda: SimpleNamespace(
            app_environment="demonstration",
            portfolio_guest_id=UUID("12345678-1234-4234-8234-123456789abc"),
        ),
    )
    rate_limit = Mock(return_value=False)
    monkeypatch.setattr(routes, "admit_source_request", rate_limit)

    with TestClient(app) as client:
        for address in (CLAIMED_CLIENT, UNTRUSTED_PEER):
            rejected = client.post(
                "/auth/portfolio-session",
                headers={"CF-Connecting-IP": address, "X-Forwarded-For": address},
            )
            assert rejected.status_code == 429

    assert rate_limit.call_count == 2
    assert all(call.args == (session, "portfolio-session") for call in rate_limit.call_args_list)
    assert session.rollback.call_count == 2


def test_production_launcher_keeps_exact_proxy_and_rejects_demo_command(monkeypatch):
    launches = []
    monkeypatch.setenv("RENDER_FREE_INGRESS", "false")
    monkeypatch.setenv("APP_ENVIRONMENT", "production")
    monkeypatch.setenv("BUILDTRACE_TRUSTED_PROXY", TRUSTED_PEER)
    monkeypatch.setattr(container, "find_spec", lambda _name: object())
    file_loader = Mock()
    monkeypatch.setattr(container, "load_secrets", file_loader)
    monkeypatch.setattr(container.os, "execv", lambda _executable, args: launches.append(args))

    monkeypatch.setattr(container.sys, "argv", ["container", "demonstration-api"])
    assert container.main() == 78
    monkeypatch.setattr(container.sys, "argv", ["container", "render-free-portfolio-api"])
    assert container.main() == 78
    assert not launches

    monkeypatch.setattr(container.sys, "argv", ["container", "api"])
    container.main()
    [args] = launches
    assert "--proxy-headers" in args
    assert args[args.index("--forwarded-allow-ips") + 1] == TRUSTED_PEER
    assert args[args.index("--port") + 1] == "8000"
    file_loader.assert_called_once_with(container.SECRET_FILE)


def test_render_portfolio_accepts_native_health_check_and_ignores_forged_metadata():
    with TestClient(
        ingress_probe(render_free=True),
        base_url=f"http://{RENDER_HOST}",
        client=(UNTRUSTED_PEER, 20000),
    ) as client:
        native = client.get("/ready")
        public = client.get(
            "/transport",
            headers=[
                ("Origin", PAGES_ORIGIN),
                ("CF-Connecting-IP", CLAIMED_CLIENT),
                ("CF-Connecting-IP", "203.0.113.9"),
                ("CF-Visitor", '{"scheme":"http"}'),
                ("Forwarded", f"for={CLAIMED_CLIENT};proto=http"),
                ("X-Forwarded-Proto", "http"),
                ("X-Forwarded-For", CLAIMED_CLIENT),
            ],
        )
        alternate_origin = client.get("/transport", headers={"Origin": "https://other.pages.dev"})
        wrong_host = client.get(
            "/ready", headers={"Host": "wrong.example.test", "X-Forwarded-Host": RENDER_HOST}
        )

    assert native.status_code == 200
    assert native.json() == {"status": "ready"}
    assert public.status_code == 200
    assert public.json() == {"client": UNTRUSTED_PEER, "scheme": "https", "forwarded_headers": []}
    assert "strict-transport-security" in public.headers
    assert public.headers["access-control-allow-origin"] == PAGES_ORIGIN
    assert "access-control-allow-origin" not in alternate_origin.headers
    assert wrong_host.status_code == 400


@pytest.fixture
def render_launcher(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    environment = {
        "APP_ENVIRONMENT": "demonstration",
        "RENDER": "true",
        "RENDER_EXTERNAL_HOSTNAME": RENDER_HOST,
        "RENDER_FREE_INGRESS": "false",
        "PORT": "10000",
        "DEMONSTRATION_API_ORIGIN": f"https://{RENDER_HOST}",
        "FRONTEND_ORIGIN": PAGES_ORIGIN,
        "PORTFOLIO_GUEST_ID": "12345678-1234-4234-8234-123456789abc",
        "DATABASE_URL": (
            "postgresql+psycopg://fixture:environment-only-fixture@db.example.test/"
            "buildtrace_demonstration?sslmode=verify-full"
        ),
        "JWT_SECRET": "environment-only-signing-fixture-" * 2,
        "ACCOUNT_IDENTITY_HMAC_KEY": "41" * 32,
        "ACCOUNT_RATE_LIMIT_HMAC_KEY": "52" * 32,
    }
    # A dotenv file containing both credentials and forbidden SMTP settings must be ignored.
    (tmp_path / ".env").write_text(
        "".join(f"{key}={value}\n" for key, value in environment.items())
        + "SMTP_HOST=mail.example.test\n",
        encoding="utf-8",
    )
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("BUILDTRACE_TRUSTED_PROXY", raising=False)
    monkeypatch.delenv("ACCOUNT_OUTBOX_AEAD_KEY", raising=False)
    monkeypatch.setattr(container, "load_secrets", Mock(side_effect=AssertionError("file read")))
    launched = Mock()
    monkeypatch.setattr(container.os, "execv", launched)
    monkeypatch.setattr(container.sys, "argv", ["container", "render-free-portfolio-api"])
    get_settings.cache_clear()
    yield launched
    get_settings.cache_clear()


def test_render_launcher_uses_native_environment_and_disables_proxy_headers(render_launcher):
    container.main()

    render_launcher.assert_called_once()
    container.load_secrets.assert_not_called()
    args = render_launcher.call_args.args[1]
    assert "--no-proxy-headers" in args
    assert "--proxy-headers" not in args
    assert "--forwarded-allow-ips" not in args
    assert args[args.index("--port") + 1] == "10000"
    assert container.os.environ["RENDER_FREE_INGRESS"] == "true"


@pytest.mark.parametrize("variable", container.RENDER_RUNTIME_VARIABLES)
def test_render_launcher_rejects_missing_native_secrets(
    render_launcher, monkeypatch, capsys, variable
):
    monkeypatch.delenv(variable)
    assert container.main() == 78
    render_launcher.assert_not_called()
    container.load_secrets.assert_not_called()
    assert capsys.readouterr().err.endswith("(MissingRenderRuntimeVariables)\n")


def test_render_launcher_validates_native_secrets_before_starting(
    render_launcher, monkeypatch, capsys
):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://fixture:do-not-log@db.example.test/db")
    assert container.main() == 78
    render_launcher.assert_not_called()
    assert capsys.readouterr().err == "BuildTrace deployment command failed (ValidationError)\n"


def test_render_ingress_requires_the_provider_hostname_and_a_portfolio_guest(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", RENDER_HOST)
    settings = {
        "app_environment": "demonstration",
        "demonstration_api_origin": f"https://{RENDER_HOST}",
        "render_free_ingress": True,
        "frontend_origin": PAGES_ORIGIN,
        "portfolio_guest_id": UUID("12345678-1234-4234-8234-123456789abc"),
        "database_url": (
            "postgresql+psycopg://fixture:fixture@db.example.test/"
            "buildtrace_demonstration?sslmode=verify-full"
        ),
        "jwt_secret": "synthetic-portfolio-jwt-fixture-" * 2,
        "account_identity_hmac_key": "01" * 32,
        "account_rate_limit_hmac_key": "02" * 32,
        "account_outbox_aead_key": None,
    }
    assert Settings(_env_file=None, **settings).render_free_ingress

    for invalid in (
        {"app_environment": "production"},
        {"portfolio_guest_id": None},
        {"demonstration_api_origin": "https://other.onrender.com"},
    ):
        with pytest.raises(ValidationError, match="Render Free ingress"):
            Settings(_env_file=None, **(settings | invalid))

    monkeypatch.delenv("RENDER")
    with pytest.raises(ValidationError, match="Render Free ingress"):
        Settings(_env_file=None, **settings)
