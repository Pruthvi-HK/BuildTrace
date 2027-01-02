from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.middleware.trustedhost import TrustedHostMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from backend.app.production_http import ProductionHTTPPolicy
from deploy import container

API_HOST = "api.example.test"
TRUSTED_PEER = "192.0.2.10"
UNTRUSTED_PEER = "192.0.2.20"
CLAIMED_CLIENT = "198.51.100.7"


def ingress_probe():
    app = FastAPI()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[API_HOST])
    app.add_middleware(ProductionHTTPPolicy)

    @app.get("/ready")
    def readiness_probe():
        return {"status": "ready"}

    @app.get("/client")
    def client_probe(request: Request):
        return {"client": request.client.host}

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
    monkeypatch.setenv("APP_ENVIRONMENT", "production")
    monkeypatch.setenv("BUILDTRACE_TRUSTED_PROXY", TRUSTED_PEER)
    monkeypatch.setattr(container, "find_spec", lambda _name: object())
    monkeypatch.setattr(container, "load_secrets", lambda _path: None)
    monkeypatch.setattr(container.os, "execv", lambda _executable, args: launches.append(args))

    monkeypatch.setattr(container.sys, "argv", ["container", "demonstration-api"])
    assert container.main() == 78
    assert not launches

    monkeypatch.setattr(container.sys, "argv", ["container", "api"])
    container.main()
    [args] = launches
    assert "--proxy-headers" in args
    assert args[args.index("--forwarded-allow-ips") + 1] == TRUSTED_PEER
    assert args[args.index("--port") + 1] == "8000"
