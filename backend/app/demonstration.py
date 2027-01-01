"""Server-owned restrictions for the hosted synthetic demonstration."""

from fastapi import HTTPException, Request

from backend.app.config import get_settings


def is_demonstration() -> bool:
    return get_settings().app_environment == "demonstration"


def demonstration_account_allowed(email: str) -> bool:
    return email.lower().endswith("@demo.buildtrace.example")


def require_full_deployment() -> None:
    if is_demonstration():
        raise HTTPException(403, "This feature is unavailable in the demonstration.")


PORTFOLIO_GUEST_EMAIL = "recruiter@demo.buildtrace.example"
PORTFOLIO_REPORT_ROUTES = frozenset(
    {
        "/projects/{project_id}/reports/{category}/preview",
        "/projects/{project_id}/reports/{category}/export/{format}",
        "/organizations/{organization_id}/reports/preview",
        "/organizations/{organization_id}/reports/export/{format}",
        "/reports/personal/preview",
        "/reports/personal/export/{format}",
    }
)


def restrict_route(request: Request) -> None:
    settings = get_settings()
    if settings.app_environment != "demonstration":
        return
    # Use registered route templates, including on requests with malformed resource IDs.
    route = request.scope["route"].path.removeprefix("/api/v1")
    if settings.portfolio_guest_id is not None:
        if request.method == "POST" and route == "/auth/portfolio-session":
            return
        if request.method not in {"GET", "HEAD"} and not (
            request.method == "POST" and route in PORTFOLIO_REPORT_ROUTES
        ):
            raise HTTPException(403, "The portfolio demonstration is read-only.")
    segments = route.split("/")
    if (
        (route.startswith("/auth/") and route not in {"/auth/login", "/auth/me", "/auth/password"})
        or route.startswith(("/account/", "/notifications", "/integrations/"))
        or any(
            segment
            in {
                "invitations",
                "integrations",
                "submissions",
                "review-queue",
                "github-links",
                "offboard",
                "emergency-successor",
            }
            for segment in segments
        )
        or request.path_params.get("category") in {"evidence", "reviews"}
    ):
        require_full_deployment()
