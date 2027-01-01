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


def restrict_route(request: Request) -> None:
    if not is_demonstration():
        return
    # Use registered route templates, including on requests with malformed resource IDs.
    route = request.scope["route"].path.removeprefix("/api/v1")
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
