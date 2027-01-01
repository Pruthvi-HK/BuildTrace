import asyncio
import contextvars
import ipaddress
import sys
import time
from datetime import date
from typing import Annotated
from urllib.parse import quote
from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session as DatabaseSession
from sqlmodel import select
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from backend.app.account_lifecycle import (
    LifecycleConflict,
    anonymize_account,
    change_password,
    deactivate_account,
    redeem_reactivation,
    request_reactivation_token,
)
from backend.app.account_security import (
    AccountAddressConflict,
    AccountSecurityRejected,
    AccountSecurityUnavailable,
    confirm_email_change,
    redeem_recovery_or_claim,
    request_account_token,
    request_email_change,
)
from backend.app.account_tokens import AccountRecoveryTokenPurpose
from backend.app.authorization import require_account_eligible
from backend.app.config import get_settings
from backend.app.dependencies import CurrentUser, SessionDep, get_current_user, oauth2_scheme
from backend.app.emergency_security import (
    EmergencySecurityError,
    redeem_emergency_restoration,
)
from backend.app.evidence_db import (
    EvidenceDatabaseTimeout,
    configure_evidence_transaction,
    is_evidence_database_timeout,
)
from backend.app.evidence_storage_admin import get_database_storage_identity
from backend.app.models import (
    EvidenceScanStatus,
    Membership,
    ProjectType,
    TaskPriority,
    TaskStatus,
    User,
)
from backend.app.organization_services import (
    accept_invitation,
    archive_division,
    cancel_invitation,
    change_division_membership,
    claim_invitation,
    create_department,
    create_invitation,
    create_organization,
    create_team,
    get_organization,
    list_departments,
    list_division_members,
    list_organizations,
    list_teams,
    transfer_owner,
    transition_organization,
    update_division,
    update_organization,
)
from backend.app.organization_services import (
    change_member as change_organization_member,
)
from backend.app.organization_services import (
    list_members as list_organization_members,
)
from backend.app.project_access import organization_projects_supported
from backend.app.project_emergency import (
    accept_project_successor,
    decline_project_successor,
    designate_project_successor,
    get_project_successor_designation,
    remove_project_successor,
    withdraw_project_successor_consent,
)
from backend.app.rate_limits import (
    RateLimitUnavailable,
    admit_source_request,
    reserve_redemption_attempt,
    settle_redemption_attempt,
)
from backend.app.restoration_redemption import RestorationRedemption, get_restoration_redemption
from backend.app.schemas import (
    DepartmentCreate,
    DepartmentRead,
    DepartmentUpdate,
    EmailChangeConfirmation,
    EmailChangeRequest,
    EmailIdentifierRequest,
    EmergencySuccessorDesignationRead,
    EmergencySuccessorDesignationRequest,
    EvidenceReviewCreate,
    EvidenceReviewCreatedRead,
    EvidenceReviewHistoryRead,
    EvidenceReviewQueuePage,
    EvidenceSubmissionPage,
    EvidenceSubmissionRead,
    LeadershipTransferRead,
    LeadershipTransferRequest,
    LifecycleConfirmationRequest,
    LifecycleReceipt,
    MembershipCreate,
    MembershipHistoryRead,
    MembershipRead,
    MembershipRoleUpdate,
    MilestoneCreate,
    MilestoneRead,
    MilestoneUpdate,
    OrganizationCreate,
    OrganizationInvitationAccept,
    OrganizationInvitationClaim,
    OrganizationInvitationCreate,
    OrganizationInvitationRead,
    OrganizationLifecycleAction,
    OrganizationLifecycleRequest,
    OrganizationLifecycleResult,
    OrganizationMemberRead,
    OrganizationRead,
    OrganizationRoleChange,
    OrganizationUpdate,
    OwnershipTransferRequest,
    PasswordChangeRequest,
    ProjectCreate,
    ProjectMemberRead,
    ProjectRead,
    ProjectUpdate,
    ReactivationRedemption,
    ReactivationRequest,
    SortOrder,
    TaskActivityPage,
    TaskCreate,
    TaskPage,
    TaskRead,
    TaskSortField,
    TaskUpdate,
    TeamCreate,
    TeamRead,
    TeamUpdate,
    TokenPasswordRedemption,
    TokenResponse,
    UserCreate,
    UserRead,
)
from backend.app.security import (
    AuthenticatedPrincipal,
    create_access_token,
    hash_password,
    verify_password,
)
from backend.app.services import (
    DuplicateEmailError,
    ServiceError,
    add_project_member,
    archive_milestone,
    archive_project,
    authorize_evidence_submission,
    change_member_role,
    create_evidence_review,
    create_evidence_submission,
    create_milestone,
    create_project_with_leader,
    create_task,
    get_evidence_download,
    get_evidence_review_history,
    get_evidence_submission,
    get_project_for_member,
    get_project_milestone,
    get_project_task,
    list_active_project_members,
    list_evidence_submissions,
    list_membership_history,
    list_pending_evidence_reviews,
    list_project_milestones,
    list_project_tasks,
    list_projects_for_user,
    list_task_activity,
    register_user,
    remove_project_member,
    transfer_project_leadership,
    update_milestone,
    update_project,
    update_task,
)
from backend.app.storage import (
    EvidenceStorageError,
    EvidenceTooLarge,
    EvidenceUnsupportedType,
    EvidenceValidationError,
    ScannerUnavailable,
    get_private_evidence_storage,
    sanitize_filename,
    scan_with_deadline,
    scanner_for_environment,
    scanner_path_is_quarantined,
)

router = APIRouter(prefix="/api/v1")

PUBLIC_ACCOUNT_SECURITY_MIN_RESPONSE_SECONDS = 0.2


def _pad_public_account_security_response(started_at: float) -> None:
    """Apply a small bounded floor in the sync route's worker thread."""
    remaining = PUBLIC_ACCOUNT_SECURITY_MIN_RESPONSE_SECONDS - (time.monotonic() - started_at)
    if remaining > 0:
        time.sleep(remaining)


def get_evidence_user(
    token: Annotated[str, Depends(oauth2_scheme)], session: SessionDep
) -> AuthenticatedPrincipal:
    """Apply evidence-local database deadlines before account authorization reads."""
    try:
        configure_evidence_transaction(session)
        return get_current_user(token, session)
    except Exception as exc:
        if is_evidence_database_timeout(exc):
            session.rollback()
            raise HTTPException(
                status_code=503,
                detail="Evidence service is temporarily busy; retry the request",
            ) from None
        raise


def _raise_retryable_evidence_timeout(session, error: BaseException) -> None:
    if is_evidence_database_timeout(error):
        session.rollback()
        raise HTTPException(
            status_code=503,
            detail="Evidence service is temporarily busy; retry the request",
        ) from None


async def _run_threadpool_cancellation_safe(function, *args, **kwargs):
    """Wait for file/DB workers to stop before letting request cleanup run."""
    context = contextvars.copy_context()
    worker = asyncio.get_running_loop().run_in_executor(
        None, context.run, lambda: function(*args, **kwargs)
    )
    try:
        return await asyncio.shield(worker), False
    except asyncio.CancelledError as cancelled:
        try:
            result = await asyncio.shield(worker)
        except BaseException:
            # The caller still observes cancellation; the worker is finished,
            # so it is now safe for the caller to clean temporary resources.
            raise cancelled from None
        return result, True


async def _close_form_cancellation_safe(form) -> None:
    """Finish closing multipart temp files before request cleanup can continue."""
    close_task = asyncio.create_task(form.close())
    try:
        await asyncio.shield(close_task)
    except asyncio.CancelledError as cancelled:
        try:
            await asyncio.shield(close_task)
        except BaseException:
            pass
        raise cancelled


class _RequestBodyTooLarge(Exception):
    pass


async def _bounded_request_stream(request: Request, maximum: int):
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > maximum:
            raise _RequestBodyTooLarge
        yield chunk


class _BoundedEvidenceParser(MultiPartParser):
    """Apply file byte limits while multipart callbacks receive parser chunks."""

    def __init__(self, *args, max_file_bytes: int, max_aggregate_bytes: int, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_file_bytes = max_file_bytes
        self.max_aggregate_bytes = max_aggregate_bytes
        self.current_file_bytes = 0
        self.aggregate_file_bytes = 0

    def on_part_begin(self) -> None:
        self.current_file_bytes = 0
        super().on_part_begin()

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        if self._current_part.file is not None:
            chunk_size = end - start
            if self.current_file_bytes + chunk_size > self.max_file_bytes:
                raise _RequestBodyTooLarge
            if self.aggregate_file_bytes + chunk_size > self.max_aggregate_bytes:
                raise _RequestBodyTooLarge
            self.current_file_bytes += chunk_size
            self.aggregate_file_bytes += chunk_size
        super().on_part_data(data, start, end)


async def _read_evidence_multipart(request: Request, settings):
    maximum_body = (
        settings.evidence_max_aggregate_size_bytes
        + 20_000
        + settings.evidence_multipart_overhead_bytes
    )
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > maximum_body:
                raise HTTPException(status_code=413, detail="Evidence request is too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Malformed multipart request") from None
    parser = _BoundedEvidenceParser(
        request.headers,
        _bounded_request_stream(request, maximum_body),
        max_files=settings.evidence_max_attachments,
        max_fields=1,
        max_part_size=20_000,
        max_file_bytes=settings.evidence_max_file_size_bytes,
        max_aggregate_bytes=settings.evidence_max_aggregate_size_bytes,
    )
    try:
        form = await parser.parse()
    except _RequestBodyTooLarge:
        raise HTTPException(status_code=413, detail="Evidence request is too large") from None
    except MultiPartException as exc:
        if "Too many files" in str(exc):
            raise HTTPException(status_code=413, detail="Too many evidence attachments") from None
        raise HTTPException(status_code=400, detail="Malformed multipart request") from None
    except (KeyError, ValueError):
        raise HTTPException(status_code=400, detail="Malformed multipart request") from None
    values = form.multi_items()
    explanations = [value for key, value in values if key == "explanation"]
    uploads = [value for key, value in values if key == "files"]
    if len(explanations) != 1 or not isinstance(explanations[0], str):
        await _close_form_cancellation_safe(form)
        raise HTTPException(status_code=422, detail="Exactly one explanation field is required")
    if len(values) != len(uploads) + 1 or any(
        not isinstance(upload, UploadFile) for upload in uploads
    ):
        await _close_form_cancellation_safe(form)
        raise HTTPException(status_code=422, detail="Unexpected multipart fields")
    explanation = explanations[0].strip()
    if not 1 <= len(explanation) <= 5000:
        await form.close()
        raise HTTPException(
            status_code=422,
            detail="Explanation must contain 1 to 5000 characters after trimming",
        )
    return form, explanation, uploads


def _membership_read(membership: Membership) -> MembershipRead:
    return MembershipRead(
        id=membership.id,
        project_id=membership.project_id,
        user_id=membership.user_id,
        role=membership.role,
        joined_at=membership.joined_at,
    )


@router.post("/auth/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(data: UserCreate, session: SessionDep, request: Request) -> User:
    try:
        from backend.app.account_security import schema_capability
        from backend.app.config import get_settings
        from backend.app.services import AccountSecurityUnavailableError

        if schema_capability(session) == "account_security_v2":
            if not admit_source_request(session, _account_security_source(request)):
                raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
            settings = get_settings()
            if settings.app_environment != "test":
                raise HTTPException(
                    status_code=503,
                    detail={"code": "account_security_unavailable"},
                )
        return register_user(session, str(data.email), hash_password(data.password))
    except DuplicateEmailError:
        raise HTTPException(
            status_code=409, detail="An account with this email already exists"
        ) from None
    except AccountSecurityUnavailableError:
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


def _account_security_source(request: Request) -> str:
    host = request.client.host if request.client is not None else None
    try:
        return ipaddress.ip_address(host).compressed if host else "unknown"
    except ValueError:
        return "unknown"


def _require_account_security_v2(session: DatabaseSession) -> None:
    from backend.app.account_security import require_v2

    try:
        require_v2(session)
    except AccountSecurityUnavailable:
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


def _require_account_security_v3(session: DatabaseSession) -> None:
    from backend.app.account_security import require_v3

    try:
        require_v3(session)
    except AccountSecurityUnavailable:
        raise HTTPException(
            status_code=503, detail={"code": "account_lifecycle_unavailable"}
        ) from None


def _lifecycle_reauthentication(
    session: DatabaseSession,
    request: Request,
    principal: AuthenticatedPrincipal,
    operation,
    *,
    current_password: str,
):
    _require_account_security_v3(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        reservation = reserve_redemption_attempt(session, _account_security_source(request))
        if reservation is None:
            raise HTTPException(status_code=429, detail={"code": "redemption_rate_limited"})
        try:
            result = operation(session, principal, current_password=current_password)
        except AccountSecurityRejected:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(
                status_code=401, detail={"code": "current_password_invalid"}
            ) from None
        except Exception:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=False)
            raise
        settle_redemption_attempt(session, reservation, failed=False)
        return result
    except (AccountSecurityUnavailable, RateLimitUnavailable):
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.patch("/auth/password", status_code=status.HTTP_204_NO_CONTENT)
def password_change(
    payload: PasswordChangeRequest,
    session: SessionDep,
    user: CurrentUser,
    request: Request,
) -> Response:
    def mutate(db, principal, *, current_password: str):
        change_password(
            db,
            principal,
            current_password=current_password,
            new_password=payload.new_password,
        )

    _lifecycle_reauthentication(
        session, request, user, mutate, current_password=payload.current_password
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/account/deactivation", status_code=status.HTTP_202_ACCEPTED, response_model=LifecycleReceipt
)
def account_deactivation(
    payload: LifecycleConfirmationRequest,
    session: SessionDep,
    user: CurrentUser,
    request: Request,
) -> LifecycleReceipt:
    if payload.confirmation is not True:
        raise HTTPException(status_code=422, detail={"code": "confirmation_required"})

    def mutate(db, principal, *, current_password: str):
        return deactivate_account(db, principal, current_password=current_password)

    try:
        operation_id = _lifecycle_reauthentication(
            session, request, user, mutate, current_password=payload.current_password
        )
    except LifecycleConflict as exc:
        code = str(exc)
        if code not in {"operator_governance_required", "account_responsibilities_unresolved"}:
            code = "account_lifecycle_conflict"
        raise HTTPException(status_code=409, detail={"code": code}) from None
    return LifecycleReceipt(operation_id=operation_id)


@router.post(
    "/account/anonymization", status_code=status.HTTP_202_ACCEPTED, response_model=LifecycleReceipt
)
def account_anonymization(
    payload: LifecycleConfirmationRequest,
    session: SessionDep,
    user: CurrentUser,
    request: Request,
) -> LifecycleReceipt:
    if payload.confirmation is not True:
        raise HTTPException(status_code=422, detail={"code": "confirmation_required"})

    def mutate(db, principal, *, current_password: str):
        return anonymize_account(db, principal, current_password=current_password)

    try:
        operation_id = _lifecycle_reauthentication(
            session, request, user, mutate, current_password=payload.current_password
        )
    except LifecycleConflict as exc:
        code = str(exc)
        if code not in {"operator_governance_required", "account_responsibilities_unresolved"}:
            code = "account_lifecycle_conflict"
        raise HTTPException(status_code=409, detail={"code": code}) from None
    return LifecycleReceipt(operation_id=operation_id)


@router.post("/auth/reactivation-requests", status_code=status.HTTP_202_ACCEPTED)
def reactivation_request(
    payload: ReactivationRequest, session: SessionDep, request: Request
) -> dict[str, bool]:
    started_at = time.monotonic()
    _require_account_security_v3(session)
    try:
        if admit_source_request(session, _account_security_source(request)):
            request_reactivation_token(session, str(payload.email))
        return {"accepted": True}
    except (RateLimitUnavailable, AccountSecurityUnavailable):
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    finally:
        _pad_public_account_security_response(started_at)


@router.post("/auth/reactivations", status_code=status.HTTP_204_NO_CONTENT)
def reactivation_redemption(
    payload: ReactivationRedemption, session: SessionDep, request: Request
) -> Response:
    _require_account_security_v3(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        reservation = reserve_redemption_attempt(session, _account_security_source(request))
        if reservation is None:
            raise HTTPException(status_code=429, detail={"code": "redemption_rate_limited"})
        try:
            redeem_reactivation(session, raw_token=payload.token, new_password=payload.new_password)
        except AccountSecurityRejected:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(status_code=400, detail={"code": "account_token_invalid"}) from None
        except Exception:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=False)
            raise
        settle_redemption_attempt(session, reservation, failed=False)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except (AccountSecurityUnavailable, RateLimitUnavailable):
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.post("/auth/recovery-requests", status_code=status.HTTP_202_ACCEPTED)
def recovery_request(
    data: EmailIdentifierRequest, session: SessionDep, request: Request
) -> dict[str, bool]:
    started_at = time.monotonic()
    _require_account_security_v2(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            return {"accepted": True}
        request_account_token(
            session, str(data.email), AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
        )
        return {"accepted": True}
    except RateLimitUnavailable:
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    except AccountSecurityUnavailable:
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    finally:
        _pad_public_account_security_response(started_at)


@router.post("/auth/email-claim-requests", status_code=status.HTTP_202_ACCEPTED)
def email_claim_request(
    data: EmailIdentifierRequest, session: SessionDep, request: Request
) -> dict[str, bool]:
    started_at = time.monotonic()
    _require_account_security_v2(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            return {"accepted": True}
        request_account_token(
            session, str(data.email), AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
        )
        return {"accepted": True}
    except RateLimitUnavailable:
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    except AccountSecurityUnavailable:
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    finally:
        _pad_public_account_security_response(started_at)


def _redeem_password_token(
    *,
    session: DatabaseSession,
    request: Request,
    payload: TokenPasswordRedemption,
    purpose: AccountRecoveryTokenPurpose,
) -> Response:
    _require_account_security_v2(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        reservation = reserve_redemption_attempt(session, _account_security_source(request))
        if reservation is None:
            raise HTTPException(status_code=429, detail={"code": "redemption_rate_limited"})
        try:
            redeem_recovery_or_claim(
                session, raw_token=payload.token, new_password=payload.new_password, purpose=purpose
            )
        except AccountSecurityRejected:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(status_code=400, detail={"code": "account_token_invalid"}) from None
        except Exception:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=False)
            raise
        settle_redemption_attempt(session, reservation, failed=False)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except RateLimitUnavailable:
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None
    except AccountSecurityUnavailable:
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.post("/auth/recovery-redemptions", status_code=status.HTTP_204_NO_CONTENT)
def recovery_redemption(
    payload: TokenPasswordRedemption, session: SessionDep, request: Request
) -> Response:
    return _redeem_password_token(
        session=session,
        request=request,
        payload=payload,
        purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
    )


@router.post("/auth/email-claims", status_code=status.HTTP_204_NO_CONTENT)
def email_claim(
    payload: TokenPasswordRedemption, session: SessionDep, request: Request
) -> Response:
    return _redeem_password_token(
        session=session,
        request=request,
        payload=payload,
        purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
    )


@router.post("/auth/emergency-restoration-redemptions", status_code=status.HTTP_204_NO_CONTENT)
def emergency_restoration_redemption(
    payload: TokenPasswordRedemption,
    session: SessionDep,
    request: Request,
    executor: Annotated[RestorationRedemption | None, Depends(get_restoration_redemption)],
) -> Response:
    """Redeem a held-account restoration challenge with a fresh user password."""
    if executor is None and get_settings().app_environment != "test":
        raise HTTPException(status_code=503, detail={"code": "account_security_unavailable"})
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        reservation = reserve_redemption_attempt(session, _account_security_source(request))
        if reservation is None:
            raise HTTPException(status_code=429, detail={"code": "redemption_rate_limited"})
        # Password hashing is deliberately completed before the governance and
        # account locks acquired by the restoration service.
        password_hash_snapshot = hash_password(payload.new_password)
        try:
            if executor is None:
                redeem_emergency_restoration(
                    session, raw_token=payload.token, new_password_hash=password_hash_snapshot
                )
            else:
                executor.redeem(raw_token=payload.token, new_password_hash=password_hash_snapshot)
        except EmergencySecurityError:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(status_code=400, detail={"code": "account_token_invalid"}) from None
        except Exception:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=False)
            raise
        settle_redemption_attempt(session, reservation, failed=False)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except RateLimitUnavailable:
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.post("/auth/email-change-requests", status_code=status.HTTP_202_ACCEPTED)
def email_change_request(
    payload: EmailChangeRequest, session: SessionDep, user: CurrentUser, request: Request
) -> dict[str, bool]:
    _require_account_security_v2(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        request_email_change(
            session,
            user,
            new_email=str(payload.new_email),
            current_password=payload.current_password,
        )
        return {"accepted": True}
    except AccountAddressConflict:
        raise HTTPException(status_code=409, detail={"code": "email_unavailable"}) from None
    except AccountSecurityRejected:
        raise HTTPException(
            status_code=401, detail={"code": "account_authorization_invalid"}
        ) from None
    except (AccountSecurityUnavailable, RateLimitUnavailable):
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.post("/auth/email-change-confirmations", status_code=status.HTTP_204_NO_CONTENT)
def email_change_confirmation(
    payload: EmailChangeConfirmation, session: SessionDep, user: CurrentUser, request: Request
) -> Response:
    _require_account_security_v2(session)
    try:
        if not admit_source_request(session, _account_security_source(request)):
            raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        reservation = reserve_redemption_attempt(session, _account_security_source(request))
        if reservation is None:
            raise HTTPException(status_code=429, detail={"code": "redemption_rate_limited"})
        try:
            confirm_email_change(
                session, user, raw_token=payload.token, new_email=str(payload.new_email)
            )
        except AccountAddressConflict:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(status_code=409, detail={"code": "email_unavailable"}) from None
        except AccountSecurityRejected:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=True)
            raise HTTPException(status_code=400, detail={"code": "account_token_invalid"}) from None
        except Exception:
            session.rollback()
            settle_redemption_attempt(session, reservation, failed=False)
            raise
        settle_redemption_attempt(session, reservation, failed=False)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except (AccountSecurityUnavailable, RateLimitUnavailable):
        session.rollback()
        raise HTTPException(
            status_code=503, detail={"code": "account_security_unavailable"}
        ) from None


@router.post("/auth/login", response_model=TokenResponse)
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()], session: SessionDep
) -> TokenResponse:
    from backend.app.demonstration import demonstration_account_allowed, is_demonstration

    if is_demonstration():
        # A fixed global budget protects the small host without trusting client IP headers.
        try:
            if not admit_source_request(session, "demonstration-login"):
                raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
        except RateLimitUnavailable:
            raise HTTPException(
                status_code=503, detail="Sign-in is temporarily unavailable"
            ) from None
        if not demonstration_account_allowed(form.username):
            raise HTTPException(status_code=401, detail="Email or password is incorrect")
    snapshot = session.exec(
        select(User.id, User.password_hash, User.auth_version).where(
            User.email == form.username.lower()
        )
    ).first()
    session.rollback()
    if snapshot is None:
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    user_id, password_hash_snapshot, auth_version_snapshot = snapshot
    if not verify_password(form.password, password_hash_snapshot):
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    try:
        user = require_account_eligible(session, user_id)
        if (
            user.password_hash != password_hash_snapshot
            or user.auth_version != auth_version_snapshot
        ):
            session.rollback()
            raise HTTPException(status_code=401, detail="Email or password is incorrect")
        token = create_access_token(user.id, user.auth_version)
        session.commit()
    except Exception as exc:
        from backend.app.authorization import AccountAuthorizationFailure

        session.rollback()
        if isinstance(exc, AccountAuthorizationFailure):
            raise HTTPException(status_code=401, detail="Email or password is incorrect") from None
        raise
    return TokenResponse(access_token=token)


@router.post("/auth/portfolio-session", response_model=TokenResponse, include_in_schema=False)
def portfolio_session(response: Response, session: SessionDep) -> TokenResponse:
    from backend.app.authorization import AccountAuthorizationFailure
    from backend.app.demonstration import PORTFOLIO_GUEST_EMAIL

    settings = get_settings()
    guest = settings.portfolio_guest_id
    if settings.app_environment != "demonstration" or guest is None:
        raise HTTPException(404, "Portfolio session unavailable")
    try:
        if not admit_source_request(session, "portfolio-session"):
            raise HTTPException(429, "The demo is busy. Please try again later.")
        user = require_account_eligible(session, guest)
        if user.email != PORTFOLIO_GUEST_EMAIL:
            raise AccountAuthorizationFailure(authentication=True)
        token = create_access_token(user.id, user.auth_version, portfolio=True)
    except (RateLimitUnavailable, AccountAuthorizationFailure):
        raise HTTPException(503, "Portfolio session unavailable") from None
    finally:
        session.rollback()
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=token)


@router.get("/auth/me", response_model=UserRead)
def me(user: CurrentUser, session: SessionDep) -> UserRead:
    authorized = require_account_eligible(session, user.user_id, principal=user)
    response = UserRead.model_validate(authorized)
    session.rollback()
    return response


@router.post("/organizations", response_model=OrganizationRead, status_code=status.HTTP_201_CREATED)
def organization_create(
    data: OrganizationCreate, user: CurrentUser, session: SessionDep
) -> OrganizationRead:
    organization = create_organization(session, user, data.organization_type, data.name)
    return OrganizationRead.model_validate(organization).model_copy(
        update={"current_role": "owner"}
    )


@router.get("/organizations", response_model=list[OrganizationRead])
def organization_list(user: CurrentUser, session: SessionDep) -> list[OrganizationRead]:
    return [
        OrganizationRead.model_validate(org).model_copy(update={"current_role": role})
        for org, role in list_organizations(session, user)
    ]


@router.get("/organizations/{organization_id}", response_model=OrganizationRead)
def organization_detail(
    organization_id: UUID, user: CurrentUser, session: SessionDep
) -> OrganizationRead:
    org, role = get_organization(session, organization_id, user)
    return OrganizationRead.model_validate(org).model_copy(update={"current_role": role})


@router.patch("/organizations/{organization_id}", response_model=OrganizationRead)
def organization_update(
    organization_id: UUID, data: OrganizationUpdate, user: CurrentUser, session: SessionDep
) -> OrganizationRead:
    org = update_organization(session, organization_id, user, name=data.name)
    return OrganizationRead.model_validate(org).model_copy(update={"current_role": None})


@router.post("/organizations/{organization_id}/lifecycle", response_model=OrganizationRead)
def organization_lifecycle(
    organization_id: UUID,
    data: OrganizationLifecycleRequest,
    user: CurrentUser,
    session: SessionDep,
) -> OrganizationRead:
    org = update_organization(session, organization_id, user, lifecycle=data.state.value)
    return OrganizationRead.model_validate(org).model_copy(update={"current_role": None})


@router.post("/organizations/{organization_id}/restore", response_model=OrganizationLifecycleResult)
def organization_restore(
    organization_id: UUID, data: OrganizationLifecycleAction, user: CurrentUser, session: SessionDep
) -> OrganizationLifecycleResult:
    org, event_id = transition_organization(
        session, organization_id, user, lifecycle="active", reason_code=data.reason_code
    )
    return OrganizationLifecycleResult(state=org.state, event_id=event_id)


@router.post("/organizations/{organization_id}/archive", response_model=OrganizationLifecycleResult)
def organization_archive(
    organization_id: UUID, data: OrganizationLifecycleAction, user: CurrentUser, session: SessionDep
) -> OrganizationLifecycleResult:
    org, event_id = transition_organization(
        session, organization_id, user, lifecycle="archived", reason_code=data.reason_code
    )
    return OrganizationLifecycleResult(state=org.state, event_id=event_id)


@router.get("/organizations/{organization_id}/members", response_model=list[OrganizationMemberRead])
def organization_members(
    organization_id: UUID, user: CurrentUser, session: SessionDep
) -> list[OrganizationMemberRead]:
    return [
        OrganizationMemberRead.model_validate(item)
        for item in list_organization_members(session, organization_id, user)
    ]


@router.get(
    "/organizations/{organization_id}/members/history", response_model=list[OrganizationMemberRead]
)
def organization_member_history(
    organization_id: UUID, user: CurrentUser, session: SessionDep
) -> list[OrganizationMemberRead]:
    return [
        OrganizationMemberRead.model_validate(item)
        for item in list_organization_members(session, organization_id, user, history=True)
    ]


@router.patch(
    "/organizations/{organization_id}/members/{target_user_id}/role",
    response_model=OrganizationMemberRead,
)
def organization_member_role(
    organization_id: UUID,
    target_user_id: UUID,
    data: OrganizationRoleChange,
    user: CurrentUser,
    session: SessionDep,
) -> OrganizationMemberRead:
    result = change_organization_member(
        session, organization_id, target_user_id, user, "role", data.role
    )
    return OrganizationMemberRead.model_validate(result)


@router.post(
    "/organizations/{organization_id}/members/{target_user_id}/suspend",
    response_model=OrganizationMemberRead,
)
def organization_member_suspend(
    organization_id: UUID, target_user_id: UUID, user: CurrentUser, session: SessionDep
) -> OrganizationMemberRead:
    return OrganizationMemberRead.model_validate(
        change_organization_member(session, organization_id, target_user_id, user, "suspend")
    )


@router.post(
    "/organizations/{organization_id}/members/{target_user_id}/restore",
    response_model=OrganizationMemberRead,
)
def organization_member_restore(
    organization_id: UUID, target_user_id: UUID, user: CurrentUser, session: SessionDep
) -> OrganizationMemberRead:
    return OrganizationMemberRead.model_validate(
        change_organization_member(session, organization_id, target_user_id, user, "restore")
    )


@router.post(
    "/organizations/{organization_id}/members/{target_user_id}/offboard",
    response_model=OrganizationMemberRead,
)
def organization_member_offboard(
    organization_id: UUID, target_user_id: UUID, user: CurrentUser, session: SessionDep
) -> OrganizationMemberRead:
    return OrganizationMemberRead.model_validate(
        change_organization_member(session, organization_id, target_user_id, user, "offboard")
    )


@router.post(
    "/organizations/{organization_id}/ownership-transfer",
    response_model=list[OrganizationMemberRead],
)
def organization_owner_transfer(
    organization_id: UUID, data: OwnershipTransferRequest, user: CurrentUser, session: SessionDep
) -> list[OrganizationMemberRead]:
    return [
        OrganizationMemberRead.model_validate(item)
        for item in transfer_owner(session, organization_id, data.target_user_id, user)
    ]


@router.get("/organizations/{organization_id}/departments", response_model=list[DepartmentRead])
def organization_departments(
    organization_id: UUID, user: CurrentUser, session: SessionDep
) -> list[DepartmentRead]:
    return [
        DepartmentRead.model_validate(item)
        for item in list_departments(session, organization_id, user)
    ]


@router.post(
    "/organizations/{organization_id}/departments",
    response_model=DepartmentRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_department_create(
    organization_id: UUID, data: DepartmentCreate, user: CurrentUser, session: SessionDep
) -> DepartmentRead:
    return DepartmentRead.model_validate(
        create_department(session, organization_id, user, data.name)
    )


@router.patch(
    "/organizations/{organization_id}/departments/{department_id}",
    response_model=DepartmentRead,
)
def organization_department_update(
    organization_id: UUID,
    department_id: UUID,
    data: DepartmentUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> DepartmentRead:
    return DepartmentRead.model_validate(
        update_division(
            session,
            organization_id,
            department_id,
            user,
            kind="department",
            name=data.name,
        )
    )


@router.post(
    "/organizations/{organization_id}/departments/{department_id}/archive",
    status_code=status.HTTP_204_NO_CONTENT,
)
def organization_department_archive(
    organization_id: UUID, department_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    archive_division(session, organization_id, department_id, user, kind="department")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put(
    "/organizations/{organization_id}/departments/{department_id}/members/{target_user_id}",
    response_model=OrganizationMemberRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_department_member_add(
    organization_id: UUID,
    department_id: UUID,
    target_user_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> OrganizationMemberRead:
    result = change_division_membership(
        session, organization_id, department_id, target_user_id, user, kind="department", add=True
    )
    return OrganizationMemberRead.model_validate(result)


@router.delete(
    "/organizations/{organization_id}/departments/{department_id}/members/{target_user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def organization_department_member_remove(
    organization_id: UUID,
    department_id: UUID,
    target_user_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> Response:
    change_division_membership(
        session, organization_id, department_id, target_user_id, user, kind="department", add=False
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/organizations/{organization_id}/departments/{department_id}/members",
    response_model=list[OrganizationMemberRead],
)
def organization_department_members(
    organization_id: UUID,
    department_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> list[OrganizationMemberRead]:
    return [
        OrganizationMemberRead.model_validate(item)
        for item in list_division_members(
            session, organization_id, department_id, user, kind="department"
        )
    ]


@router.get("/organizations/{organization_id}/teams", response_model=list[TeamRead])
def organization_teams(
    organization_id: UUID, user: CurrentUser, session: SessionDep
) -> list[TeamRead]:
    return [TeamRead.model_validate(item) for item in list_teams(session, organization_id, user)]


@router.post(
    "/organizations/{organization_id}/teams",
    response_model=TeamRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_team_create(
    organization_id: UUID, data: TeamCreate, user: CurrentUser, session: SessionDep
) -> TeamRead:
    return TeamRead.model_validate(
        create_team(session, organization_id, user, data.name, data.department_id)
    )


@router.patch("/organizations/{organization_id}/teams/{team_id}", response_model=TeamRead)
def organization_team_update(
    organization_id: UUID,
    team_id: UUID,
    data: TeamUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> TeamRead:
    return TeamRead.model_validate(
        update_division(
            session,
            organization_id,
            team_id,
            user,
            kind="team",
            name=data.name,
            department_id=data.department_id,
            department_set="department_id" in data.model_fields_set,
        )
    )


@router.post(
    "/organizations/{organization_id}/teams/{team_id}/archive",
    status_code=status.HTTP_204_NO_CONTENT,
)
def organization_team_archive(
    organization_id: UUID, team_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    archive_division(session, organization_id, team_id, user, kind="team")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put(
    "/organizations/{organization_id}/teams/{team_id}/members/{target_user_id}",
    response_model=OrganizationMemberRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_team_member_add(
    organization_id: UUID,
    team_id: UUID,
    target_user_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> OrganizationMemberRead:
    result = change_division_membership(
        session, organization_id, team_id, target_user_id, user, kind="team", add=True
    )
    return OrganizationMemberRead.model_validate(result)


@router.delete(
    "/organizations/{organization_id}/teams/{team_id}/members/{target_user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def organization_team_member_remove(
    organization_id: UUID,
    team_id: UUID,
    target_user_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> Response:
    change_division_membership(
        session, organization_id, team_id, target_user_id, user, kind="team", add=False
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/organizations/{organization_id}/teams/{team_id}/members",
    response_model=list[OrganizationMemberRead],
)
def organization_team_members(
    organization_id: UUID,
    team_id: UUID,
    user: CurrentUser,
    session: SessionDep,
) -> list[OrganizationMemberRead]:
    return [
        OrganizationMemberRead.model_validate(item)
        for item in list_division_members(session, organization_id, team_id, user, kind="team")
    ]


@router.post(
    "/organizations/{organization_id}/invitations",
    response_model=OrganizationInvitationRead,
    status_code=status.HTTP_202_ACCEPTED,
)
def organization_invitation_create(
    organization_id: UUID,
    data: OrganizationInvitationCreate,
    user: CurrentUser,
    session: SessionDep,
    request: Request,
) -> OrganizationInvitationRead:
    source = request.client.host if request.client is not None else "unknown"
    adapter = getattr(request.app.state, "organization_invitation_adapter", None)
    row = create_invitation(session, organization_id, user, str(data.email), source, adapter)
    return OrganizationInvitationRead.model_validate(row)


@router.post(
    "/organizations/invitations/accept",
    response_model=OrganizationMemberRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_invitation_accept(
    data: OrganizationInvitationAccept,
    user: CurrentUser,
    session: SessionDep,
    request: Request,
) -> OrganizationMemberRead:
    source = request.client.host if request.client is not None else "unknown"
    if not admit_source_request(session, source):
        raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
    return OrganizationMemberRead.model_validate(accept_invitation(session, data.token, user))


@router.post(
    "/organizations/invitations/claim",
    response_model=OrganizationMemberRead,
    status_code=status.HTTP_201_CREATED,
)
def organization_invitation_claim(
    data: OrganizationInvitationClaim, session: SessionDep, request: Request
) -> OrganizationMemberRead:
    source = request.client.host if request.client is not None else "unknown"
    if not admit_source_request(session, source):
        raise HTTPException(status_code=429, detail={"code": "request_rate_limited"})
    return OrganizationMemberRead.model_validate(
        claim_invitation(session, data.token, str(data.email), data.new_password)
    )


@router.post(
    "/organizations/{organization_id}/invitations/{invitation_id}/cancel",
    response_model=OrganizationInvitationRead,
)
def organization_invitation_cancel(
    organization_id: UUID, invitation_id: UUID, user: CurrentUser, session: SessionDep
) -> OrganizationInvitationRead:
    return OrganizationInvitationRead.model_validate(
        cancel_invitation(session, organization_id, invitation_id, user)
    )


def _project_read_values(
    session: DatabaseSession, project, *, tenant_supported: bool | None = None
) -> dict[str, object]:
    values = project.model_dump(exclude={"department_id", "team_id", "project_type"})
    values["project_type"] = ProjectType(project.project_type)
    if tenant_supported is None:
        tenant_supported = organization_projects_supported(session)
    if tenant_supported:
        values["department_id"] = project.department_id
        values["team_id"] = project.team_id
    else:
        values["department_id"] = None
        values["team_id"] = None
    return values


@router.post("/projects", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(data: ProjectCreate, user: CurrentUser, session: SessionDep) -> ProjectRead:
    project, membership = create_project_with_leader(session, user, data)
    return ProjectRead(
        **_project_read_values(session, project), current_membership_id=membership.id
    )


@router.get("/projects", response_model=list[ProjectRead])
def get_projects(user: CurrentUser, session: SessionDep) -> list[ProjectRead]:
    projects = list_projects_for_user(session, user.id)
    membership_ids = session.info.get("authorized_project_memberships", {})
    tenant_supported = organization_projects_supported(session) if projects else False
    return [
        ProjectRead(
            **_project_read_values(session, project, tenant_supported=tenant_supported),
            current_membership_id=membership_ids[project.id],
        )
        for project in projects
    ]


@router.get("/projects/{project_id}", response_model=ProjectRead)
def get_project_detail(project_id: UUID, user: CurrentUser, session: SessionDep) -> ProjectRead:
    project, membership = get_project_for_member(session, project_id, user.id)
    return ProjectRead(
        **_project_read_values(session, project), current_membership_id=membership.id
    )


@router.patch("/projects/{project_id}", response_model=ProjectRead)
def update_project_detail(
    project_id: UUID, data: ProjectUpdate, user: CurrentUser, session: SessionDep
) -> ProjectRead:
    project, leader_membership_id = update_project(session, user.id, project_id, data)
    return ProjectRead(
        **_project_read_values(session, project), current_membership_id=leader_membership_id
    )


@router.post("/projects/{project_id}/archive", response_model=ProjectRead)
def archive_project_route(project_id: UUID, user: CurrentUser, session: SessionDep) -> ProjectRead:
    project = archive_project(session, user.id, project_id)
    membership = session.exec(
        select(Membership).where(
            Membership.project_id == project_id,
            Membership.user_id == user.id,
            Membership.left_at.is_(None),
        )
    ).first()
    return ProjectRead(
        **_project_read_values(session, project), current_membership_id=membership.id
    )


@router.get("/projects/{project_id}/members", response_model=list[ProjectMemberRead])
def get_project_members(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[ProjectMemberRead]:
    rows = list_active_project_members(session, project_id, user.id)
    return [
        ProjectMemberRead(
            membership_id=membership.id,
            project_id=membership.project_id,
            user_id=membership.user_id,
            email=member.email,
            role=membership.role,
            joined_at=membership.joined_at,
        )
        for membership, member in rows
    ]


@router.get(
    "/projects/{project_id}/memberships/history", response_model=list[MembershipHistoryRead]
)
def get_project_membership_history(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[MembershipHistoryRead]:
    return [
        MembershipHistoryRead(
            membership_id=membership.id,
            project_id=membership.project_id,
            user_id=membership.user_id,
            role=membership.role,
            joined_at=membership.joined_at,
            left_at=membership.left_at,
        )
        for membership in list_membership_history(session, project_id, user.id)
    ]


@router.post(
    "/projects/{project_id}/memberships",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
)
def add_project_member_route(
    project_id: UUID, data: MembershipCreate, user: CurrentUser, session: SessionDep
) -> MembershipRead:
    membership = add_project_member(
        session, user.id, project_id, data.user_id, data.role, notify=True
    )
    return _membership_read(membership)


@router.patch("/projects/{project_id}/members/{user_id}/role", response_model=MembershipRead)
def change_project_member_role(
    project_id: UUID,
    user_id: UUID,
    data: MembershipRoleUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> MembershipRead:
    membership = change_member_role(session, user.id, project_id, user_id, data.role, notify=True)
    return _membership_read(membership)


@router.delete("/projects/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_project_member_route(
    project_id: UUID, user_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    remove_project_member(session, user.id, project_id, user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/projects/{project_id}/leadership-transfer", response_model=LeadershipTransferRead)
def transfer_project_leadership_route(
    project_id: UUID,
    data: LeadershipTransferRequest,
    user: CurrentUser,
    session: SessionDep,
) -> LeadershipTransferRead:
    current_leader, outgoing_leader = transfer_project_leadership(
        session, user.id, project_id, data.successor_user_id, notify=True
    )
    return LeadershipTransferRead(
        current_leader=_membership_read(current_leader),
        outgoing_leader=_membership_read(outgoing_leader),
    )


def _successor_read(row):
    if row is None:
        return None
    return EmergencySuccessorDesignationRead(
        id=row.id,
        project_id=row.project_id,
        designating_leader_user_id=row.designating_leader_user_id,
        designating_leader_membership_id=row.designating_leader_membership_id,
        nominee_user_id=row.nominee_user_id,
        nominee_membership_id=row.nominee_membership_id,
        nominee_membership_epoch=row.nominee_membership_epoch,
        state=row.state,
        created_at=row.created_at,
        expires_at=row.expires_at,
        accepted_at=row.accepted_at,
        resolved_at=row.resolved_at,
    )


@router.get(
    "/projects/{project_id}/emergency-successor",
    response_model=EmergencySuccessorDesignationRead | None,
)
def get_project_successor_route(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> EmergencySuccessorDesignationRead | None:
    return _successor_read(
        get_project_successor_designation(session, project_id=project_id, actor_user_id=user.id)
    )


@router.put(
    "/projects/{project_id}/emergency-successor",
    response_model=EmergencySuccessorDesignationRead,
    status_code=status.HTTP_201_CREATED,
)
def designate_project_successor_route(
    project_id: UUID,
    data: EmergencySuccessorDesignationRequest,
    user: CurrentUser,
    session: SessionDep,
) -> EmergencySuccessorDesignationRead:
    return _successor_read(
        designate_project_successor(
            session,
            project_id=project_id,
            actor_user_id=user.id,
            nominee_user_id=data.successor_user_id,
        )
    )


@router.delete("/projects/{project_id}/emergency-successor", status_code=status.HTTP_204_NO_CONTENT)
def remove_project_successor_route(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    row = get_project_successor_designation(session, project_id=project_id, actor_user_id=user.id)
    if row is None:
        raise HTTPException(status_code=404, detail="Successor designation not found")
    remove_project_successor(
        session,
        project_id=project_id,
        actor_user_id=user.id,
        designation_id=row.id,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/projects/{project_id}/emergency-successor/{designation_id}/accept",
    response_model=EmergencySuccessorDesignationRead,
)
def accept_project_successor_route(
    project_id: UUID, designation_id: UUID, user: CurrentUser, session: SessionDep
) -> EmergencySuccessorDesignationRead:
    return _successor_read(
        accept_project_successor(
            session,
            project_id=project_id,
            actor_user_id=user.id,
            designation_id=designation_id,
        )
    )


@router.post(
    "/projects/{project_id}/emergency-successor/{designation_id}/decline",
    response_model=EmergencySuccessorDesignationRead,
)
def decline_project_successor_route(
    project_id: UUID, designation_id: UUID, user: CurrentUser, session: SessionDep
) -> EmergencySuccessorDesignationRead:
    return _successor_read(
        decline_project_successor(
            session,
            project_id=project_id,
            actor_user_id=user.id,
            designation_id=designation_id,
        )
    )


@router.post(
    "/projects/{project_id}/emergency-successor/{designation_id}/withdraw",
    response_model=EmergencySuccessorDesignationRead,
)
def withdraw_project_successor_route(
    project_id: UUID, designation_id: UUID, user: CurrentUser, session: SessionDep
) -> EmergencySuccessorDesignationRead:
    return _successor_read(
        withdraw_project_successor_consent(
            session,
            project_id=project_id,
            actor_user_id=user.id,
            designation_id=designation_id,
        )
    )


@router.post(
    "/projects/{project_id}/milestones",
    response_model=MilestoneRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_milestone(
    project_id: UUID, data: MilestoneCreate, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return create_milestone(session, user.id, project_id, data)


@router.get("/projects/{project_id}/milestones", response_model=list[MilestoneRead])
def get_project_milestones(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[MilestoneRead]:
    return list_project_milestones(session, project_id, user.id)


@router.get("/projects/{project_id}/milestones/{milestone_id}", response_model=MilestoneRead)
def get_project_milestone_route(
    project_id: UUID, milestone_id: UUID, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return get_project_milestone(session, project_id, user.id, milestone_id)


@router.patch("/projects/{project_id}/milestones/{milestone_id}", response_model=MilestoneRead)
def update_project_milestone(
    project_id: UUID,
    milestone_id: UUID,
    data: MilestoneUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> MilestoneRead:
    return update_milestone(session, user.id, project_id, milestone_id, data)


@router.post(
    "/projects/{project_id}/milestones/{milestone_id}/archive",
    response_model=MilestoneRead,
)
def archive_project_milestone(
    project_id: UUID, milestone_id: UUID, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return archive_milestone(session, user.id, project_id, milestone_id)


@router.post(
    "/projects/{project_id}/tasks",
    response_model=TaskRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_task(
    project_id: UUID, data: TaskCreate, user: CurrentUser, session: SessionDep
) -> TaskRead:
    return create_task(session, user.id, project_id, data)


@router.get("/projects/{project_id}/tasks", response_model=TaskPage)
def get_project_tasks(
    project_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    task_status: Annotated[TaskStatus | None, Query(alias="status")] = None,
    assignee_user_id: UUID | None = None,
    milestone_id: UUID | None = None,
    priority: TaskPriority | None = None,
    due_before: date | None = None,
    due_after: date | None = None,
    sort_by: TaskSortField = "created_at",
    sort_order: SortOrder = "desc",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TaskPage:
    if due_after is not None and due_before is not None and due_after > due_before:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="due_after must be on or before due_before",
        )
    tasks, total = list_project_tasks(
        session,
        project_id,
        user.id,
        task_status=task_status,
        assignee_user_id=assignee_user_id,
        milestone_id=milestone_id,
        priority=priority,
        due_before=due_before,
        due_after=due_after,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )
    return TaskPage(items=tasks, total=total, limit=limit, offset=offset)


@router.get("/projects/{project_id}/tasks/{task_id}", response_model=TaskRead)
def get_project_task_route(
    project_id: UUID, task_id: UUID, user: CurrentUser, session: SessionDep
) -> TaskRead:
    return get_project_task(session, project_id, user.id, task_id)


@router.patch("/projects/{project_id}/tasks/{task_id}", response_model=TaskRead)
def update_project_task(
    project_id: UUID,
    task_id: UUID,
    data: TaskUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> TaskRead:
    return update_task(session, user.id, project_id, task_id, data)


@router.get(
    "/projects/{project_id}/tasks/{task_id}/activity",
    response_model=TaskActivityPage,
)
def get_project_task_activity(
    project_id: UUID,
    task_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TaskActivityPage:
    activities, total = list_task_activity(
        session, project_id, user.id, task_id, limit=limit, offset=offset
    )
    return TaskActivityPage(items=activities, total=total, limit=limit, offset=offset)


@router.post(
    "/projects/{project_id}/tasks/{task_id}/submissions",
    response_model=EvidenceSubmissionRead,
    status_code=status.HTTP_201_CREATED,
)
async def submit_task_evidence(
    project_id: UUID,
    task_id: UUID,
    request: Request,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
) -> EvidenceSubmissionRead:
    settings = get_settings()
    actor_id = user.id
    try:
        _, cancelled = await _run_threadpool_cancellation_safe(
            authorize_evidence_submission, session, actor_id, project_id, task_id
        )
        if cancelled:
            raise asyncio.CancelledError
    finally:
        # Release the short read transaction before receiving or scanning bytes.
        _, cancelled = await _run_threadpool_cancellation_safe(session.rollback)
        if cancelled:
            raise asyncio.CancelledError

    try:
        try:
            identity, cancelled = await _run_threadpool_cancellation_safe(
                get_database_storage_identity, session
            )
            if cancelled:
                raise asyncio.CancelledError
        finally:
            # Pairing lookup is short-lived; do not retain a pooled connection
            # while multipart reception or malware scanning runs.
            _, cancelled = await _run_threadpool_cancellation_safe(session.rollback)
            if cancelled:
                raise asyncio.CancelledError
        storage, cancelled = await _run_threadpool_cancellation_safe(
            get_private_evidence_storage, settings.evidence_storage_root, identity
        )
        if cancelled:
            raise asyncio.CancelledError
    except EvidenceDatabaseTimeout:
        raise HTTPException(
            status_code=503,
            detail="Evidence service is temporarily busy; retry the request",
        ) from None
    except (ScannerUnavailable, EvidenceStorageError, RuntimeError):
        raise HTTPException(status_code=503, detail="Evidence submission is unavailable") from None

    form = None
    staged = []
    submission_committed = False

    def clean_staged_files() -> None:
        for item in staged:
            try:
                if scanner_path_is_quarantined(storage._staging_path(item.storage_key)):
                    storage.retain_quarantined_stage(item)
                else:
                    storage.discard(item)
            except EvidenceStorageError:
                pass

    try:
        form, explanation, uploads = await _read_evidence_multipart(request, settings)
        scanner = None
        if uploads:
            scanner = scanner_for_environment(
                settings.app_environment,
                getattr(request.app.state, "evidence_scanner", None),
                mode=settings.evidence_scanner_mode,
            )
        aggregate_size = 0
        for upload in uploads:
            if upload.filename is None:
                raise EvidenceValidationError("Each attachment must include a filename")
            item, cancelled = await _run_threadpool_cancellation_safe(
                storage.stage_upload,
                upload.file,
                upload.filename,
                upload.content_type,
                max_bytes=settings.evidence_max_file_size_bytes,
            )
            staged.append(item)
            if cancelled:
                raise asyncio.CancelledError
            aggregate_size += item.byte_size
            if aggregate_size > settings.evidence_max_aggregate_size_bytes:
                raise EvidenceTooLarge("Evidence attachments exceed the aggregate size limit")
            assert scanner is not None
            item.scan_status, cancelled = await _run_threadpool_cancellation_safe(
                scan_with_deadline,
                scanner,
                storage._staging_path(item.storage_key),
                settings.evidence_scanner_timeout_seconds,
            )
            if cancelled:
                raise asyncio.CancelledError
            if not isinstance(item.scan_status, EvidenceScanStatus):
                raise ScannerUnavailable("Evidence scanner returned an invalid result")
            if (
                settings.app_environment == "production"
                and item.scan_status != EvidenceScanStatus.CLEAN
            ):
                raise ScannerUnavailable("Evidence scanner did not approve the attachment")
        await _close_form_cancellation_safe(form)
        form = None
        response, cancelled = await _run_threadpool_cancellation_safe(
            create_evidence_submission,
            session,
            actor_id,
            project_id,
            task_id,
            explanation,
            staged,
            storage,
        )
        if cancelled:
            # The worker returned only after commit and object finalization.
            # Preserve the committed evidence even though the client went away.
            submission_committed = True
            raise asyncio.CancelledError
        return response
    except EvidenceTooLarge:
        clean_staged_files()
        raise HTTPException(
            status_code=413, detail="Evidence upload exceeds configured limits"
        ) from None
    except EvidenceUnsupportedType:
        clean_staged_files()
        raise HTTPException(status_code=415, detail="Evidence file type is not supported") from None
    except EvidenceValidationError:
        clean_staged_files()
        raise HTTPException(status_code=422, detail="Evidence attachment is invalid") from None
    except (EvidenceStorageError, ScannerUnavailable):
        clean_staged_files()
        raise HTTPException(status_code=503, detail="Evidence submission is unavailable") from None
    except (HTTPException, ServiceError):
        clean_staged_files()
        raise
    except Exception:
        clean_staged_files()
        raise HTTPException(status_code=503, detail="Evidence submission is unavailable") from None
    except BaseException:
        # Cancellation is distinct from ordinary request failure. Worker calls
        # above wait for their thread to stop using staged paths before cleanup.
        if not submission_committed:
            with anyio.CancelScope(shield=True):
                clean_staged_files()
        raise
    finally:
        if form is not None:
            await _close_form_cancellation_safe(form)


@router.get(
    "/projects/{project_id}/tasks/{task_id}/submissions",
    response_model=EvidenceSubmissionPage,
)
def get_task_evidence_submissions(
    project_id: UUID,
    task_id: UUID,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EvidenceSubmissionPage:
    try:
        return list_evidence_submissions(
            session,
            project_id,
            task_id,
            user.id,
            limit=limit,
            offset=offset,
        )
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise


@router.get(
    "/projects/{project_id}/submissions/{submission_id}",
    response_model=EvidenceSubmissionRead,
)
def get_evidence_submission_route(
    project_id: UUID,
    submission_id: UUID,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
) -> EvidenceSubmissionRead:
    try:
        return get_evidence_submission(session, project_id, user.id, submission_id)
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise


@router.post(
    "/projects/{project_id}/submissions/{submission_id}/reviews",
    response_model=EvidenceReviewCreatedRead,
    status_code=status.HTTP_201_CREATED,
)
def create_evidence_review_route(
    project_id: UUID,
    submission_id: UUID,
    data: EvidenceReviewCreate,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
) -> EvidenceReviewCreatedRead:
    try:
        review = create_evidence_review(session, user.id, project_id, submission_id, data)
        # The service returns a materialized schema snapshot after commit. Derive
        # the response projection from that snapshot without another query.
        return EvidenceReviewCreatedRead(**review.model_dump(), review_status=review.decision)
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise


@router.get(
    "/projects/{project_id}/submissions/{submission_id}/reviews",
    response_model=EvidenceReviewHistoryRead,
)
def get_evidence_review_history_route(
    project_id: UUID,
    submission_id: UUID,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
) -> EvidenceReviewHistoryRead:
    try:
        return get_evidence_review_history(session, project_id, user.id, submission_id)
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise


@router.get(
    "/projects/{project_id}/review-queue",
    response_model=EvidenceReviewQueuePage,
)
def get_project_review_queue(
    project_id: UUID,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
    task_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EvidenceReviewQueuePage:
    try:
        return list_pending_evidence_reviews(
            session,
            project_id,
            user.id,
            task_id=task_id,
            limit=limit,
            offset=offset,
        )
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise


@router.get("/projects/{project_id}/submissions/{submission_id}/files/{file_id}/download")
def download_evidence_file(
    project_id: UUID,
    submission_id: UUID,
    file_id: UUID,
    user: Annotated[AuthenticatedPrincipal, Depends(get_evidence_user)],
    session: SessionDep,
):
    settings = get_settings()
    try:
        evidence_file, storage_key = get_evidence_download(
            session, project_id, user.id, submission_id, file_id
        )
    except DBAPIError as exc:
        _raise_retryable_evidence_timeout(session, exc)
        raise
    file_stream = None
    stream_owns_handle = False
    try:
        try:
            identity = get_database_storage_identity(session)
            original_filename = evidence_file.original_filename
            media_type = evidence_file.media_type
            byte_size = evidence_file.byte_size
            storage = get_private_evidence_storage(settings.evidence_storage_root, identity)
            file_stream = storage.open_object(storage_key)
            # Authorization and metadata are materialized and the descriptor is
            # verified; release project/account locks before a potentially slow stream.
            session.rollback()
        except EvidenceDatabaseTimeout:
            session.rollback()
            raise HTTPException(
                status_code=503,
                detail="Evidence service is temporarily busy; retry the request",
            ) from None
        except RuntimeError:
            raise HTTPException(status_code=503, detail="Evidence file is unavailable") from None
        except EvidenceStorageError:
            session.rollback()
            raise HTTPException(status_code=503, detail="Evidence file is unavailable") from None

        display_name = sanitize_filename(original_filename)
        ascii_name = display_name.encode("ascii", "replace").decode("ascii").replace('"', "_")
        disposition = (
            f'attachment; filename="{ascii_name}"; '
            f"filename*=UTF-8''{quote(display_name, safe='')}"
        )
        opened_stream = file_stream

        def stream_file():
            try:
                while chunk := opened_stream.read(64 * 1024):
                    yield chunk
            finally:
                opened_stream.close()

        response = StreamingResponse(
            stream_file(),
            media_type=media_type,
            headers={
                "Content-Disposition": disposition,
                "Content-Length": str(byte_size),
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "private, no-store",
                "Pragma": "no-cache",
            },
        )
        # Ownership transfers only after response construction has succeeded.
        stream_owns_handle = True
        return response
    finally:
        if file_stream is not None and not stream_owns_handle:
            active_error = sys.exception()
            try:
                file_stream.close()
            except Exception:
                # Keep the transaction/response failure as the externally visible error.
                if active_error is None:
                    raise
