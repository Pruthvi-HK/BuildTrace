"""Authenticate exact raw GitHub request bytes and accept bounded durable work."""

import asyncio
import hashlib
import hmac
import json
import re
from datetime import datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import func, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, select, text
from starlette.concurrency import run_in_threadpool

from backend.app.config import get_settings
from backend.app.dependencies import SessionDep
from backend.app.github_models import GitHubRepositoryConnection, RepositoryState
from backend.app.github_provider import ProviderFailure, document, provider_id
from backend.app.github_webhook_models import GitHubDelivery, GitHubDeliveryTarget
from backend.app.github_webhook_payload import Envelope, envelope

router = APIRouter()
MAX_BODY = 1024 * 1024
MAX_TARGETS = 128


def _secret() -> tuple[int, bytes]:
    settings = get_settings()
    if not settings.github_integration_enabled or not settings.github_webhook_enabled:
        raise HTTPException(404, "GitHub webhook receiver unavailable")
    try:
        app_id = provider_id(settings.github_app_id)
    except ProviderFailure:
        raise HTTPException(503, "GitHub webhook receiver unavailable") from None
    configured = settings.github_webhook_secret
    secret = configured.get_secret_value().encode() if configured else b""
    if not 32 <= len(secret) <= 256 or not secret.strip():
        raise HTTPException(503, "GitHub webhook receiver unavailable")
    return app_id, secret


def _header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    if len(values) != 1:
        raise HTTPException(400, "Invalid webhook metadata")
    return values[0]


async def _body(request: Request) -> bytes:
    body = bytearray()
    try:
        async with asyncio.timeout(3):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    raise HTTPException(413, "Webhook exceeds the body limit")
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "Webhook body deadline exceeded") from None
    return bytes(body)


def _connection_ids(session: Session, app_id: int, data: Envelope, received: datetime):
    query = select(GitHubRepositoryConnection.id).where(
        GitHubRepositoryConnection.app_id == app_id,
        GitHubRepositoryConnection.installation_id == data.installation_id,
        GitHubRepositoryConnection.ended_at.is_(None),
        GitHubRepositoryConnection.authorized_at <= received,
    )
    if data.repository_ids is not None:
        query = query.where(GitHubRepositoryConnection.repository_id.in_(data.repository_ids))
    if data.owner_id is not None and not data.revoking:
        query = query.where(GitHubRepositoryConnection.owner_id == data.owner_id)
    targets = session.exec(
        query.order_by(GitHubRepositoryConnection.id).limit(MAX_TARGETS + 1)
    ).all()
    if len(targets) > MAX_TARGETS:
        raise HTTPException(503, "Webhook exceeds the supported connection fan-out")
    return targets


def _accept(
    session: Session, app_id: int, provider: UUID, event: str, digest: str, data: Envelope
) -> int:
    try:
        session.exec(text("SET LOCAL lock_timeout = '1s'"))
        session.exec(text("SET LOCAL statement_timeout = '2s'"))
        revision = session.exec(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
        if revision not in {
            "0029_github_webhooks",
            "0030_github_development",
            "0031_invitation_outbox",
        }:
            raise HTTPException(503, "GitHub webhook storage unavailable")
        received = session.exec(select(func.clock_timestamp())).one()
        delivery_id = uuid4()
        stored = session.execute(
            insert(GitHubDelivery)
            .values(
                id=delivery_id,
                app_id=app_id,
                provider_id=provider,
                body_digest=digest,
                event=event,
                installation_id=data.installation_id,
                received_at=received,
                observation=data.observation,
            )
            .on_conflict_do_nothing()
            .returning(GitHubDelivery.id)
        ).scalar_one_or_none()
        if stored is None:
            existing = session.exec(
                select(GitHubDelivery)
                .where(
                    GitHubDelivery.app_id == app_id,
                    (GitHubDelivery.provider_id == provider)
                    | (GitHubDelivery.body_digest == digest),
                )
                .order_by((GitHubDelivery.provider_id == provider).desc())
                .limit(1)
            ).one()
            if existing.body_digest != digest or existing.event != event:
                raise HTTPException(409, "Conflicting GitHub delivery")
            session.rollback()
            return 202
        ids = _connection_ids(session, app_id, data, received)
        if data.revoking and ids:
            session.execute(
                update(GitHubRepositoryConnection)
                .where(
                    GitHubRepositoryConnection.id.in_(ids),
                    GitHubRepositoryConnection.ended_at.is_(None),
                )
                .values(state=RepositoryState.REVOKED, ended_at=func.clock_timestamp())
            )
        if not ids:
            session.execute(
                update(GitHubDelivery)
                .where(GitHubDelivery.id == delivery_id)
                .values(
                    observation={"action": data.observation.get("action"), "scope": "unmatched"}
                )
            )
        if ids:
            session.execute(
                insert(GitHubDeliveryTarget).values(
                    [
                        dict(
                            delivery_id=delivery_id,
                            connection_id=connection_id,
                            attempts=0,
                            state="suppressed" if data.revoking else "pending",
                            due_at=received,
                            finished_at=received if data.revoking else None,
                        )
                        for connection_id in ids
                    ]
                )
            )
        session.commit()
        return 202
    except OperationalError:
        session.rollback()
        raise HTTPException(503, "GitHub webhook storage unavailable") from None
    except HTTPException:
        session.rollback()
        raise


@router.post("/api/v1/integrations/github/webhook", include_in_schema=False)
async def receive_webhook(request: Request, session: SessionDep):
    app_id, secret = _secret()
    if _header(request, "content-type").split(";", 1)[
        0
    ].strip().lower() != "application/json" or request.headers.getlist("content-encoding") not in (
        [],
        ["identity"],
    ):
        raise HTTPException(415, "Unsupported webhook encoding")
    signatures = request.headers.getlist("x-hub-signature-256")
    if len(signatures) != 1 or not re.fullmatch(r"sha256=[0-9a-f]{64}", signatures[0]):
        raise HTTPException(401, "Invalid GitHub signature")
    event = _header(request, "x-github-event")
    delivery = _header(request, "x-github-delivery")
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", event) or not re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", delivery
    ):
        raise HTTPException(400, "Invalid webhook metadata")
    raw = await _body(request)
    actual = hmac.digest(secret, raw, "sha256")
    if not hmac.compare_digest(actual, bytes.fromhex(signatures[0][7:])):
        raise HTTPException(401, "Invalid GitHub signature")
    try:
        data = envelope(event, document(json.loads(raw.decode("utf-8"))), app_id)
        if data and len(json.dumps(data.observation, ensure_ascii=False).encode()) > 16000:
            raise ProviderFailure()
    except (ValueError, RecursionError, ProviderFailure):
        raise HTTPException(400, "Invalid GitHub webhook payload") from None
    if data is None:
        return Response(status_code=204)
    status = await run_in_threadpool(
        _accept, session, app_id, UUID(delivery), event, hashlib.sha256(raw).hexdigest(), data
    )
    return Response(status_code=status, headers={"Cache-Control": "no-store"})
