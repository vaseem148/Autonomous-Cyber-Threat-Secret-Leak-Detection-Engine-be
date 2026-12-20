"""Reports to the company's own address, signed so that nobody else can send them.

The address is typed in by a person, so it could point into our own network. `app/core/ssrf.py`
resolves it, refuses private networks and connects to exactly the address that was checked."""

import hashlib
import hmac
import json
import secrets
import time
import uuid
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.errors import AppError, Conflict
from app.core.ssrf import parse_target, safe_fetch
from app.core.timeutil import utcnow
from app.modules.audit.service import record
from app.modules.workspaces.models import Workspace
from app.services import Services

log = structlog.get_logger("webhooks")
MAX_ANSWER = 64_000


async def set_address(
    session: AsyncSession, settings: Settings, ws: Workspace, url: str | None, by: str
) -> str | None:
    """Returns the new secret, which is shown once. Every change of the address makes a new one."""
    if ws.is_simulated:
        raise Conflict("DEMO_ONLY", "The demo reports to nobody. Create your own workspace.")
    url = (url or "").strip() or None
    if url == ws.webhook_url:
        return None
    if url is None:
        ws.webhook_url = ws.webhook_secret_encrypted = None
        await record(session, ws, by, "webhook.changed", "off")
        return None
    target = parse_target(url, allow_private=settings.webhook_allow_private)
    if target.scheme != "https" and not settings.webhook_allow_private:
        raise AppError("HTTPS_ONLY", "The address must start with https://", 422)
    secret = secrets.token_urlsafe(32)
    ws.webhook_url = url
    ws.webhook_secret_encrypted = encrypt_secret(secret, settings.secrets_key)
    await record(session, ws, by, "webhook.changed", target.host)
    return secret


def sign(secret: str, moment: int, body: str) -> str:
    """`t=...,v1=...`: the time is part of the signature, so an old request cannot be sent again."""
    digest = hmac.new(secret.encode(), f"{moment}.{body}".encode(), hashlib.sha256).hexdigest()
    return f"t={moment},v1={digest}"


async def post(
    settings: Settings, url: str, secret: str, event: dict[str, Any], services: Services
) -> int:
    body = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    result = await safe_fetch(
        url,
        method="POST",
        content=body.encode(),
        headers={
            "Content-Type": "application/json",
            "Kashif-Signature": sign(secret, int(time.time()), body),
        },
        max_bytes=MAX_ANSWER,
        timeout=settings.webhook_timeout_seconds,
        transport=services.webhook_transport,
        allow_private=settings.webhook_allow_private,
    )
    return result.status_code


async def send_test(services: Services, ws: Workspace) -> tuple[bool, int | None, str | None]:
    if ws.webhook_url is None or ws.webhook_secret_encrypted is None:
        raise Conflict("NO_WEBHOOK", "Save an address first.")
    secret = decrypt_secret(ws.webhook_secret_encrypted, services.settings.secrets_key)
    event = {"type": "test", "workspace": ws.name, "at": utcnow().isoformat()}
    try:
        status = await post(services.settings, ws.webhook_url, secret, event, services)
    except AppError as exc:
        return False, None, exc.message
    ok = 200 <= status < 300
    return ok, status, None if ok else f"The address answered with {status}."


async def deliver(services: Services, workspace_id: uuid.UUID, event: dict[str, Any]) -> None:
    """Job handler. An error puts the job back into the queue for a later try."""
    async with services.db.session() as session:
        ws = await session.get(Workspace, workspace_id)
        if ws is None or ws.webhook_url is None or ws.webhook_secret_encrypted is None:
            return
        url, encrypted = ws.webhook_url, ws.webhook_secret_encrypted
    secret = decrypt_secret(encrypted, services.settings.secrets_key)
    status = await post(services.settings, url, secret, event, services)
    if not 200 <= status < 300:
        raise AppError("WEBHOOK_REFUSED", f"The address answered with {status}", 502)
    log.info("webhook_delivered", workspace_id=str(workspace_id), type=event.get("type"))
