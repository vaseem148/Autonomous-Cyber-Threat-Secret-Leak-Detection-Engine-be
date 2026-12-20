"""Where Kashif reports cases to: an address of the company, with signed requests."""

import uuid

from fastapi import APIRouter
from pydantic import Field

from app.core.schemas import ERROR_RESPONSES, ApiModel
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep
from app.modules.webhooks import service
from app.modules.workspaces.access import require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["webhook"], responses=ERROR_RESPONSES)


class WebhookOut(ApiModel):
    url: str | None


class WebhookIn(ApiModel):
    url: str | None = Field(max_length=500, description="https address, or null to stop")


class WebhookSaved(WebhookOut):
    secret: str | None = Field(description="Signs every request. Shown once")


class WebhookTest(ApiModel):
    ok: bool
    status: int | None
    problem: str | None


@router.get("/workspaces/{workspace_id}/webhook", response_model=WebhookOut)
async def get_webhook(workspace_id: uuid.UUID, user: AuthUser, session: SessionDep) -> WebhookOut:
    ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER)
    return WebhookOut(url=ws.webhook_url)


@router.put("/workspaces/{workspace_id}/webhook", response_model=WebhookSaved)
async def put_webhook(
    workspace_id: uuid.UUID, data: WebhookIn, user: AuthUser, services: ServicesDep
) -> WebhookSaved:
    async with services.db.session() as session, session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        secret = await service.set_address(session, services.settings, ws, data.url, user.name)
        return WebhookSaved(url=ws.webhook_url, secret=secret)


@router.post("/workspaces/{workspace_id}/webhook/test", response_model=WebhookTest)
async def test_webhook(
    workspace_id: uuid.UUID, user: AuthUser, services: ServicesDep, limiter: LimiterDep
) -> WebhookTest:
    limiter.hit(f"webhook-test:{user.id}", capacity=5, per_seconds=60)
    async with services.db.session() as session:
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER)
    ok, status, problem = await service.send_test(services, ws)
    return WebhookTest(ok=ok, status=status, problem=problem)
