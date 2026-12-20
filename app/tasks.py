"""Background work: the demo company, reports to other systems, and cleaning up."""

import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, text

from app.core.jobs import ClaimedJob, JobRunner, purge_finished, requeue_expired_leases
from app.core.realtime import publish
from app.modules.auth.models import WsTicket
from app.modules.demo.service import ADVANCE_JOB
from app.modules.incidents.desk import WEBHOOK_JOB
from app.modules.webhooks.service import deliver
from app.services import Services

# Real workspaces keep the hourly counts for a year; the evidence needs only the last weeks.
FORGET = """
    DELETE FROM {table} t USING credentials c JOIN workspaces w ON w.id = c.workspace_id
     WHERE t.credential_id = c.id AND NOT w.is_simulated AND t.hour < now() - interval '365 days'"""


def register_tasks(runner: JobRunner, services: Services) -> None:
    db, settings = services.db, services.settings

    @runner.handler(WEBHOOK_JOB)
    async def webhook(job: ClaimedJob) -> None:
        await deliver(services, uuid.UUID(job.payload["workspaceId"]), job.payload["event"])

    @runner.handler(ADVANCE_JOB)
    async def advance(job: ClaimedJob) -> None:
        workspace_id = uuid.UUID(job.payload["workspaceId"])
        try:
            until = datetime.fromisoformat(job.payload["until"])
            await services.company.advance_to(workspace_id, until)
        finally:
            async with db.session() as session, session.begin():
                await publish(session, workspace_id, {"type": "demo.advanced"})

    async def requeue() -> None:
        await requeue_expired_leases(db)

    async def clean() -> None:
        await purge_finished(db, older_than=timedelta(days=2))
        async with db.session() as session, session.begin():
            for table in ("usage_hourly", "watch_hourly"):
                await session.execute(text(FORGET.format(table=table)))
            await session.execute(
                delete(WsTicket).where(WsTicket.expires_at < func.now() - timedelta(hours=1))
            )

    runner.every("demo-company", settings.sim_tick_seconds, services.company.tick)
    runner.every("requeue-expired-leases", 60, requeue)
    runner.every("clean-up", 3600, clean)
