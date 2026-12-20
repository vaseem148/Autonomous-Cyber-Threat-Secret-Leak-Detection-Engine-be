"""The job queue, and what is cleaned up in the background."""

import asyncio
from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, update

from app import tasks
from app.core import jobs
from app.core.config import Settings
from app.core.db import Database
from app.core.jobs import (
    LEASE_SECONDS,
    ClaimedJob,
    Job,
    JobRunner,
    JobStatus,
    claim_next,
    enqueue,
    requeue_expired_leases,
)
from app.core.timeutil import utcnow
from app.modules.threats.models import UsageHour

from .factories import full_hours, make_program, make_team, usage


async def _enqueue(db: Database, kind: str = "demo", **options: object) -> bool:
    async with db.session() as session, session.begin():
        return await enqueue(session, kind, **options)  # type: ignore[arg-type]


async def _job(db: Database) -> Job:
    async with db.session() as session:
        return (await session.scalars(select(Job))).one()


async def _make_due(db: Database) -> None:
    async with db.session() as session, session.begin():
        await session.execute(update(Job).values(run_at=utcnow() - timedelta(seconds=1)))


async def test_parallel_workers_never_claim_the_same_job(db: Database) -> None:
    for _ in range(12):
        await _enqueue(db)
    claimed = await asyncio.gather(*(claim_next(db, f"worker-{i}") for i in range(20)))
    ids = [job.id for job in claimed if job is not None]
    assert len(ids) == len(set(ids)) == 12


async def test_a_failing_job_is_retried_with_backoff_and_then_parked(db: Database) -> None:
    runner = JobRunner(db)
    attempts: list[int] = []

    @runner.handler("demo")
    async def broken(job: ClaimedJob) -> None:
        attempts.append(job.attempts)
        raise RuntimeError("the network is down")

    await _enqueue(db, max_attempts=2)
    assert await runner.drain() == 1  # the retry is scheduled for later, not run at once
    waiting = await _job(db)
    assert waiting.status == JobStatus.QUEUED and waiting.run_at > utcnow()
    await _make_due(db)
    assert await runner.drain() == 1
    parked = await _job(db)
    assert parked.status == JobStatus.DEAD and "the network is down" in (parked.last_error or "")
    assert attempts == [1, 2]


async def test_jobs_of_a_crashed_worker_run_again(db: Database) -> None:
    await _enqueue(db)
    assert await claim_next(db, "crashed") is not None
    assert await requeue_expired_leases(db) == 0  # the lease still holds
    async with db.session() as session, session.begin():
        expired = utcnow() - timedelta(seconds=LEASE_SECONDS + 1)
        await session.execute(update(Job).values(locked_at=expired))
    assert await requeue_expired_leases(db) == 1
    again = await claim_next(db, "healthy")
    assert again is not None and again.attempts == 2


async def test_an_equal_job_is_queued_once_until_it_is_done(db: Database) -> None:
    runner = JobRunner(db)

    @runner.handler("demo")
    async def fine(_: ClaimedJob) -> None:
        return None

    queued = await asyncio.gather(*(_enqueue(db, dedupe_key="weekly") for _ in range(8)))
    assert queued.count(True) == 1
    assert await runner.drain() == 1
    assert await _enqueue(db, dedupe_key="weekly")


async def test_a_long_job_keeps_its_lease(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    """On a slow server a job may take longer than the lease. It must not run twice."""
    monkeypatch.setattr(jobs, "LEASE_SECONDS", 1.0)
    runner, runs = JobRunner(db), 0

    @runner.handler("demo")
    async def slow(_: ClaimedJob) -> None:
        nonlocal runs
        runs += 1
        for _step in range(8):
            await asyncio.sleep(0.25)
            assert await requeue_expired_leases(db) == 0

    await _enqueue(db)
    assert await runner.drain() == 1
    assert runs == 1 and (await _job(db)).status == JobStatus.DONE


async def test_usage_is_kept_for_a_year(
    app: FastAPI, db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    hours = full_hours(3)
    assert (await program.usage(*(usage(hour) for hour in hours))).json()["stored"] == 3
    async with db.session() as session, session.begin():
        old = update(UsageHour).where(UsageHour.hour == hours[0])
        await session.execute(old.values(hour=hours[0] - timedelta(days=366)))
    runner = JobRunner(db)
    tasks.register_tasks(runner, app.state.services)
    periodic = {task.name: task.run for task in runner.periodic}
    await periodic["clean-up"]()
    async with db.session() as session:
        assert await session.scalar(select(func.count()).select_from(UsageHour)) == 2
