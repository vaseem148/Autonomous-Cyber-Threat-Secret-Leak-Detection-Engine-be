"""For programs: the command line tool sends findings, log exporters send hourly usage."""

from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import LimiterDep
from app.modules.ingest import service
from app.modules.keys.models import ApiKey
from app.modules.keys.service import find_key
from app.modules.public.schemas import CliConfigOut, FindingsIn, FindingsOut, UsageIn, UsageOut

router = APIRouter(tags=["ingest"], responses=ERROR_RESPONSES)


async def api_key(
    session: SessionDep,
    limiter: LimiterDep,
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> ApiKey:
    return await find_key(session, limiter, request, authorization)


KeyDep = Annotated[ApiKey, Depends(api_key)]


@router.get("/cli/config", response_model=CliConfigOut)
async def cli_config(key: KeyDep, services: ServicesDep, session: SessionDep) -> CliConfigOut:
    """The key for fingerprints, so that secrets are recognised without ever leaving the machine."""
    return await service.cli_config(session, services.settings, key)


@router.post("/findings", response_model=FindingsOut)
async def findings(data: FindingsIn, key: KeyDep, services: ServicesDep) -> FindingsOut:
    return await service.store_findings(services, key, data)


@router.post("/usage", response_model=UsageOut)
async def usage(data: UsageIn, key: KeyDep, services: ServicesDep) -> UsageOut:
    """Hourly counts per key and user, from the logs of the providers."""
    return await service.store_usage(services, key, data)
