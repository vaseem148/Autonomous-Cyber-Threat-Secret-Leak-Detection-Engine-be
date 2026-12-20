"""Open to everybody: scan a pasted text, download the command line tool, play the thief."""

import time
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Request
from fastapi import Path as PathParam
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse

from app.core.ratelimit import client_ip
from app.core.schemas import ERROR_RESPONSES, Text
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import LimiterDep
from app.modules.decoys import service as decoys
from app.modules.public.present import finding_out
from app.modules.public.schemas import LeakPageOut, SampleOut, ScanIn, ScanOut, UseIn, UseOut
from app.scanner import kashif
from app.scanner.samples import samples

router = APIRouter(tags=["public"], responses=ERROR_RESPONSES)
CLI_FILE = Path(kashif.__file__)


@router.post("/scan", response_model=ScanOut)
async def scan(data: ScanIn, request: Request, limiter: LimiterDep) -> ScanOut:
    """Scan a text. Nothing is stored or logged, and the answer contains masks only."""
    limiter.hit(f"scan:{client_ip(request)}", capacity=30, per_seconds=60)
    start = time.perf_counter()
    findings = await run_in_threadpool(kashif.scan_text, data.text, data.path or "")
    took = (time.perf_counter() - start) * 1000
    return ScanOut(
        findings=[finding_out(f) for f in findings],
        lines=data.text.count("\n") + 1,
        took_ms=round(took, 2),
    )


@router.get("/scan/samples", response_model=list[SampleOut])
async def scan_samples() -> list[SampleOut]:
    """Texts to try. Their secrets are invented at this moment and belong to nobody."""
    return [
        SampleOut(key=s.key, title=Text(en=s.title_en, ar=s.title_ar), path=s.path, text=s.text)
        for s in samples()
    ]


@router.get("/cli/kashif.py", response_class=PlainTextResponse)
async def command_line_tool() -> PlainTextResponse:
    """The scanner as one file without dependencies: `python kashif.py scan .`"""
    source = await run_in_threadpool(CLI_FILE.read_text, encoding="utf-8")
    return PlainTextResponse(
        source,
        media_type="text/x-python; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="kashif.py"'},
    )


@router.get("/leak", response_model=LeakPageOut)
async def leak_page(session: SessionDep) -> LeakPageOut:
    return await decoys.leak_page(session)


@router.post("/leak/use", response_model=UseOut)
async def use_the_leak(
    data: UseIn, request: Request, services: ServicesDep, limiter: LimiterDep
) -> UseOut:
    """The button on the public page: the same thing as calling the address of the decoy."""
    ip = client_ip(request)
    limiter.hit(f"trap:{ip}", capacity=10, per_seconds=300)
    return await decoys.use_and_tell(
        services, data.token, ip, request.headers.get("user-agent", ""), request.method
    )


@router.api_route(
    "/trap/{token}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False
)
@router.api_route(
    "/trap/{token}/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False
)
async def trap(
    token: Annotated[str, PathParam(max_length=64)],
    request: Request,
    services: ServicesDep,
    limiter: LimiterDep,
) -> JSONResponse:
    """Where every decoy leads. The answer looks like an ordinary refusal, known token or not."""
    ip = client_ip(request)
    limiter.hit(f"trap:{ip}", capacity=10, per_seconds=300)
    await decoys.sprung(services, token, ip, request.headers.get("user-agent", ""), request.method)
    return JSONResponse({"error": "invalid_token"}, status_code=401)
