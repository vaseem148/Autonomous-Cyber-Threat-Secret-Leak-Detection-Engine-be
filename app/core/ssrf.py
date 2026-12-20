"""SSRF-safe HTTP fetcher for user-supplied URLs (import a creative by URL, webhook delivery).

Rules:
* only http and https, no credentials in the URL, ports 80/443/8080/8443 only;
* the host is resolved first and *every* address must be public: private, loopback, link-local
  (which includes the 169.254.169.254 cloud metadata service), CGNAT, multicast, reserved and
  unspecified ranges are refused, IPv4-mapped IPv6 addresses are unwrapped and checked too;
* the connection is pinned to the address that was checked (the URL is rewritten to the IP, the
  Host header and the TLS SNI keep the original name), so a second DNS answer cannot swap in an
  internal address between the check and the connect (DNS rebinding);
* redirects are followed by hand, at most three, and every hop is checked again;
* responses are streamed with a byte cap and a total time limit.
"""

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.core.errors import AppError

Resolver = Callable[[str, int], Awaitable[list[str]]]
ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")


class FetchBlocked(AppError):
    def __init__(self, message: str, code: str = "URL_NOT_ALLOWED") -> None:
        super().__init__(code, message, 422)


class FetchFailed(AppError):
    def __init__(self, message: str, code: str = "FETCH_FAILED") -> None:
        super().__init__(code, message, 502)


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return not (isinstance(ip, ipaddress.IPv4Address) and (ip in _CGNAT or ip in _BENCHMARK))


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )
    return sorted({str(info[4][0]) for info in infos})


@dataclass
class FetchResult:
    status_code: int
    headers: dict[str, str]
    content: bytes
    url: str
    pinned_ip: str
    redirects: list[str] = field(default_factory=list)

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


@dataclass(frozen=True)
class Target:
    url: str
    host: str
    port: int
    scheme: str


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def parse_target(url: str, *, allow_private: bool = False) -> Target:
    """`allow_private` is for tests on this machine, where the receiver runs next to the API."""
    if len(url) > 2048:
        raise FetchBlocked("URL is too long")
    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise FetchBlocked("This is not a valid URL") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchBlocked("Only http and https URLs are allowed")
    if parts.username or parts.password:
        raise FetchBlocked("URLs with credentials are not allowed")
    try:
        # Names like "münchen.example" travel in their ASCII form; empty or over-long labels fail.
        host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise FetchBlocked("URL has an invalid host name") from exc
    if not host:
        raise FetchBlocked("URL has no host")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise FetchBlocked("URL has an invalid port") from exc
    if port not in ALLOWED_PORTS and not allow_private:
        raise FetchBlocked("This port is not allowed")
    if allow_private:
        return Target(url=urlunsplit(parts), host=host, port=port, scheme=scheme)
    if host in ("localhost",) or host.endswith((".localhost", ".internal", ".local")):
        raise FetchBlocked("Internal host names are not allowed")
    if _is_ip_literal(host) and not is_public_ip(host):
        raise FetchBlocked("URL points to a private or internal network address")
    return Target(url=urlunsplit(parts), host=host, port=port, scheme=scheme)


async def resolve_public(target: Target, resolver: Resolver, *, allow_private: bool = False) -> str:
    try:
        ipaddress.ip_address(target.host)
        addresses = [target.host]
    except ValueError:
        try:
            addresses = await resolver(target.host, target.port)
        except OSError as exc:
            raise FetchBlocked("Host name does not resolve", code="URL_UNRESOLVABLE") from exc
    if not addresses:
        raise FetchBlocked("Host name does not resolve", code="URL_UNRESOLVABLE")
    if not allow_private and not all(is_public_ip(a) for a in addresses):
        raise FetchBlocked("URL points to a private or internal network address")
    return addresses[0]


def _pinned_url(target: Target, ip: str) -> str:
    parts = urlsplit(target.url)
    literal = f"[{ip}]" if ":" in ip else ip
    default = 443 if target.scheme == "https" else 80
    netloc = literal if target.port == default else f"{literal}:{target.port}"
    return urlunsplit((target.scheme, netloc, parts.path or "/", parts.query, ""))


async def safe_fetch(
    url: str,
    *,
    max_bytes: int,
    timeout: float,  # noqa: ASYNC109 - enforced with asyncio.timeout inside
    method: str = "GET",
    content: bytes | None = None,
    headers: dict[str, str] | None = None,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool = False,
    max_redirects: int = 3,
) -> FetchResult:
    resolve = resolver or system_resolver
    current = url
    redirects: list[str] = []
    try:
        async with asyncio.timeout(timeout):
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(timeout),
            ) as client:
                for _hop in range(max_redirects + 1):
                    target = parse_target(current, allow_private=allow_private)
                    ip = await resolve_public(target, resolve, allow_private=allow_private)
                    host_header = (
                        target.host if target.port in (80, 443) else f"{target.host}:{target.port}"
                    )
                    request_headers = {
                        "Host": host_header,
                        "User-Agent": "Kashif/1.0",
                        **(headers or {}),
                    }
                    extensions = {"sni_hostname": target.host} if target.scheme == "https" else {}
                    request = client.build_request(
                        method,
                        _pinned_url(target, ip),
                        headers=request_headers,
                        content=content,
                        extensions=extensions,
                    )
                    response = await client.send(request, stream=True)
                    try:
                        location = response.headers.get("location")
                        if response.status_code in (301, 302, 303, 307, 308) and location:
                            redirects.append(current)
                            current = urljoin(target.url, location)
                            if response.status_code == 303:
                                method, content = "GET", None
                            continue
                        declared = response.headers.get("content-length")
                        if declared and declared.isdigit() and int(declared) > max_bytes:
                            raise FetchFailed("Response is too large", code="FETCH_TOO_LARGE")
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > max_bytes:
                                raise FetchFailed("Response is too large", code="FETCH_TOO_LARGE")
                        return FetchResult(
                            status_code=response.status_code,
                            headers={k.lower(): v for k, v in response.headers.items()},
                            content=bytes(body),
                            url=target.url,
                            pinned_ip=ip,
                            redirects=redirects,
                        )
                    finally:
                        await response.aclose()
                raise FetchBlocked("Too many redirects", code="FETCH_TOO_MANY_REDIRECTS")
    except TimeoutError as exc:
        raise FetchFailed("The remote server took too long", code="FETCH_TIMEOUT") from exc
    except httpx.HTTPError as exc:
        raise FetchFailed(f"Could not fetch the URL ({type(exc).__name__})") from exc
    except (httpx.InvalidURL, ValueError) as exc:  # a malformed path or redirect target
        raise FetchBlocked("This is not a valid URL") from exc
