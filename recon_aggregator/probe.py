"""SSRF-safe single-host HTTP(S) probing with scope re-verification and DNS pinning."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from recon_aggregator.scope import Scope, ScopeError, normalize_hostname


MAX_BODY_BYTES = 1_048_576
MAX_HEADERS = 50
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


class ProbeError(RuntimeError):
    """Raised when scope, DNS, or SSRF validation refuses a probe target."""


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class TLSCertificate:
    subject: Any = None
    issuer: Any = None
    sans: tuple[str, ...] = ()
    not_before: str | None = None
    not_after: str | None = None
    sha256_fingerprint: str | None = None


@dataclass(frozen=True, slots=True)
class ProbeResult:
    hostname: str
    scheme: str = "https"
    status: int | None = None
    ip_address: str | None = None
    title: str | None = None
    server_header: str | None = None
    tls_certificate: TLSCertificate | None = None
    tls_version: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    body_truncated: bool = False
    error: str | None = None
    probed_at: str = field(default_factory=_now_utc)


@dataclass(frozen=True, slots=True)
class SkippedHost:
    hostname: str
    error: str
    scheme: str = "https"
    probed_at: str = field(default_factory=_now_utc)


class _TitleParser(HTMLParser):
    """Extract the first <title> text using stdlib HTMLParser without script execution."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._done = False
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._done and tag.lower() == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if self._in_title and tag.lower() == "title":
            self._in_title = False
            self._done = True

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._parts.append(data)

    @property
    def title(self) -> str | None:
        joined = " ".join("".join(self._parts).split())
        return joined or None


def extract_title(body: bytes, content_type: str | None = None) -> str | None:
    """Decode bounded HTML bytes and extract <title> safely."""
    charset = "utf-8"
    if content_type:
        for part in content_type.split(";"):
            key, sep, val = part.strip().partition("=")
            if sep and key.strip().lower() == "charset":
                candidate = val.strip().strip("\"'")
                if candidate:
                    charset = candidate
                break
    try:
        text = body.decode(charset, errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")
    parser = _TitleParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return None
    return parser.title


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only if an IP is globally routable and non-special."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return False
        if ip_obj.sixtofour is not None or ip_obj.teredo is not None:
            return False
        if ip_obj.is_site_local:
            return False
    else:
        if ip_obj in _CGNAT_NETWORK:
            return False

    if (
        ip_obj.is_private
        or ip_obj.is_reserved
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        return False
    return bool(ip_obj.is_global)


def resolve_public_addresses(hostname: str, port: int) -> list[str]:
    """Resolve DNS once and reject the entire hostname if any address is non-public."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProbeError(f"DNS resolution failed for {hostname}: {exc}") from exc

    if not infos:
        raise ProbeError(f"DNS resolution returned no addresses for {hostname}")

    addresses: list[str] = []
    seen: set[str] = set()
    for _family, _type, _proto, _canonname, sockaddr in infos:
        raw_ip = sockaddr[0]
        # Strip IPv6 zone ID if present (always reject zone-scoped addresses).
        if "%" in raw_ip:
            raise ProbeError(f"Refusing non-public zone-scoped address for {hostname}: {raw_ip}")
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ProbeError(f"Invalid IP returned by DNS for {hostname}: {raw_ip!r}") from exc
        if not _is_public_ip(ip_obj):
            raise ProbeError(f"Refusing non-public resolved IP {ip_obj} for {hostname}")
        ip_str = str(ip_obj)
        if ip_str not in seen:
            seen.add(ip_str)
            addresses.append(ip_str)
    return addresses


def _recheck_scope(hostname: str, scope_path: Path, expected_program: str | None) -> None:
    try:
        scope = Scope.load(scope_path, expected_program=expected_program)
    except ScopeError as exc:
        raise ProbeError(f"Scope reload failed: {exc}") from exc
    if not scope.allows(hostname):
        raise ProbeError(f"Host {hostname!r} is out of scope for {scope.program!r}")


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that re-checks scope and connects directly to a pinned IP."""

    def __init__(
        self,
        hostname: str,
        *,
        pinned_ip: str,
        scope_path: Path,
        expected_program: str | None,
        port: int = 80,
        timeout: float = 10.0,
    ) -> None:
        super().__init__(hostname, port=port, timeout=timeout)
        self._original_hostname = hostname
        self._pinned_ip = pinned_ip
        self._scope_path = scope_path
        self._expected_program = expected_program

    def connect(self) -> None:
        _recheck_scope(self._original_hostname, self._scope_path, self._expected_program)
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that re-checks scope, connects to pinned IP, and verifies real hostname."""

    def __init__(
        self,
        hostname: str,
        *,
        pinned_ip: str,
        scope_path: Path,
        expected_program: str | None,
        port: int = 443,
        timeout: float = 10.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )
        self._original_hostname = hostname
        self._pinned_ip = pinned_ip
        self._scope_path = scope_path
        self._expected_program = expected_program

    def connect(self) -> None:
        _recheck_scope(self._original_hostname, self._scope_path, self._expected_program)
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(
                raw_sock,
                server_hostname=self._original_hostname,
            )
        except Exception:
            raw_sock.close()
            raise


def _certificate_from_connection(
    connection: http.client.HTTPConnection,
) -> tuple[TLSCertificate | None, str | None]:
    sock = connection.sock
    if not isinstance(sock, ssl.SSLSocket):
        return None, None

    tls_version = sock.version()
    certificate = sock.getpeercert()
    raw_certificate = sock.getpeercert(binary_form=True)
    if not certificate and not raw_certificate:
        return None, tls_version

    fingerprint = None
    if raw_certificate:
        digest = hashlib.sha256(raw_certificate).hexdigest().upper()
        fingerprint = ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))

    sans: tuple[str, ...] = ()
    if certificate and isinstance(certificate.get("subjectAltName"), tuple):
        sans = tuple(
            f"{kind}:{value}"
            for kind, value in certificate["subjectAltName"]
            if isinstance(kind, str) and isinstance(value, str)
        )

    return (
        TLSCertificate(
            subject=certificate.get("subject") if certificate else None,
            issuer=certificate.get("issuer") if certificate else None,
            sans=sans,
            not_before=certificate.get("notBefore") if certificate else None,
            not_after=certificate.get("notAfter") if certificate else None,
            sha256_fingerprint=fingerprint,
        ),
        tls_version,
    )


def _perform_pinned_get(
    hostname: str,
    *,
    path: str,
    scope_path: Path,
    expected_program: str | None,
    scheme: str,
    port: int,
    timeout: float,
    max_body_bytes: int,
) -> ProbeResult:
    if scheme not in ("http", "https"):
        raise ValueError("scheme must be 'http' or 'https'")
    if port not in (80, 443):
        raise ProbeError(f"Refusing non-standard port {port}; only 80 and 443 are allowed")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")
    if max_body_bytes < 1:
        raise ValueError("max_body_bytes must be positive")

    try:
        normalized = normalize_hostname(hostname)
    except ScopeError as exc:
        raise ProbeError(f"Invalid hostname {hostname!r}: {exc}") from exc

    scope_file = Path(scope_path)
    _recheck_scope(normalized, scope_file, expected_program)
    addresses = resolve_public_addresses(normalized, port)
    pinned_ip = addresses[0]

    started_at = _now_utc()
    connection: http.client.HTTPConnection | None = None
    status: int | None = None
    title: str | None = None
    server_header: str | None = None
    tls_certificate: TLSCertificate | None = None
    tls_version: str | None = None
    bounded_headers: tuple[tuple[str, str], ...] = ()
    bounded_body = b""
    body_truncated = False

    try:
        if scheme == "https":
            connection = PinnedHTTPSConnection(
                normalized,
                pinned_ip=pinned_ip,
                scope_path=scope_file,
                expected_program=expected_program,
                port=port,
                timeout=timeout,
            )
        else:
            connection = PinnedHTTPConnection(
                normalized,
                pinned_ip=pinned_ip,
                scope_path=scope_file,
                expected_program=expected_program,
                port=port,
                timeout=timeout,
            )

        connection.connect()
        tls_certificate, tls_version = _certificate_from_connection(connection)
        connection.request(
            "GET",
            path,
            headers={
                "Host": normalized,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "User-Agent": "recon-aggregator/0.2 (authorized scope-gated probe)",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        status = response.status
        raw_headers = response.getheaders()
        bounded_headers = tuple((str(k), str(v)) for k, v in raw_headers[:MAX_HEADERS])
        server_header = response.getheader("Server")
        raw_body = response.read(max_body_bytes + 1)
        body_truncated = len(raw_body) > max_body_bytes
        bounded_body = raw_body[:max_body_bytes]
        title = extract_title(bounded_body, response.getheader("Content-Type"))
        return ProbeResult(
            hostname=normalized,
            scheme=scheme,
            status=status,
            ip_address=pinned_ip,
            title=title,
            server_header=server_header,
            tls_certificate=tls_certificate,
            tls_version=tls_version,
            headers=bounded_headers,
            body=bounded_body,
            body_truncated=body_truncated,
            probed_at=started_at,
        )
    except ProbeError:
        raise
    except Exception as exc:
        return ProbeResult(
            hostname=normalized,
            scheme=scheme,
            status=status,
            ip_address=pinned_ip,
            title=title,
            server_header=server_header,
            tls_certificate=tls_certificate,
            tls_version=tls_version,
            headers=bounded_headers,
            body=bounded_body,
            body_truncated=body_truncated,
            error=f"{type(exc).__name__}: {exc}",
            probed_at=started_at,
        )
    finally:
        if connection is not None:
            connection.close()


def probe_host(
    hostname: str,
    *,
    scope_path: str | Path,
    expected_program: str | None = None,
    scheme: str = "https",
    timeout: float = 10.0,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> ProbeResult:
    """Probe the root path '/' of a single in-scope host with SSRF pinning."""
    port = 443 if scheme == "https" else 80
    return _perform_pinned_get(
        hostname,
        path="/",
        scope_path=Path(scope_path),
        expected_program=expected_program,
        scheme=scheme,
        port=port,
        timeout=timeout,
        max_body_bytes=max_body_bytes,
    )


def fetch_url_pinned(
    url: str,
    *,
    scope_path: str | Path,
    expected_program: str | None = None,
    timeout: float = 10.0,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> ProbeResult:
    """Fetch a specific in-scope HTTP(S) URL (ports 80/443 only) using SSRF pinning."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ProbeError(f"Unsupported URL scheme {parsed.scheme!r} for {url!r}")
    if not parsed.hostname:
        raise ProbeError(f"URL is missing a hostname: {url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return _perform_pinned_get(
        parsed.hostname,
        path=path,
        scope_path=Path(scope_path),
        expected_program=expected_program,
        scheme=parsed.scheme,
        port=port,
        timeout=timeout,
        max_body_bytes=max_body_bytes,
    )
