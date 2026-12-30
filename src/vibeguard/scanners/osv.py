"""OSV dependency vulnerability scanner adapter for VibeGuard."""

from __future__ import annotations

import http.client
import io
import json
import os
import random
import re
import socket
import ssl
import stat
import time
import tomllib
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol

import yaml

from vibeguard.models import ScannerStatus
from vibeguard.scanners.base import ScanContext, ScannerRunResult

SCANNER_NAME = "osv"
OSV_API_HOST = "api.osv.dev"
OSV_API_PORT = 443
OSV_QUERYBATCH_PATH = "/v1/querybatch"
OSV_VULN_PATH_PREFIX = "/v1/vulns/"

VIBEGUARD_MAX_BATCH_QUERIES = 500
VIBEGUARD_MAX_PAGINATION_ROUNDS = 20
VIBEGUARD_MAX_UNIQUE_VULNS = 5000
MAX_BATCH_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_VULN_RESPONSE_BYTES = 2 * 1024 * 1024
READ_CHUNK_SIZE = 16 * 1024
MAX_RETRIES = 2
MAX_JSON_TREE_DEPTH = 64

SUPPORTED_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    }
)
_SKIP_DIRECTORY_NAMES: frozenset[str] = frozenset({".git", "node_modules"})

PUBLIC_NPM_REGISTRY_HOSTS: frozenset[str] = frozenset(
    {"registry.npmjs.org", "registry.yarnpkg.com"}
)
PUBLIC_PYPI_REGISTRY_HOSTS: frozenset[str] = frozenset({"pypi.org"})

SUPPORTED_POETRY_LOCK_VERSIONS: frozenset[str] = frozenset(
    {"1.0", "1.1", "2.0", "2.1"}
)
SUPPORTED_PNPM_LOCKFILE_VERSIONS: frozenset[str] = frozenset(
    {"5.3", "5.4", "6.0", "6.1", "9.0"}
)
SUPPORTED_YARN_BERRY_VERSIONS: frozenset[int] = frozenset({4, 5, 6, 8})

_VULN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]+$")
_CWE_ID_RE = re.compile(r"^CWE-([1-9][0-9]*)$", re.IGNORECASE)
_PYPI_NORMALIZE_RE = re.compile(r"[-_.]+")
_FULL_LINE_COMMENT_RE = re.compile(r"^\s*#")
_PEP508_REQ_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*(.*)$"
)
_EXACT_PIN_RE = re.compile(r"^(===|==)\s*([^\s,;]+)$")
_PEP440_VERSION_RE = re.compile(
    r"^v?"
    r"(?:[0-9]+!)?"
    r"[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
    r"(?:(?:-[0-9]+)|(?:[-_.]?(?:post|rev|r)[-_.]?[0-9]*))?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$",
    re.IGNORECASE,
)
_PEP440_WILDCARD_RE = re.compile(
    r"^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*\.\*$",
    re.IGNORECASE,
)
_ARBITRARY_PIN_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")

_NON_REGISTRY_PREFIXES: tuple[str, ...] = (
    "file:",
    "link:",
    "workspace:",
    "git:",
    "git+",
    "hg+",
    "svn+",
    "bzr+",
    "ssh://",
    "http://",
    "https://",
    "github:",
    "gitlab:",
    "bitbucket:",
)
_LOCAL_PATH_PREFIXES: tuple[str, ...] = ("./", "../", "/", ".\\", "..\\")
_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".whl",
    ".tar.gz",
    ".zip",
    ".tar.bz2",
    ".tgz",
)

_REQ_SOURCE_VALUE_OPTS: frozenset[str] = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--trusted-host",
    }
)
_REQ_SOURCE_PREFIX_OPTS: tuple[str, ...] = (
    "--index-url=",
    "--extra-index-url=",
    "--find-links=",
    "--trusted-host=",
)
_REQ_INCLUDE_VALUE_OPTS: frozenset[str] = frozenset(
    {"-r", "--requirement", "-c", "--constraint"}
)
_REQ_INCLUDE_PREFIX_OPTS: tuple[str, ...] = (
    "--requirement=",
    "--constraint=",
)
_REQ_INLINE_VALUE_OPTS: frozenset[str] = frozenset(
    {"--hash", "--install-option", "--global-option", "--config-settings", "-C"}
)
_REQ_INLINE_PREFIX_OPTS: tuple[str, ...] = (
    "--hash=",
    "--install-option=",
    "--global-option=",
    "--config-settings=",
    "-C=",
)
_REQ_STANDALONE_FLAG_OPTS: frozenset[str] = frozenset(
    {
        "--pre",
        "--require-hashes",
        "--prefer-binary",
        "--use-pep517",
        "--no-build-isolation",
        "--no-clean",
        "--no-deps",
        "--user",
        "--system",
        "--ignore-installed",
        "-I",
        "--force-reinstall",
        "--no-warn-script-location",
        "--break-system-packages",
    }
)
_REQ_GLOBAL_VALUE_OPTS: frozenset[str] = frozenset(
    {
        "--no-binary",
        "--only-binary",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--target",
        "-t",
        "--prefix",
        "--root",
        "--src",
        "--progress-bar",
        "--use-feature",
        "--use-deprecated",
    }
)


class _LockfileParseError(Exception):
    """Sanitized internal error indicating a malformed or unsupported lockfile."""


class _TransportError(Exception):
    """Base sanitized internal transport failure."""


class _TransportTimeoutError(_TransportError):
    """Deadline exceeded before or immediately after a transport operation."""


class _TransportNetworkError(_TransportError):
    """Transient or socket-level transport error."""


class _TransportTlsError(_TransportError):
    """TLS verification or handshake failure."""


class _ResponseTooLargeError(_TransportError):
    """HTTP response exceeded configured maximum byte limit."""


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Normalized HTTP response returned by an OSV HTTP transport."""

    status: int
    headers: Mapping[str, str]
    body: bytes


class _OsvHttpTransport(Protocol):
    """Internal HTTP transport contract shared by production and test transports."""

    def request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float,
        max_response_bytes: int,
    ) -> HttpResponse: ...

    def close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class DependencyLocation:
    """Traceable lockfile occurrence for a normalized dependency."""

    file_path: str
    line: int | None
    lockfile_format: str


@dataclass(frozen=True, slots=True)
class CanonicalDependency:
    """Normalized package dependency prepared for OSV querying."""

    ecosystem: Literal["PyPI", "npm"]
    name: str
    query_names: tuple[str, ...]
    version: str
    purl: str
    locations: tuple[DependencyLocation, ...]


@dataclass(frozen=True, slots=True)
class _ParsedDepEntry:
    ecosystem: Literal["PyPI", "npm"]
    raw_name: str
    version: str
    line: int | None


@dataclass(slots=True)
class _ParseCounters:
    skipped_unpinned: int = 0
    skipped_non_registry: int = 0
    skipped_custom_registry: int = 0
    stripped_markers: int = 0
    skipped_requirements_source_files: int = 0


def _close_quietly(sock: Any | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def _check_deadline(
    deadline: float,
    *,
    on_timeout: Callable[[], None] | None = None,
) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        if on_timeout is not None:
            on_timeout()
        raise _TransportTimeoutError("OSV HTTP operation exceeded deadline.")
    return remaining


class _DeadlineRawSocketIO(io.RawIOBase):
    """Raw socket reader enforcing deadline before and after every recv_into."""

    def __init__(
        self,
        sock: Any,
        *,
        deadline: float,
        on_timeout: Callable[[], None],
        on_error: Callable[[], None],
    ) -> None:
        super().__init__()
        self._sock = sock
        self._deadline = deadline
        self._on_timeout = on_timeout
        self._on_error = on_error

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:
        if self.closed:
            return 0
        remaining = _check_deadline(self._deadline, on_timeout=self._on_timeout)
        try:
            self._sock.settimeout(remaining)
            nbytes = self._sock.recv_into(buffer)
        except (TimeoutError, socket.timeout) as exc:
            self._on_timeout()
            raise _TransportTimeoutError(
                "Timed out waiting for OSV response data."
            ) from exc
        except ssl.SSLError as exc:
            self._on_error()
            raise _TransportTlsError("TLS error reading OSV response.") from exc
        except OSError as exc:
            self._on_error()
            raise _TransportNetworkError(
                "Network error reading OSV response."
            ) from exc

        _check_deadline(self._deadline, on_timeout=self._on_timeout)
        return int(nbytes)


class _DeadlineSocketProxy:
    """Adapter exposing a deadline-enforced makefile('rb') to http.client.HTTPResponse."""

    def __init__(
        self,
        sock: Any,
        *,
        deadline: float,
        on_timeout: Callable[[], None],
        on_error: Callable[[], None],
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._on_timeout = on_timeout
        self._on_error = on_error

    def makefile(
        self,
        mode: str = "rb",
        buffering: int = -1,
    ) -> io.BufferedReader:
        raw_io = _DeadlineRawSocketIO(
            self._sock,
            deadline=self._deadline,
            on_timeout=self._on_timeout,
            on_error=self._on_error,
        )
        return io.BufferedReader(raw_io, buffer_size=READ_CHUNK_SIZE)


class _StdlibOsvTransport:
    """Production stdlib HTTPS transport for api.osv.dev with strict deadline checks.

    DNS resolution via ``socket.getaddrinfo`` is an uninterruptible OS call that
    does not honor socket timeouts; however, the deadline is re-checked
    immediately after DNS returns so expired resolution results are never used.
    """

    def __init__(
        self,
        *,
        host: str = OSV_API_HOST,
        port: int = OSV_API_PORT,
        getaddrinfo: Callable[..., list[Any]] = socket.getaddrinfo,
        socket_factory: Callable[..., Any] = socket.socket,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._getaddrinfo = getaddrinfo
        self._socket_factory = socket_factory
        self._ssl_context = (
            ssl_context
            if ssl_context is not None
            else ssl.create_default_context()
        )
        self._sock: Any | None = None

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        _close_quietly(sock)

    def _ensure_connected(self, deadline: float) -> Any:
        if self._sock is not None:
            _check_deadline(deadline, on_timeout=self.close)
            return self._sock

        _check_deadline(deadline, on_timeout=self.close)
        try:
            addrinfos = self._getaddrinfo(
                self._host,
                self._port,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise _TransportNetworkError("Failed to resolve OSV host.") from exc

        _check_deadline(deadline, on_timeout=self.close)
        if not addrinfos:
            raise _TransportNetworkError("Failed to resolve OSV host.")

        last_exc: OSError | None = None
        raw_sock: Any | None = None
        for family, socktype, proto, _canonname, sockaddr in addrinfos:
            remaining = _check_deadline(deadline, on_timeout=self.close)
            candidate: Any | None = None
            try:
                candidate = self._socket_factory(family, socktype, proto)
                candidate.settimeout(remaining)
                candidate.connect(sockaddr)
            except (TimeoutError, socket.timeout) as exc:
                _close_quietly(candidate)
                raise _TransportTimeoutError(
                    "Timed out connecting to OSV API."
                ) from exc
            except OSError as exc:
                _close_quietly(candidate)
                last_exc = exc
                continue

            _check_deadline(
                deadline,
                on_timeout=lambda c=candidate: _close_quietly(c),
            )
            raw_sock = candidate
            break

        if raw_sock is None:
            raise _TransportNetworkError(
                "Failed to establish TCP connection to OSV API."
            ) from last_exc

        _check_deadline(
            deadline,
            on_timeout=lambda: _close_quietly(raw_sock),
        )
        try:
            ssl_sock = self._ssl_context.wrap_socket(
                raw_sock,
                server_hostname=self._host,
                do_handshake_on_connect=False,
            )
        except ssl.SSLError as exc:
            _close_quietly(raw_sock)
            raise _TransportTlsError("TLS setup failed for OSV API.") from exc
        except OSError as exc:
            _close_quietly(raw_sock)
            raise _TransportNetworkError(
                "Socket error during TLS setup."
            ) from exc

        remaining = _check_deadline(
            deadline,
            on_timeout=lambda: _close_quietly(ssl_sock),
        )
        try:
            ssl_sock.settimeout(remaining)
            ssl_sock.do_handshake()
        except (TimeoutError, socket.timeout) as exc:
            _close_quietly(ssl_sock)
            raise _TransportTimeoutError(
                "Timed out during TLS handshake with OSV API."
            ) from exc
        except ssl.SSLError as exc:
            _close_quietly(ssl_sock)
            raise _TransportTlsError(
                "TLS handshake failed with OSV API."
            ) from exc
        except OSError as exc:
            _close_quietly(ssl_sock)
            raise _TransportNetworkError(
                "Network error during TLS handshake."
            ) from exc

        _check_deadline(
            deadline,
            on_timeout=lambda: _close_quietly(ssl_sock),
        )
        self._sock = ssl_sock
        return ssl_sock

    def _send_all(self, sock: Any, payload: bytes, deadline: float) -> None:
        view = memoryview(payload)
        sent = 0
        total = len(view)
        while sent < total:
            remaining = _check_deadline(deadline, on_timeout=self.close)
            try:
                sock.settimeout(remaining)
                chunk_sent = sock.send(view[sent:])
            except (TimeoutError, socket.timeout) as exc:
                self.close()
                raise _TransportTimeoutError(
                    "Timed out sending request to OSV API."
                ) from exc
            except ssl.SSLError as exc:
                self.close()
                raise _TransportTlsError(
                    "TLS error sending request to OSV API."
                ) from exc
            except OSError as exc:
                self.close()
                raise _TransportNetworkError(
                    "Network error sending request to OSV API."
                ) from exc

            _check_deadline(deadline, on_timeout=self.close)
            if chunk_sent <= 0:
                self.close()
                raise _TransportNetworkError(
                    "Socket closed while sending request to OSV API."
                )
            sent += int(chunk_sent)

    def request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        if method not in ("GET", "POST"):
            raise ValueError("Unsupported HTTP method.")
        if not path.startswith("/") or any(c in path for c in ("\r", "\n", "\x00")):
            raise ValueError("Invalid HTTP request path.")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive.")

        sock = self._ensure_connected(deadline)
        request_bytes = _build_http_request(
            method=method,
            host=self._host,
            path=path,
            headers=headers,
            body=body,
        )
        self._send_all(sock, request_bytes, deadline)

        sock_proxy = _DeadlineSocketProxy(
            sock,
            deadline=deadline,
            on_timeout=self.close,
            on_error=self.close,
        )
        response = http.client.HTTPResponse(sock_proxy, method=method)
        try:
            try:
                response.begin()
            except _TransportError:
                raise
            except (TimeoutError, socket.timeout) as exc:
                self.close()
                raise _TransportTimeoutError(
                    "Timed out reading OSV response headers."
                ) from exc
            except ssl.SSLError as exc:
                self.close()
                raise _TransportTlsError(
                    "TLS error reading OSV response headers."
                ) from exc
            except (http.client.HTTPException, OSError) as exc:
                self.close()
                raise _TransportNetworkError(
                    "Failed to parse OSV HTTP response headers."
                ) from exc

            _check_deadline(deadline, on_timeout=self.close)

            normalized_headers: dict[str, str] = {}
            for key, value in response.getheaders():
                normalized_headers[key.lower()] = value

            content_length_raw = normalized_headers.get("content-length")
            if content_length_raw is not None:
                try:
                    content_length = int(content_length_raw.strip())
                except ValueError as exc:
                    self.close()
                    raise _TransportNetworkError(
                        "Invalid Content-Length header from OSV API."
                    ) from exc
                if content_length < 0:
                    self.close()
                    raise _TransportNetworkError(
                        "Negative Content-Length header from OSV API."
                    )
                if content_length > max_response_bytes:
                    self.close()
                    raise _ResponseTooLargeError(
                        "OSV response Content-Length exceeded size limit."
                    )

            body_buf = bytearray()
            while True:
                _check_deadline(deadline, on_timeout=self.close)
                try:
                    chunk = response.read1(READ_CHUNK_SIZE)
                except _TransportError:
                    raise
                except (TimeoutError, socket.timeout) as exc:
                    self.close()
                    raise _TransportTimeoutError(
                        "Timed out reading OSV response body."
                    ) from exc
                except ssl.SSLError as exc:
                    self.close()
                    raise _TransportTlsError(
                        "TLS error reading OSV response body."
                    ) from exc
                except (http.client.HTTPException, OSError) as exc:
                    self.close()
                    raise _TransportNetworkError(
                        "Network error reading OSV response body."
                    ) from exc

                _check_deadline(deadline, on_timeout=self.close)
                if not chunk:
                    break
                if len(body_buf) + len(chunk) > max_response_bytes:
                    self.close()
                    raise _ResponseTooLargeError(
                        "OSV response body exceeded size limit."
                    )
                body_buf.extend(chunk)

            _check_deadline(deadline, on_timeout=self.close)
            status_code = int(response.status)
            will_close = bool(response.will_close)
        finally:
            try:
                response.close()
            except OSError:
                pass

        if will_close:
            self.close()

        _check_deadline(deadline, on_timeout=self.close)
        return HttpResponse(
            status=status_code,
            headers=normalized_headers,
            body=bytes(body_buf),
        )


def _build_http_request(
    *,
    method: str,
    host: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes | None,
) -> bytes:
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        "Connection: keep-alive",
    ]
    reserved = {"host", "connection", "content-length"}
    for raw_key, raw_value in headers.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            raise ValueError("HTTP header keys and values must be strings.")
        if any(c in raw_key for c in ("\r", "\n", "\x00", ":")) or any(
            c in raw_value for c in ("\r", "\n", "\x00")
        ):
            raise ValueError("Invalid characters in HTTP headers.")
        if raw_key.lower() in reserved:
            continue
        lines.append(f"{raw_key}: {raw_value}")

    if body is not None:
        lines.append(f"Content-Length: {len(body)}")

    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    return head if body is None else head + body


class OsvScanner:
    """Scanner adapter that queries api.osv.dev for lockfile vulnerabilities.

    Known limitation: External package-manager configuration files such as
    ``.npmrc``, ``.yarnrc.yml``, and ``pip.conf`` are not inspected in v1.
    """

    def __init__(
        self,
        transport: _OsvHttpTransport | None = None,
    ) -> None:
        if transport is not None and (
            not callable(getattr(transport, "request", None))
            or not callable(getattr(transport, "close", None))
        ):
            raise TypeError(
                "transport must implement request() and close() or be None."
            )
        self._injected_transport = transport

    @property
    def name(self) -> str:
        return SCANNER_NAME

    def is_available(self) -> bool:
        return True

    def scan(self, context: ScanContext) -> ScannerRunResult:
        deadline = time.monotonic() + context.timeout_seconds
        warnings: list[str] = []

        target_or_error = _validate_target_directory(context.target_path)
        if isinstance(target_or_error, str):
            return _failed_result(target_or_error, warnings)
        target = target_or_error

        if context.offline:
            warnings.append(
                "OSV scan skipped in offline mode because querying api.osv.dev "
                "requires network access."
            )
            return ScannerRunResult(
                scanner=SCANNER_NAME,
                status=ScannerStatus.SKIPPED,
                raw_findings=(),
                error=None,
                warnings=tuple(warnings),
            )

        if not self.is_available():
            return _failed_result(
                "OSV scanner prerequisites are unavailable.",
                warnings,
            )

        exclude_patterns = _extract_exclude_patterns(
            context.config.exclude,
            warnings,
        )

        lockfiles, discovery_error = _discover_lockfiles(
            target=target,
            exclude_patterns=exclude_patterns,
            max_file_size=context.config.max_file_size,
            warnings=warnings,
        )
        if discovery_error is not None:
            return _failed_result(discovery_error, warnings)

        if not lockfiles:
            warnings.append(
                "No supported dependency lockfiles found in target directory."
            )
            return ScannerRunResult(
                scanner=SCANNER_NAME,
                status=ScannerStatus.SUCCESS,
                raw_findings=(),
                error=None,
                warnings=tuple(warnings),
            )

        counters = _ParseCounters()
        parsed_entries: list[tuple[str, _ParsedDepEntry]] = []
        for lockfile_path, rel_posix in lockfiles:
            entries_or_error = _read_and_parse_lockfile(
                lockfile_path=lockfile_path,
                rel_posix=rel_posix,
                max_file_size=context.config.max_file_size,
                counters=counters,
            )
            if isinstance(entries_or_error, str):
                return _failed_result(entries_or_error, warnings)
            for entry in entries_or_error:
                parsed_entries.append((rel_posix, entry))

        _emit_parse_warnings(counters, warnings)

        canonical_deps = _normalize_and_deduplicate(parsed_entries)
        if not canonical_deps:
            warnings.append(
                "No pinned public-registry dependencies remained to query in OSV."
            )
            return ScannerRunResult(
                scanner=SCANNER_NAME,
                status=ScannerStatus.SUCCESS,
                raw_findings=(),
                error=None,
                warnings=tuple(warnings),
            )

        transport = (
            self._injected_transport
            if self._injected_transport is not None
            else _StdlibOsvTransport()
        )
        try:
            raw_findings, api_error = _query_osv_and_build_findings(
                canonical_deps=canonical_deps,
                transport=transport,
                deadline=deadline,
                total_timeout=context.timeout_seconds,
            )
        finally:
            try:
                transport.close()
            except OSError:
                pass

        if api_error is not None:
            return _failed_result(api_error, warnings)

        return ScannerRunResult(
            scanner=SCANNER_NAME,
            status=ScannerStatus.SUCCESS,
            raw_findings=tuple(raw_findings),
            error=None,
            warnings=tuple(warnings),
        )


def _failed_result(error: str, warnings: list[str]) -> ScannerRunResult:
    return ScannerRunResult(
        scanner=SCANNER_NAME,
        status=ScannerStatus.FAILED,
        raw_findings=(),
        error=error,
        warnings=tuple(warnings),
    )


def _validate_target_directory(target_path: Path) -> Path | str:
    try:
        target_stat = target_path.stat()
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except OSError:
        return "Unable to access target directory."

    if not stat.S_ISDIR(target_stat.st_mode):
        return "Target path must be a directory."

    try:
        resolved = target_path.resolve(strict=True)
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except (OSError, RuntimeError):
        return "Unable to resolve target directory."

    try:
        resolved_stat = resolved.stat()
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except OSError:
        return "Unable to access target directory."

    if not stat.S_ISDIR(resolved_stat.st_mode):
        return "Target path must be a directory."

    return resolved


def _extract_exclude_patterns(
    exclude: list[str],
    warnings: list[str],
) -> list[str]:
    patterns: list[str] = []
    skipped_blank = False
    for raw_pattern in exclude:
        stripped = raw_pattern.strip()
        if not stripped:
            skipped_blank = True
            continue
        patterns.append(stripped)
    if skipped_blank:
        warnings.append("Skipped blank exclude pattern in configuration.")
    return patterns


def _matches_exclude(rel_posix: str, patterns: list[str]) -> bool:
    name = PurePosixPath(rel_posix).name
    for raw_pattern in patterns:
        pattern = raw_pattern.rstrip("/") if raw_pattern != "/" else raw_pattern
        if not pattern:
            continue
        if rel_posix == pattern or rel_posix.startswith(pattern + "/"):
            return True
        if fnmatchcase(rel_posix, pattern):
            return True
        if "/" not in pattern and fnmatchcase(name, pattern):
            return True
        if pattern.startswith("**/") and fnmatchcase(rel_posix, pattern[3:]):
            return True
    return False


def _is_entry_junction(entry: os.DirEntry[str]) -> bool:
    is_junction_fn = getattr(entry, "is_junction", None)
    if callable(is_junction_fn):
        try:
            return bool(is_junction_fn())
        except OSError:
            return False
    os_isjunction = getattr(os.path, "isjunction", None)
    if callable(os_isjunction):
        try:
            return bool(os_isjunction(entry.path))
        except OSError:
            return False
    return False


def _is_dir_entry_safe(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_dir(follow_symlinks=True)
    except OSError:
        return False


def _discover_lockfiles(
    *,
    target: Path,
    exclude_patterns: list[str],
    max_file_size: int,
    warnings: list[str],
) -> tuple[list[tuple[Path, str]], str | None]:
    discovered: list[tuple[Path, str]] = []
    skipped_symlinks = 0
    skipped_oversized = 0

    stack: list[Path] = [target]
    while stack:
        current_dir = stack.pop()
        try:
            with os.scandir(current_dir) as entries_iter:
                entries = list(entries_iter)
        except PermissionError:
            return [], "Permission denied scanning target directory."
        except OSError:
            return [], "Filesystem error scanning target directory."

        for entry in entries:
            entry_path = Path(entry.path)
            rel_posix = entry_path.relative_to(target).as_posix()

            try:
                is_symlink = entry.is_symlink() or _is_entry_junction(entry)
            except OSError:
                return [], "Filesystem error inspecting directory entry."

            if is_symlink:
                if (
                    entry.name in SUPPORTED_LOCKFILE_NAMES
                    or _is_dir_entry_safe(entry)
                ):
                    skipped_symlinks += 1
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                return [], "Filesystem error inspecting directory entry."

            if is_dir:
                if entry.name in _SKIP_DIRECTORY_NAMES:
                    continue
                if _matches_exclude(rel_posix, exclude_patterns):
                    continue
                stack.append(entry_path)
                continue

            if entry.name not in SUPPORTED_LOCKFILE_NAMES:
                continue
            if _matches_exclude(rel_posix, exclude_patterns):
                continue

            try:
                lstat_res = entry_path.lstat()
            except PermissionError:
                return [], "Permission denied inspecting lockfile."
            except OSError:
                return [], "Filesystem error inspecting lockfile."

            if stat.S_ISLNK(lstat_res.st_mode):
                skipped_symlinks += 1
                continue
            if not stat.S_ISREG(lstat_res.st_mode):
                continue
            if lstat_res.st_size > max_file_size:
                skipped_oversized += 1
                continue

            discovered.append((entry_path, rel_posix))

    if skipped_symlinks > 0:
        warnings.append(
            f"Skipped {skipped_symlinks} symlinked lockfile or directory entry(s)."
        )
    if skipped_oversized > 0:
        warnings.append(
            f"Skipped {skipped_oversized} lockfile(s) exceeding max_file_size."
        )

    discovered.sort(key=lambda item: item[1])
    return discovered, None


def _read_and_parse_lockfile(
    *,
    lockfile_path: Path,
    rel_posix: str,
    max_file_size: int,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry] | str:
    try:
        with lockfile_path.open("rb") as handle:
            raw_bytes = handle.read(max_file_size + 1)
    except PermissionError:
        return f"Permission denied reading lockfile '{rel_posix}'."
    except OSError:
        return f"Unable to read lockfile '{rel_posix}'."

    if len(raw_bytes) > max_file_size:
        return (
            f"Lockfile '{rel_posix}' exceeded max_file_size while reading."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return f"Lockfile '{rel_posix}' is not valid UTF-8."

    filename = lockfile_path.name
    try:
        if filename == "requirements.txt":
            return _parse_requirements_txt(text, counters)
        if filename == "poetry.lock":
            return _parse_poetry_lock(text, counters)
        if filename == "uv.lock":
            return _parse_uv_lock(text, counters)
        if filename == "package-lock.json":
            return _parse_package_lock_json(text, counters)
        if filename == "pnpm-lock.yaml":
            return _parse_pnpm_lock_yaml(text, counters)
        if filename == "yarn.lock":
            return _parse_yarn_lock(text, counters)
    except RecursionError:
        return f"Invalid lockfile '{rel_posix}': excessive nesting depth."
    except _LockfileParseError as exc:
        return f"Invalid lockfile '{rel_posix}': {exc}"

    return f"Unsupported lockfile '{rel_posix}'."


def _emit_parse_warnings(
    counters: _ParseCounters,
    warnings: list[str],
) -> None:
    if counters.skipped_requirements_source_files > 0:
        warnings.append(
            f"Skipped {counters.skipped_requirements_source_files} "
            "requirements.txt file(s) containing custom index options or "
            "nested -r/-c directives."
        )
    if counters.skipped_unpinned > 0:
        warnings.append(
            f"Skipped {counters.skipped_unpinned} unpinned or range-pinned "
            "dependency entry(s)."
        )
    if counters.skipped_non_registry > 0:
        warnings.append(
            f"Skipped {counters.skipped_non_registry} non-registry, local, "
            "editable, or VCS dependency entry(s)."
        )
    if counters.skipped_custom_registry > 0:
        warnings.append(
            f"Skipped {counters.skipped_custom_registry} custom/private "
            "registry dependency entry(s)."
        )
    if counters.stripped_markers > 0:
        warnings.append(
            f"Ignored PEP 508 environment markers on "
            f"{counters.stripped_markers} requirement entry(s)."
        )


# ---------------------------------------------------------------------------
# requirements.txt parser
# ---------------------------------------------------------------------------


def _split_quoted_tokens(line: str) -> list[str]:
    tokens: list[str] = []
    current: list[str] = []
    in_quote: str | None = None
    in_token = False

    for ch in line:
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            else:
                current.append(ch)
            continue

        if ch in ('"', "'"):
            in_quote = ch
            in_token = True
        elif ch.isspace():
            if in_token:
                tokens.append("".join(current))
                current.clear()
                in_token = False
        else:
            current.append(ch)
            in_token = True

    if in_quote is not None:
        raise _LockfileParseError("unclosed quote in requirements.txt.")

    if in_token:
        tokens.append("".join(current))

    return tokens


def _strip_req_comment(line: str) -> str:
    """Strip inline comments preceded by whitespace while keeping #egg= fragments."""
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _join_continuation_lines(text: str) -> list[tuple[int, str]]:
    if text.startswith("\ufeff"):
        text = text[1:]

    raw_lines = text.splitlines()
    logical_lines: list[tuple[int, str]] = []
    idx = 0
    total = len(raw_lines)

    while idx < total:
        line = raw_lines[idx]
        # Full-line comments never continue onto the next physical line,
        # matching pip's join_lines() behavior.
        if _FULL_LINE_COMMENT_RE.match(line):
            idx += 1
            continue

        start_line = idx + 1
        acc = line
        while acc.endswith("\\"):
            acc = acc[:-1]
            if idx + 1 >= total:
                break
            next_line = raw_lines[idx + 1]
            if _FULL_LINE_COMMENT_RE.match(next_line):
                break
            idx += 1
            acc += next_line
        logical_lines.append((start_line, acc))
        idx += 1

    return logical_lines


def _is_source_or_include_token(token: str) -> bool:
    if token in _REQ_SOURCE_VALUE_OPTS or token in _REQ_INCLUDE_VALUE_OPTS:
        return True
    if token == "--no-index":
        return True
    if token.startswith(_REQ_SOURCE_PREFIX_OPTS) or token.startswith(
        _REQ_INCLUDE_PREFIX_OPTS
    ):
        return True
    for short_flag in ("-i", "-f", "-r", "-c"):
        if token.startswith(short_flag) and len(token) > 2:
            return True
    return False


def _strip_inline_req_options(tokens: list[str]) -> tuple[list[str], bool]:
    kept: list[str] = []
    idx = 0
    saw_editable = False

    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-e", "--editable") or tok.startswith("--editable="):
            saw_editable = True
            return [], saw_editable
        if tok.startswith("-e") and len(tok) > 2:
            saw_editable = True
            return [], saw_editable

        if tok in _REQ_INLINE_VALUE_OPTS:
            if idx + 1 >= len(tokens):
                raise _LockfileParseError(
                    "missing value for inline requirement option."
                )
            idx += 2
            continue
        if tok.startswith(_REQ_INLINE_PREFIX_OPTS):
            idx += 1
            continue

        kept.append(tok)
        idx += 1

    return kept, saw_editable


def _is_standalone_non_source_option(tokens: list[str]) -> bool:
    first = tokens[0]
    if first in _REQ_STANDALONE_FLAG_OPTS:
        return True
    if first in _REQ_GLOBAL_VALUE_OPTS:
        return True
    for opt in _REQ_GLOBAL_VALUE_OPTS:
        if opt.startswith("--") and first.startswith(opt + "="):
            return True
    return False


def _is_non_registry_requirement(spec_text: str) -> bool:
    if "@" in spec_text:
        left, _at, right = spec_text.partition("@")
        if not left.strip() or not right.strip():
            raise _LockfileParseError("malformed direct URL requirement.")
        return True
    lowered = spec_text.lower()
    if lowered.startswith(_NON_REGISTRY_PREFIXES):
        return True
    if spec_text.startswith(_LOCAL_PATH_PREFIXES):
        return True
    if len(spec_text) >= 3 and spec_text[0].isalpha() and spec_text[1:3] in (
        ":/",
        ":\\",
    ):
        return True
    if "://" in spec_text:
        return True
    if lowered.endswith(_ARCHIVE_SUFFIXES):
        return True
    return False


def _parse_requirements_txt(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    logical_lines = _join_continuation_lines(text)
    tokenized_lines: list[tuple[int, list[str]]] = []
    has_source_or_include = False

    for line_no, raw_line in logical_lines:
        cleaned = _strip_req_comment(raw_line).strip()
        if not cleaned:
            continue
        tokens = _split_quoted_tokens(cleaned)
        if not tokens:
            continue
        for tok in tokens:
            if _is_source_or_include_token(tok):
                has_source_or_include = True
        tokenized_lines.append((line_no, tokens))

    if has_source_or_include:
        counters.skipped_requirements_source_files += 1
        return []

    entries: list[_ParsedDepEntry] = []
    for line_no, tokens in tokenized_lines:
        if _is_standalone_non_source_option(tokens):
            continue

        stripped_tokens, saw_editable = _strip_inline_req_options(tokens)
        if saw_editable:
            counters.skipped_non_registry += 1
            continue
        if not stripped_tokens:
            continue

        req_expr = " ".join(stripped_tokens).strip()
        if req_expr.startswith("-"):
            counters.skipped_non_registry += 1
            continue

        if ";" in req_expr:
            before_semi, _marker = req_expr.split(";", 1)
            counters.stripped_markers += 1
            spec_part = before_semi.strip()
        else:
            spec_part = req_expr

        if not spec_part:
            raise _LockfileParseError("empty requirement before marker.")

        if _is_non_registry_requirement(spec_part):
            counters.skipped_non_registry += 1
            continue

        match = _PEP508_REQ_RE.fullmatch(spec_part)
        if match is None:
            raise _LockfileParseError("malformed requirement specification.")

        raw_name, _extras, version_spec = match.groups()
        version_spec = version_spec.strip()
        if not version_spec:
            counters.skipped_unpinned += 1
            continue

        pin_match = _EXACT_PIN_RE.fullmatch(version_spec)
        if pin_match is None:
            if any(
                op in version_spec
                for op in (">=", "<=", "~=", "!=", ">", "<", ",")
            ):
                counters.skipped_unpinned += 1
                continue
            raise _LockfileParseError("unsupported requirement version syntax.")

        op, version = pin_match.groups()
        if op == "==":
            if _PEP440_WILDCARD_RE.fullmatch(version) is not None:
                counters.skipped_unpinned += 1
                continue
            if _PEP440_VERSION_RE.fullmatch(version) is None:
                raise _LockfileParseError(
                    "unsupported requirement version syntax."
                )
        else:
            if _ARBITRARY_PIN_VERSION_RE.fullmatch(version) is None:
                raise _LockfileParseError(
                    "unsupported requirement version syntax."
                )

        entries.append(
            _ParsedDepEntry(
                ecosystem="PyPI",
                raw_name=raw_name,
                version=version,
                line=line_no,
            )
        )

    return entries


# ---------------------------------------------------------------------------
# poetry.lock parser
# ---------------------------------------------------------------------------


def _parse_poetry_lock(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    try:
        parsed: Any = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise _LockfileParseError(
            "malformed or excessively nested TOML in poetry.lock."
        ) from exc

    if not isinstance(parsed, dict):
        raise _LockfileParseError("poetry.lock root must be a table.")

    metadata = parsed.get("metadata")
    if not isinstance(metadata, dict):
        raise _LockfileParseError("poetry.lock missing metadata table.")

    lock_version = metadata.get("lock-version")
    if (
        not isinstance(lock_version, str)
        or lock_version not in SUPPORTED_POETRY_LOCK_VERSIONS
    ):
        raise _LockfileParseError("unsupported poetry.lock lock-version.")

    packages = parsed.get("package", [])
    if not isinstance(packages, list) or not all(
        isinstance(item, dict) for item in packages
    ):
        raise _LockfileParseError("poetry.lock 'package' must be a list of tables.")

    entries: list[_ParsedDepEntry] = []
    for pkg in packages:
        name = pkg.get("name")
        version = pkg.get("version")
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(version, str)
            or not version.strip()
        ):
            raise _LockfileParseError(
                "poetry.lock package missing valid name or version."
            )

        source = pkg.get("source")
        if source is not None:
            if not isinstance(source, dict):
                raise _LockfileParseError(
                    "poetry.lock package source must be a table."
                )
            src_type = source.get("type")
            if not isinstance(src_type, str) or not src_type.strip():
                raise _LockfileParseError(
                    "poetry.lock package source missing type."
                )
            if src_type in {"git", "url", "file", "directory"}:
                counters.skipped_non_registry += 1
                continue
            counters.skipped_custom_registry += 1
            continue

        entries.append(
            _ParsedDepEntry(
                ecosystem="PyPI",
                raw_name=name.strip(),
                version=version.strip(),
                line=None,
            )
        )

    return entries


# ---------------------------------------------------------------------------
# uv.lock parser
# ---------------------------------------------------------------------------


def _parse_uv_lock(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    try:
        parsed: Any = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise _LockfileParseError(
            "malformed or excessively nested TOML in uv.lock."
        ) from exc

    if not isinstance(parsed, dict):
        raise _LockfileParseError("uv.lock root must be a table.")

    version = parsed.get("version")
    if isinstance(version, bool) or version != 1:
        raise _LockfileParseError("unsupported uv.lock version.")

    packages = parsed.get("package", [])
    if not isinstance(packages, list) or not all(
        isinstance(item, dict) for item in packages
    ):
        raise _LockfileParseError("uv.lock 'package' must be a list of tables.")

    entries: list[_ParsedDepEntry] = []
    for pkg in packages:
        name = pkg.get("name")
        if not isinstance(name, str) or not name.strip():
            raise _LockfileParseError("uv.lock package missing valid name.")

        source = pkg.get("source")
        if source is None:
            counters.skipped_non_registry += 1
            continue
        if not isinstance(source, dict):
            raise _LockfileParseError("uv.lock package source must be a table.")

        if any(
            key in source
            for key in (
                "virtual",
                "editable",
                "directory",
                "path",
                "git",
                "url",
            )
        ):
            counters.skipped_non_registry += 1
            continue

        if "registry" not in source:
            counters.skipped_non_registry += 1
            continue

        registry_url = source["registry"]
        if not isinstance(registry_url, str) or not registry_url.strip():
            raise _LockfileParseError("uv.lock registry URL must be a string.")

        split_url = urllib.parse.urlsplit(registry_url.strip())
        if (
            split_url.scheme.lower() != "https"
            or (split_url.hostname or "").lower() not in PUBLIC_PYPI_REGISTRY_HOSTS
        ):
            counters.skipped_custom_registry += 1
            continue

        pkg_ver = pkg.get("version")
        if not isinstance(pkg_ver, str) or not pkg_ver.strip():
            raise _LockfileParseError(
                "uv.lock registry package missing valid version."
            )

        entries.append(
            _ParsedDepEntry(
                ecosystem="PyPI",
                raw_name=name.strip(),
                version=pkg_ver.strip(),
                line=None,
            )
        )

    return entries


# ---------------------------------------------------------------------------
# package-lock.json parser
# ---------------------------------------------------------------------------


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _check_npm_resolved_url(
    resolved: Any,
    counters: _ParseCounters,
) -> bool:
    if resolved is None:
        return True
    if not isinstance(resolved, str):
        raise _LockfileParseError("resolved field must be a string.")
    stripped = resolved.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if lowered.startswith(("file:", "git:", "git+", "ssh://")):
        counters.skipped_non_registry += 1
        return False
    split_url = urllib.parse.urlsplit(stripped)
    if split_url.scheme.lower() not in ("http", "https"):
        counters.skipped_non_registry += 1
        return False
    host = (split_url.hostname or "").lower()
    if split_url.scheme.lower() != "https" or host not in PUBLIC_NPM_REGISTRY_HOSTS:
        counters.skipped_custom_registry += 1
        return False
    return True


def _resolve_npm_alias_version(
    default_name: str,
    version: str,
    counters: _ParseCounters,
) -> tuple[str, str] | None:
    stripped = version.strip()
    if not stripped:
        raise _LockfileParseError("package version cannot be empty.")

    if stripped.lower().startswith("npm:"):
        target = stripped[4:].strip()
        real_name, sep, real_ver = target.rpartition("@")
        if not sep or not real_name or not real_ver:
            counters.skipped_non_registry += 1
            return None
        if real_ver.lower().startswith(_NON_REGISTRY_PREFIXES):
            counters.skipped_non_registry += 1
            return None
        return real_name, real_ver

    if stripped.lower().startswith(_NON_REGISTRY_PREFIXES):
        counters.skipped_non_registry += 1
        return None

    return default_name, stripped


def _parse_package_lock_v1_tree(
    deps: Any,
    *,
    depth: int,
    entries: list[_ParsedDepEntry],
    counters: _ParseCounters,
) -> None:
    if depth > MAX_JSON_TREE_DEPTH:
        raise _LockfileParseError(
            "package-lock.json dependency nesting exceeds safe depth."
        )
    if not isinstance(deps, dict):
        raise _LockfileParseError(
            "package-lock.json dependencies must be a JSON object."
        )

    for pkg_name, meta in deps.items():
        if not isinstance(pkg_name, str) or not pkg_name.strip():
            raise _LockfileParseError(
                "package-lock.json dependency name must be a non-empty string."
            )
        if not isinstance(meta, dict):
            raise _LockfileParseError(
                "package-lock.json dependency entry must be a JSON object."
            )

        version = meta.get("version")
        if not isinstance(version, str) or not version.strip():
            raise _LockfileParseError(
                "package-lock.json dependency missing version."
            )

        if _check_npm_resolved_url(meta.get("resolved"), counters):
            resolved_pair = _resolve_npm_alias_version(
                pkg_name.strip(),
                version,
                counters,
            )
            if resolved_pair is not None:
                real_name, real_ver = resolved_pair
                entries.append(
                    _ParsedDepEntry(
                        ecosystem="npm",
                        raw_name=real_name,
                        version=real_ver,
                        line=None,
                    )
                )

        if "dependencies" in meta:
            _parse_package_lock_v1_tree(
                meta["dependencies"],
                depth=depth + 1,
                entries=entries,
                counters=counters,
            )


def _parse_package_lock_json(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    try:
        parsed: Any = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise _LockfileParseError(
            "malformed or excessively nested JSON in package-lock.json."
        ) from exc

    if not isinstance(parsed, dict):
        raise _LockfileParseError("package-lock.json root must be an object.")

    lock_version = parsed.get("lockfileVersion")
    if isinstance(lock_version, bool) or lock_version not in (1, 2, 3):
        raise _LockfileParseError(
            "unsupported package-lock.json lockfileVersion."
        )

    entries: list[_ParsedDepEntry] = []
    if lock_version == 1:
        deps = parsed.get("dependencies", {})
        _parse_package_lock_v1_tree(
            deps,
            depth=0,
            entries=entries,
            counters=counters,
        )
        return entries

    packages = parsed.get("packages")
    if not isinstance(packages, dict):
        raise _LockfileParseError(
            "package-lock.json v2/v3 missing packages object."
        )

    for pkg_path, meta in packages.items():
        if not isinstance(pkg_path, str) or not isinstance(meta, dict):
            raise _LockfileParseError(
                "package-lock.json packages entry must be an object."
            )
        if pkg_path == "":
            continue
        if meta.get("link") is True or "node_modules/" not in pkg_path:
            counters.skipped_non_registry += 1
            continue

        explicit_name = meta.get("name")
        if isinstance(explicit_name, str) and explicit_name.strip():
            pkg_name = explicit_name.strip()
        else:
            pkg_name = pkg_path.rsplit("node_modules/", 1)[1].strip()
            if not pkg_name:
                raise _LockfileParseError(
                    "unable to extract package name from package-lock.json key."
                )

        if not _check_npm_resolved_url(meta.get("resolved"), counters):
            continue

        version = meta.get("version")
        if not isinstance(version, str) or not version.strip():
            raise _LockfileParseError(
                "package-lock.json package entry missing version."
            )

        resolved_pair = _resolve_npm_alias_version(pkg_name, version, counters)
        if resolved_pair is not None:
            real_name, real_ver = resolved_pair
            entries.append(
                _ParsedDepEntry(
                    ecosystem="npm",
                    raw_name=real_name,
                    version=real_ver,
                    line=None,
                )
            )

    return entries


# ---------------------------------------------------------------------------
# pnpm-lock.yaml parser
# ---------------------------------------------------------------------------


def _normalize_pnpm_lockfile_version(raw_ver: Any) -> str | None:
    if isinstance(raw_ver, bool) or raw_ver is None:
        return None
    if isinstance(raw_ver, float):
        text = str(raw_ver)
    elif isinstance(raw_ver, str):
        text = raw_ver.strip()
    else:
        return None
    return text if text in SUPPORTED_PNPM_LOCKFILE_VERSIONS else None


def _strip_public_pnpm_host_prefix(key: str) -> tuple[str, bool]:
    for host in PUBLIC_NPM_REGISTRY_HOSTS:
        prefix = host + "/"
        if key.startswith(prefix):
            return key[len(prefix) :], True
    return key, False


def _is_valid_npm_name_structure(name: str) -> bool:
    if not name or name.endswith("/"):
        return False
    if name.startswith("@"):
        parts = name.split("/")
        return len(parts) == 2 and len(parts[0]) > 1 and len(parts[1]) > 0
    return "/" not in name


def _check_pnpm_resolution(
    entry: dict[str, Any],
    counters: _ParseCounters,
) -> bool:
    res = entry.get("resolution")
    if res is None:
        return True
    if not isinstance(res, dict):
        raise _LockfileParseError("pnpm resolution must be a mapping.")

    res_type = res.get("type")
    if res_type is not None:
        if not isinstance(res_type, str):
            raise _LockfileParseError("pnpm resolution.type must be a string.")
        if res_type in {"directory", "git"}:
            counters.skipped_non_registry += 1
        else:
            counters.skipped_custom_registry += 1
        return False

    tarball = res.get("tarball")
    if tarball is not None:
        if not isinstance(tarball, str) or not tarball.strip():
            raise _LockfileParseError(
                "pnpm resolution.tarball must be a non-empty string."
            )
        split_url = urllib.parse.urlsplit(tarball.strip())
        host = (split_url.hostname or "").lower()
        if (
            split_url.scheme.lower() != "https"
            or host not in PUBLIC_NPM_REGISTRY_HOSTS
        ):
            counters.skipped_custom_registry += 1
            return False

    return True


def _extract_explicit_pnpm_name_version(
    entry: dict[str, Any],
    counters: _ParseCounters,
    *,
    label: str,
) -> tuple[bool, tuple[str, str] | None]:
    explicit_name = entry.get("name")
    explicit_ver = entry.get("version")
    if isinstance(explicit_name, str) and isinstance(explicit_ver, str):
        cleaned_name = explicit_name.strip()
        cleaned_ver = explicit_ver.strip()
        if cleaned_name and cleaned_ver:
            if not _is_valid_npm_name_structure(cleaned_name):
                raise _LockfileParseError(
                    f"invalid explicit package name in {label} entry."
                )
            if cleaned_ver.lower().startswith(_NON_REGISTRY_PREFIXES):
                counters.skipped_non_registry += 1
                return True, None
            return True, (cleaned_name, cleaned_ver)
    return False, None


def _parse_pnpm_v5_key(
    key: str,
    entry: dict[str, Any],
    counters: _ParseCounters,
) -> tuple[str, str] | None:
    if key.lower().startswith(_NON_REGISTRY_PREFIXES):
        counters.skipped_non_registry += 1
        return None

    stripped_key, had_public_host = _strip_public_pnpm_host_prefix(key)
    if key.startswith("/"):
        body = key[1:]
    elif had_public_host:
        body = stripped_key
    else:
        counters.skipped_custom_registry += 1
        return None

    parts = body.split("/")
    if body.startswith("@"):
        if len(parts) != 3:
            counters.skipped_non_registry += 1
            return None
        name = f"{parts[0]}/{parts[1]}"
        raw_ver = parts[2]
    else:
        if len(parts) != 2:
            counters.skipped_non_registry += 1
            return None
        name = parts[0]
        raw_ver = parts[1]

    has_explicit, explicit_pair = _extract_explicit_pnpm_name_version(
        entry, counters, label="pnpm v5"
    )
    if has_explicit:
        return explicit_pair

    if not _is_valid_npm_name_structure(name):
        raise _LockfileParseError("invalid package name in pnpm v5 key.")

    version = raw_ver.split("_", 1)[0].split("(", 1)[0].strip()
    if not version:
        raise _LockfileParseError("invalid version in pnpm v5 key.")
    return name, version


def _parse_pnpm_v6_key(
    key: str,
    entry: dict[str, Any],
    counters: _ParseCounters,
) -> tuple[str, str] | None:
    if key.lower().startswith(_NON_REGISTRY_PREFIXES):
        counters.skipped_non_registry += 1
        return None

    stripped_key, had_public_host = _strip_public_pnpm_host_prefix(key)
    if key.startswith("/"):
        body = key[1:]
    elif had_public_host:
        body = stripped_key
    else:
        counters.skipped_custom_registry += 1
        return None

    core = body.split("(", 1)[0]
    name, sep, version = core.rpartition("@")
    if not sep or not name or not version.strip():
        raise _LockfileParseError("malformed pnpm v6 package key.")
    if version.lower().startswith(_NON_REGISTRY_PREFIXES):
        counters.skipped_non_registry += 1
        return None

    has_explicit, explicit_pair = _extract_explicit_pnpm_name_version(
        entry, counters, label="pnpm v6"
    )
    if has_explicit:
        return explicit_pair

    if not _is_valid_npm_name_structure(name):
        raise _LockfileParseError("malformed pnpm v6 package key.")
    return name, version.strip()


def _parse_pnpm_v9_key(
    key: str,
    entry: dict[str, Any],
    counters: _ParseCounters,
) -> tuple[str, str] | None:
    if key.lower().startswith(_NON_REGISTRY_PREFIXES):
        counters.skipped_non_registry += 1
        return None

    body, had_public_host = _strip_public_pnpm_host_prefix(key)
    if body.startswith("/"):
        raise _LockfileParseError("unexpected leading slash in pnpm v9 key.")

    core = body.split("(", 1)[0]
    name, sep, spec = core.rpartition("@")
    if not sep or not name or not spec.strip():
        raise _LockfileParseError("malformed pnpm v9 package key.")

    if not had_public_host and "/" in name and not name.startswith("@"):
        counters.skipped_custom_registry += 1
        return None

    if spec.lower().startswith(_NON_REGISTRY_PREFIXES + ("jsr:",)):
        counters.skipped_non_registry += 1
        return None

    has_explicit, explicit_pair = _extract_explicit_pnpm_name_version(
        entry, counters, label="pnpm v9"
    )
    if has_explicit:
        return explicit_pair

    if not _is_valid_npm_name_structure(name):
        raise _LockfileParseError("invalid package name in pnpm v9 key.")

    return name, spec.strip()


def _parse_pnpm_lock_yaml(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    try:
        parsed: Any = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        raise _LockfileParseError(
            "malformed or excessively nested YAML in pnpm-lock.yaml."
        ) from exc

    if not isinstance(parsed, dict):
        raise _LockfileParseError("pnpm-lock.yaml root must be a mapping.")

    lock_ver = _normalize_pnpm_lockfile_version(parsed.get("lockfileVersion"))
    if lock_ver is None:
        raise _LockfileParseError(
            "unsupported pnpm-lock.yaml lockfileVersion."
        )

    packages = parsed.get("packages")
    if packages is None:
        return []
    if not isinstance(packages, dict):
        raise _LockfileParseError("pnpm-lock.yaml 'packages' must be a mapping.")

    entries: list[_ParsedDepEntry] = []
    for key, entry in packages.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            raise _LockfileParseError(
                "pnpm-lock.yaml package entries must be mappings."
            )
        if not _check_pnpm_resolution(entry, counters):
            continue

        if lock_ver in {"5.3", "5.4"}:
            parsed_pair = _parse_pnpm_v5_key(key, entry, counters)
        elif lock_ver in {"6.0", "6.1"}:
            parsed_pair = _parse_pnpm_v6_key(key, entry, counters)
        else:
            parsed_pair = _parse_pnpm_v9_key(key, entry, counters)

        if parsed_pair is None:
            continue

        pkg_name, pkg_ver = parsed_pair
        entries.append(
            _ParsedDepEntry(
                ecosystem="npm",
                raw_name=pkg_name,
                version=pkg_ver,
                line=None,
            )
        )

    return entries


# ---------------------------------------------------------------------------
# yarn.lock parser (Classic v1 + Berry YAML)
# ---------------------------------------------------------------------------


def _has_yarn_v1_header(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        return stripped == "# yarn lockfile v1"
    return False


def _unquote_yarn_v1_value(raw: str) -> str:
    stripped = raw.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        inner = stripped[1:-1]
        unescaped: list[str] = []
        idx = 0
        while idx < len(inner):
            ch = inner[idx]
            if ch == "\\":
                if idx + 1 >= len(inner):
                    raise _LockfileParseError(
                        "dangling escape in yarn.lock v1 quoted value."
                    )
                next_ch = inner[idx + 1]
                if next_ch in ('"', "\\"):
                    unescaped.append(next_ch)
                    idx += 2
                    continue
                unescaped.append(ch)
            elif ch == '"':
                raise _LockfileParseError(
                    "unescaped quote inside yarn.lock v1 quoted value."
                )
            else:
                unescaped.append(ch)
            idx += 1
        return "".join(unescaped)
    if '"' in stripped:
        raise _LockfileParseError("malformed quoted value in yarn.lock v1.")
    return stripped


def _split_yarn_v1_selectors(header: str) -> list[str]:
    raw_selectors: list[str] = []
    current: list[str] = []
    in_quote = False
    escaped = False

    for ch in header:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            current.append(ch)
            continue
        if ch == '"':
            in_quote = not in_quote
            current.append(ch)
        elif ch == "," and not in_quote:
            token = "".join(current).strip()
            if not token:
                raise _LockfileParseError("empty selector in yarn.lock v1.")
            raw_selectors.append(token)
            current.clear()
        else:
            current.append(ch)

    if escaped or in_quote:
        raise _LockfileParseError("unclosed quote in yarn.lock v1 header.")

    tail = "".join(current).strip()
    if not tail:
        raise _LockfileParseError("empty selector in yarn.lock v1.")
    raw_selectors.append(tail)

    return [_unquote_yarn_v1_value(sel) for sel in raw_selectors]


def _parse_yarn_classic_v1(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    lines = text.splitlines()
    blocks: list[tuple[int, str, list[str]]] = []
    current_header: str | None = None
    current_start_line = 0
    current_body: list[str] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            if current_header is not None:
                blocks.append((current_start_line, current_header, current_body))
            if not stripped.endswith(":"):
                raise _LockfileParseError(
                    "malformed block header in yarn.lock v1."
                )
            current_header = stripped[:-1].strip()
            current_start_line = idx
            current_body = []
        else:
            if current_header is None:
                raise _LockfileParseError(
                    "unexpected indentation before block header in yarn.lock v1."
                )
            current_body.append(raw_line)

    if current_header is not None:
        blocks.append((current_start_line, current_header, current_body))

    entries: list[_ParsedDepEntry] = []
    for line_no, header, body_lines in blocks:
        selectors = _split_yarn_v1_selectors(header)
        selector_names: list[str] = []
        non_registry_selector = False

        for selector in selectors:
            name, sep, spec = selector.rpartition("@")
            if not sep or not name:
                raise _LockfileParseError(
                    "malformed selector in yarn.lock v1."
                )
            spec_lower = spec.strip().lower()
            if spec_lower.startswith("npm:"):
                target_spec = spec.strip()[4:]
                real_name, target_sep, _target_ver = target_spec.rpartition("@")
                if not target_sep or not real_name:
                    non_registry_selector = True
                    break
                selector_names.append(real_name)
            elif spec_lower.startswith(_NON_REGISTRY_PREFIXES):
                non_registry_selector = True
                break
            else:
                selector_names.append(name)

        version_val: str | None = None
        resolved_val: str | None = None
        in_subblock = False

        for body_line in body_lines:
            indent = len(body_line) - len(body_line.lstrip(" "))
            stripped = body_line.strip()
            if indent <= 2:
                in_subblock = False
                if stripped.endswith(":"):
                    in_subblock = True
                    continue
                parts = stripped.split(None, 1)
                if len(parts) != 2:
                    raise _LockfileParseError(
                        "malformed key-value line in yarn.lock v1."
                    )
                field_key, raw_field_val = parts
                if field_key == "version":
                    version_val = _unquote_yarn_v1_value(raw_field_val)
                elif field_key == "resolved":
                    resolved_val = _unquote_yarn_v1_value(raw_field_val)
            else:
                if not in_subblock:
                    raise _LockfileParseError(
                        "unexpected nested indentation in yarn.lock v1."
                    )

        if not version_val:
            raise _LockfileParseError(
                "missing version field in yarn.lock v1 block."
            )

        if non_registry_selector:
            counters.skipped_non_registry += 1
            continue

        if resolved_val is None or not resolved_val.strip():
            counters.skipped_non_registry += 1
            continue

        if not _check_npm_resolved_url(resolved_val, counters):
            continue

        entries.append(
            _ParsedDepEntry(
                ecosystem="npm",
                raw_name=selector_names[0],
                version=version_val,
                line=line_no,
            )
        )

    return entries


def _split_yarn_berry_resolution(resolution: str) -> tuple[str, str] | None:
    res = resolution.strip()
    if res.startswith("@"):
        slash_idx = res.find("/")
        if slash_idx <= 1:
            return None
        at_idx = res.find("@", slash_idx + 1)
    else:
        at_idx = res.find("@")

    if at_idx <= 0 or at_idx >= len(res) - 1:
        return None
    return res[:at_idx], res[at_idx + 1 :]


def _parse_yarn_berry(
    parsed: dict[Any, Any],
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    metadata = parsed.get("__metadata")
    if not isinstance(metadata, dict):
        raise _LockfileParseError("yarn.lock missing __metadata mapping.")

    berry_version = metadata.get("version")
    if (
        isinstance(berry_version, bool)
        or not isinstance(berry_version, int)
        or berry_version not in SUPPORTED_YARN_BERRY_VERSIONS
    ):
        raise _LockfileParseError("unsupported Yarn Berry lockfile version.")

    entries: list[_ParsedDepEntry] = []
    for key, entry in parsed.items():
        if key == "__metadata":
            continue
        if not isinstance(key, str) or not isinstance(entry, dict):
            raise _LockfileParseError(
                "Yarn Berry entry must be a mapping."
            )

        version = entry.get("version")
        resolution = entry.get("resolution")
        if (
            not isinstance(version, str)
            or not version.strip()
            or not isinstance(resolution, str)
            or not resolution.strip()
        ):
            raise _LockfileParseError(
                "Yarn Berry entry missing version or resolution."
            )

        split_res = _split_yarn_berry_resolution(resolution)
        if split_res is None:
            raise _LockfileParseError(
                "malformed resolution in Yarn Berry entry."
            )

        pkg_name, protocol_rest = split_res
        if not protocol_rest.startswith("npm:"):
            counters.skipped_non_registry += 1
            continue

        if not _is_valid_npm_name_structure(pkg_name):
            raise _LockfileParseError(
                "invalid package name in Yarn Berry resolution."
            )

        entries.append(
            _ParsedDepEntry(
                ecosystem="npm",
                raw_name=pkg_name,
                version=version.strip(),
                line=None,
            )
        )

    return entries


def _parse_yarn_lock(
    text: str,
    counters: _ParseCounters,
) -> list[_ParsedDepEntry]:
    if _has_yarn_v1_header(text):
        return _parse_yarn_classic_v1(text, counters)

    try:
        parsed: Any = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        raise _LockfileParseError(
            "unrecognized, malformed, or excessively nested yarn.lock."
        ) from exc

    if not isinstance(parsed, dict) or "__metadata" not in parsed:
        raise _LockfileParseError("unrecognized yarn.lock format.")

    return _parse_yarn_berry(parsed, counters)


# ---------------------------------------------------------------------------
# Normalization & deduplication
# ---------------------------------------------------------------------------


def _normalize_pypi_name(raw_name: str) -> str:
    return _PYPI_NORMALIZE_RE.sub("-", raw_name.strip()).lower()


def _build_purl(
    ecosystem: Literal["PyPI", "npm"],
    name: str,
    version: str,
) -> str:
    encoded_version = urllib.parse.quote(version, safe="")
    if ecosystem == "PyPI":
        return f"pkg:pypi/{name}@{encoded_version}"

    if name.startswith("@"):
        scope, _slash, pkg = name.partition("/")
        encoded_scope = "%40" + urllib.parse.quote(scope[1:], safe="")
        encoded_pkg = urllib.parse.quote(pkg, safe="")
        return f"pkg:npm/{encoded_scope}/{encoded_pkg}@{encoded_version}"

    encoded_name = urllib.parse.quote(name, safe="")
    return f"pkg:npm/{encoded_name}@{encoded_version}"


def _normalize_and_deduplicate(
    parsed_entries: list[tuple[str, _ParsedDepEntry]],
) -> list[CanonicalDependency]:
    grouped: dict[
        tuple[Literal["PyPI", "npm"], str, str],
        set[DependencyLocation],
    ] = {}

    for rel_posix, entry in parsed_entries:
        if entry.ecosystem == "PyPI":
            canonical_name = _normalize_pypi_name(entry.raw_name)
        else:
            canonical_name = entry.raw_name.strip()

        key = (entry.ecosystem, canonical_name, entry.version)
        fmt = PurePosixPath(rel_posix).name
        loc = DependencyLocation(
            file_path=rel_posix,
            line=entry.line,
            lockfile_format=fmt,
        )
        grouped.setdefault(key, set()).add(loc)

    result: list[CanonicalDependency] = []
    for (ecosystem, name, version), loc_set in sorted(grouped.items()):
        if ecosystem == "PyPI":
            query_names: tuple[str, ...] = (name,)
        else:
            lowered = name.lower()
            query_names = (name,) if name == lowered else (name, lowered)

        sorted_locs = tuple(
            sorted(
                loc_set,
                key=lambda item: (
                    item.file_path,
                    item.line if item.line is not None else -1,
                    item.lockfile_format,
                ),
            )
        )
        result.append(
            CanonicalDependency(
                ecosystem=ecosystem,
                name=name,
                query_names=query_names,
                version=version,
                purl=_build_purl(ecosystem, name, version),
                locations=sorted_locs,
            )
        )

    return result


# ---------------------------------------------------------------------------
# OSV API querying, pagination, retries, and finding construction
# ---------------------------------------------------------------------------


def _execute_with_retry(
    *,
    transport: _OsvHttpTransport,
    method: Literal["GET", "POST"],
    path: str,
    headers: Mapping[str, str],
    body: bytes | None,
    deadline: float,
    max_response_bytes: int,
    total_timeout: int,
) -> tuple[HttpResponse | None, str | None]:
    attempt = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, f"OSV API scan timed out after {total_timeout}s."

        try:
            response = transport.request(
                method,
                path,
                headers=headers,
                body=body,
                deadline=deadline,
                max_response_bytes=max_response_bytes,
            )
        except _TransportTimeoutError:
            return None, f"OSV API scan timed out after {total_timeout}s."
        except _ResponseTooLargeError:
            return None, "OSV API response exceeded maximum allowed size."
        except _TransportTlsError:
            return None, "TLS verification failed communicating with OSV API."
        except _TransportNetworkError:
            if attempt >= MAX_RETRIES:
                return None, "Network failure communicating with OSV API."
            sleep_err = _sleep_backoff(
                attempt=attempt,
                retry_after=None,
                deadline=deadline,
                total_timeout=total_timeout,
            )
            if sleep_err is not None:
                return None, sleep_err
            attempt += 1
            continue

        if deadline - time.monotonic() <= 0:
            try:
                transport.close()
            except OSError:
                pass
            return None, f"OSV API scan timed out after {total_timeout}s."

        if response.status == 200:
            return response, None

        if response.status in (429, 500, 502, 503, 504):
            if attempt >= MAX_RETRIES:
                return (
                    None,
                    f"OSV API request failed with HTTP status {response.status}.",
                )
            retry_after = (
                response.headers.get("retry-after")
                if response.status == 429
                else None
            )
            sleep_err = _sleep_backoff(
                attempt=attempt,
                retry_after=retry_after,
                deadline=deadline,
                total_timeout=total_timeout,
            )
            if sleep_err is not None:
                return None, sleep_err
            attempt += 1
            continue

        return None, f"OSV API request failed with HTTP status {response.status}."


def _sleep_backoff(
    *,
    attempt: int,
    retry_after: str | None,
    deadline: float,
    total_timeout: int,
) -> str | None:
    delay = (0.5 * (2**attempt)) + random.uniform(0.0, 0.2)
    if retry_after is not None:
        try:
            parsed_ra = int(retry_after.strip())
        except ValueError:
            parsed_ra = 0
        if parsed_ra > 0:
            delay = float(parsed_ra)

    remaining = deadline - time.monotonic()
    if remaining <= 0 or delay >= remaining:
        return f"OSV API scan timed out after {total_timeout}s."
    time.sleep(delay)
    if deadline - time.monotonic() <= 0:
        return f"OSV API scan timed out after {total_timeout}s."
    return None


def _parse_strict_json(raw_bytes: bytes) -> Any | None:
    try:
        text = raw_bytes.decode("utf-8")
        return json.loads(text, parse_constant=_reject_json_constant)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ):
        return None


def _query_osv_and_build_findings(
    *,
    canonical_deps: list[CanonicalDependency],
    transport: _OsvHttpTransport,
    deadline: float,
    total_timeout: int,
) -> tuple[list[dict[str, Any]], str | None]:
    pending: list[tuple[int, str, str | None]] = []
    for dep_idx, dep in enumerate(canonical_deps):
        for q_name in dep.query_names:
            pending.append((dep_idx, q_name, None))

    dep_vuln_ids: dict[int, set[str]] = {
        idx: set() for idx in range(len(canonical_deps))
    }
    seen_tokens: dict[tuple[int, str], set[str]] = {}
    rounds = 0

    while pending:
        rounds += 1
        if rounds > VIBEGUARD_MAX_PAGINATION_ROUNDS:
            return [], "OSV API pagination exceeded maximum allowed rounds."

        next_pending: list[tuple[int, str, str | None]] = []
        for offset in range(0, len(pending), VIBEGUARD_MAX_BATCH_QUERIES):
            chunk = pending[offset : offset + VIBEGUARD_MAX_BATCH_QUERIES]
            queries_payload: list[dict[str, Any]] = []
            for dep_idx, q_name, page_token in chunk:
                dep = canonical_deps[dep_idx]
                q_obj: dict[str, Any] = {
                    "package": {
                        "ecosystem": dep.ecosystem,
                        "name": q_name,
                    },
                    "version": dep.version,
                }
                if page_token is not None:
                    q_obj["page_token"] = page_token
                queries_payload.append(q_obj)

            body_bytes = json.dumps({"queries": queries_payload}).encode("utf-8")
            response, err = _execute_with_retry(
                transport=transport,
                method="POST",
                path=OSV_QUERYBATCH_PATH,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "VibeGuard",
                },
                body=body_bytes,
                deadline=deadline,
                max_response_bytes=MAX_BATCH_RESPONSE_BYTES,
                total_timeout=total_timeout,
            )
            if err is not None or response is None:
                return [], err or "OSV batch query failed."

            parsed = _parse_strict_json(response.body)
            if not isinstance(parsed, dict):
                return [], "OSV batch response root must be a JSON object."

            results = parsed.get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                return [], "OSV batch response 'results' length mismatch."

            for item, (dep_idx, q_name, _used_token) in zip(
                results, chunk, strict=True
            ):
                if not isinstance(item, dict):
                    return [], "OSV batch response item must be an object."

                vulns = item.get("vulns")
                if vulns is not None:
                    if not isinstance(vulns, list):
                        return [], "OSV batch response 'vulns' must be a list."
                    for vuln_stub in vulns:
                        if not isinstance(vuln_stub, dict):
                            return [], "OSV vulnerability stub must be an object."
                        vuln_id = vuln_stub.get("id")
                        if not isinstance(vuln_id, str) or not vuln_id.strip():
                            return [], "OSV vulnerability stub missing valid id."
                        if _VULN_ID_RE.fullmatch(vuln_id) is None:
                            return [], "OSV returned invalid vulnerability id."
                        dep_vuln_ids[dep_idx].add(vuln_id)

                if "next_page_token" in item:
                    next_token = item["next_page_token"]
                    if not isinstance(next_token, str) or not next_token.strip():
                        return (
                            [],
                            "OSV batch response contains invalid next_page_token.",
                        )
                    token_key = (dep_idx, q_name)
                    token_history = seen_tokens.setdefault(token_key, set())
                    if next_token in token_history:
                        return [], "OSV pagination loop detected."
                    token_history.add(next_token)
                    next_pending.append((dep_idx, q_name, next_token))

        pending = next_pending

    unique_vuln_ids = sorted(
        {vuln_id for ids in dep_vuln_ids.values() for vuln_id in ids}
    )
    if len(unique_vuln_ids) > VIBEGUARD_MAX_UNIQUE_VULNS:
        return [], "OSV unique vulnerability count exceeded safety limit."

    vuln_cache: dict[str, dict[str, Any]] = {}
    for vuln_id in unique_vuln_ids:
        encoded_id = urllib.parse.quote(vuln_id, safe="")
        response, err = _execute_with_retry(
            transport=transport,
            method="GET",
            path=f"{OSV_VULN_PATH_PREFIX}{encoded_id}",
            headers={
                "Accept": "application/json",
                "User-Agent": "VibeGuard",
            },
            body=None,
            deadline=deadline,
            max_response_bytes=MAX_VULN_RESPONSE_BYTES,
            total_timeout=total_timeout,
        )
        if err is not None or response is None:
            return [], err or "Failed to fetch OSV vulnerability details."

        vuln_obj = _parse_strict_json(response.body)
        if not _is_valid_vuln_record(vuln_obj, expected_id=vuln_id):
            return [], "OSV vulnerability detail response failed validation."
        vuln_cache[vuln_id] = vuln_obj

    findings: list[dict[str, Any]] = []
    for dep_idx, dep in enumerate(canonical_deps):
        for vuln_id in sorted(dep_vuln_ids[dep_idx]):
            findings.append(_build_raw_finding(dep, vuln_cache[vuln_id]))

    return findings, None


def _is_valid_vuln_record(vuln_obj: Any, *, expected_id: str) -> bool:
    if not isinstance(vuln_obj, dict):
        return False
    vuln_id = vuln_obj.get("id")
    if not isinstance(vuln_id, str) or vuln_id != expected_id:
        return False

    for str_field in (
        "summary",
        "details",
        "published",
        "modified",
        "withdrawn",
        "schema_version",
    ):
        if str_field in vuln_obj and not isinstance(vuln_obj[str_field], str):
            return False

    for list_str_field in ("aliases", "related"):
        if list_str_field in vuln_obj:
            val = vuln_obj[list_str_field]
            if not isinstance(val, list) or not all(
                isinstance(item, str) for item in val
            ):
                return False

    for list_dict_field in ("severity", "affected", "references"):
        if list_dict_field in vuln_obj:
            val = vuln_obj[list_dict_field]
            if not isinstance(val, list) or not all(
                isinstance(item, dict) for item in val
            ):
                return False

    if "database_specific" in vuln_obj and not isinstance(
        vuln_obj["database_specific"], dict
    ):
        return False

    return True


def _parse_purl_type_and_name(purl: str) -> tuple[str, str] | None:
    stripped = purl.strip()
    if not stripped.lower().startswith("pkg:"):
        return None
    body = stripped[4:].split("?", 1)[0].split("#", 1)[0]
    if body.startswith("/"):
        body = body.lstrip("/")
    ptype, slash, rest = body.partition("/")
    if not slash or not ptype or not rest:
        return None

    first_segment = rest.split("/", 1)[0]
    if rest.startswith("@") or "%40" in first_segment:
        scope_part, s_sep, pkg_part = rest.partition("/")
        if not s_sep or not scope_part or not pkg_part:
            return None
        pkg_name_part, at_sep, _ver = pkg_part.rpartition("@")
        raw_pkg = (
            f"{scope_part}/{pkg_name_part}"
            if at_sep and pkg_name_part
            else rest
        )
    else:
        pkg_name_part, at_sep, _ver = rest.rpartition("@")
        raw_pkg = pkg_name_part if at_sep and pkg_name_part else rest

    unquoted_pkg = urllib.parse.unquote(raw_pkg)
    if not unquoted_pkg:
        return None
    return ptype.lower(), unquoted_pkg


def _affected_matches_dep(
    aff: dict[str, Any],
    dep: CanonicalDependency,
) -> bool:
    pkg = aff.get("package")
    if not isinstance(pkg, dict):
        return False

    aff_eco = pkg.get("ecosystem")
    if isinstance(aff_eco, str) and aff_eco.lower() == dep.ecosystem.lower():
        aff_name = pkg.get("name")
        if isinstance(aff_name, str):
            if dep.ecosystem == "PyPI":
                if _normalize_pypi_name(aff_name) == dep.name:
                    return True
            else:
                if aff_name.strip() in dep.query_names:
                    return True

    aff_purl = pkg.get("purl")
    if isinstance(aff_purl, str) and aff_purl.strip():
        parsed_purl = _parse_purl_type_and_name(aff_purl)
        if parsed_purl is not None:
            purl_type, purl_name = parsed_purl
            if dep.ecosystem == "PyPI" and purl_type == "pypi":
                if _normalize_pypi_name(purl_name) == dep.name:
                    return True
            elif dep.ecosystem == "npm" and purl_type == "npm":
                if purl_name in dep.query_names:
                    return True

    return False


def _extract_valid_severities(raw_list: Any) -> list[dict[str, str]]:
    if not isinstance(raw_list, list):
        return []
    cleaned: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        sev_type = item.get("type")
        sev_score = item.get("score")
        if (
            isinstance(sev_type, str)
            and sev_type
            and isinstance(sev_score, str)
            and sev_score
        ):
            key = (sev_type, sev_score)
            if key not in seen:
                seen.add(key)
                cleaned.append({"type": sev_type, "score": sev_score})
    return cleaned


def _extract_cwes_from_dict(
    container: dict[str, Any],
    out: set[str],
) -> None:
    def _add_if_cwe(candidate: Any) -> None:
        if not isinstance(candidate, str):
            return
        match = _CWE_ID_RE.fullmatch(candidate.strip())
        if match is not None:
            out.add(f"CWE-{match.group(1)}")

    cwe_ids = container.get("cwe_ids")
    if isinstance(cwe_ids, list):
        for item in cwe_ids:
            _add_if_cwe(item)

    cwe = container.get("cwe")
    if isinstance(cwe, str):
        _add_if_cwe(cwe)
    elif isinstance(cwe, list):
        for item in cwe:
            _add_if_cwe(item)

    cwes = container.get("cwes")
    if isinstance(cwes, list):
        for item in cwes:
            if isinstance(item, str):
                _add_if_cwe(item)
            elif isinstance(item, dict):
                _add_if_cwe(item.get("id"))
                _add_if_cwe(item.get("cwe_id"))


def _build_raw_finding(
    dep: CanonicalDependency,
    vuln: dict[str, Any],
) -> dict[str, Any]:
    vuln_id = str(vuln["id"])
    aliases = sorted(set(vuln.get("aliases", [])))
    cve_candidates = set(aliases)
    cve_candidates.add(vuln_id)
    cve_ids = sorted(
        item for item in cve_candidates if _CVE_ID_RE.fullmatch(item)
    )

    matching_affected = [
        aff
        for aff in vuln.get("affected", [])
        if isinstance(aff, dict) and _affected_matches_dep(aff, dep)
    ]

    affected_ranges: list[dict[str, Any]] = []
    fixed_versions_set: set[str] = set()
    affected_severities: list[dict[str, Any]] = []
    affected_db_specific: list[dict[str, Any]] = []
    affected_eco_specific: list[dict[str, Any]] = []

    exact_version_sevs: list[dict[str, str]] = []
    package_level_sevs: list[dict[str, str]] = []
    eco_sev_candidates: list[str] = []
    cwe_set: set[str] = set()

    for aff in matching_affected:
        raw_ranges = aff.get("ranges")
        ranges_list: list[dict[str, Any]] = []
        if isinstance(raw_ranges, list):
            for rng in raw_ranges:
                if isinstance(rng, dict):
                    ranges_list.append(rng)
                    affected_ranges.append(rng)
                    events = rng.get("events")
                    if isinstance(events, list):
                        for ev in events:
                            if isinstance(ev, dict) and isinstance(
                                ev.get("fixed"), str
                            ):
                                fixed_versions_set.add(ev["fixed"])

        aff_versions = aff.get("versions")
        version_list = (
            [v for v in aff_versions if isinstance(v, str)]
            if isinstance(aff_versions, list)
            else []
        )
        aff_sevs = _extract_valid_severities(aff.get("severity"))
        if aff_sevs:
            affected_severities.append(
                {
                    "severity": aff_sevs,
                    "ranges": ranges_list,
                    "versions": version_list,
                }
            )
            if dep.version in version_list:
                for sev_item in aff_sevs:
                    if sev_item not in exact_version_sevs:
                        exact_version_sevs.append(sev_item)
            else:
                for sev_item in aff_sevs:
                    if sev_item not in package_level_sevs:
                        package_level_sevs.append(sev_item)

        aff_db = aff.get("database_specific")
        if isinstance(aff_db, dict):
            affected_db_specific.append(aff_db)
            _extract_cwes_from_dict(aff_db, cwe_set)
            if isinstance(aff_db.get("severity"), str):
                eco_sev_candidates.append(aff_db["severity"])

        aff_eco = aff.get("ecosystem_specific")
        if isinstance(aff_eco, dict):
            affected_eco_specific.append(aff_eco)
            _extract_cwes_from_dict(aff_eco, cwe_set)
            if isinstance(aff_eco.get("severity"), str):
                eco_sev_candidates.append(aff_eco["severity"])

    top_db = vuln.get("database_specific")
    top_db_dict = top_db if isinstance(top_db, dict) else {}
    if top_db_dict:
        _extract_cwes_from_dict(top_db_dict, cwe_set)
        if isinstance(top_db_dict.get("severity"), str):
            eco_sev_candidates.append(top_db_dict["severity"])

    chosen_affected_sevs = (
        exact_version_sevs if exact_version_sevs else package_level_sevs
    )
    if chosen_affected_sevs:
        selected_severity = chosen_affected_sevs
        severity_source: str | None = "affected"
    else:
        vuln_sevs = _extract_valid_severities(vuln.get("severity"))
        if vuln_sevs:
            selected_severity = vuln_sevs
            severity_source = "vulnerability"
        else:
            selected_severity = []
            severity_source = None

    references: list[dict[str, str]] = []
    for ref in vuln.get("references", []):
        if isinstance(ref, dict) and isinstance(ref.get("url"), str):
            ref_entry: dict[str, str] = {"url": ref["url"]}
            if isinstance(ref.get("type"), str):
                ref_entry["type"] = ref["type"]
            references.append(ref_entry)

    locations = [
        {
            "file_path": loc.file_path,
            "line": loc.line,
            "lockfile_format": loc.lockfile_format,
        }
        for loc in dep.locations
    ]

    return {
        "id": vuln_id,
        "aliases": aliases,
        "cve_ids": cve_ids,
        "package_name": dep.name,
        "package_version": dep.version,
        "ecosystem": dep.ecosystem,
        "purl": dep.purl,
        "summary": vuln.get("summary"),
        "details": vuln.get("details"),
        "severity": selected_severity,
        "severity_source": severity_source,
        "affected_severities": affected_severities,
        "ecosystem_severity": (
            eco_sev_candidates[0] if eco_sev_candidates else None
        ),
        "cwe_ids": sorted(cwe_set),
        "affected_ranges": affected_ranges,
        "fixed_versions": sorted(fixed_versions_set),
        "references": references,
        "locations": locations,
        "lockfile_path": dep.locations[0].file_path,
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "withdrawn": vuln.get("withdrawn"),
        "database_specific": top_db_dict,
        "affected_database_specific": affected_db_specific,
        "affected_ecosystem_specific": affected_eco_specific,
        "osv_schema_version": vuln.get("schema_version"),
    }
