"""Unit tests for the OSV dependency vulnerability scanner adapter."""

from __future__ import annotations

import json
import os
import socket
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml

from vibeguard.config import ScanConfig
from vibeguard.models import ScannerStatus
from vibeguard.scanners import osv as osv_module
from vibeguard.scanners.base import ScanContext, Scanner
from vibeguard.scanners.osv import (
    HttpResponse,
    OsvScanner,
    _StdlibOsvTransport,
)


def _make_context(
    target_path: Path,
    *,
    offline: bool = False,
    timeout_seconds: int = 120,
    exclude: list[str] | None = None,
    max_file_size: int = 1_000_000,
) -> ScanContext:
    config = ScanConfig(
        scanners=["osv"],
        offline=offline,
        exclude=exclude or [],
        max_file_size=max_file_size,
    )
    return ScanContext(
        target_path=target_path,
        config=config,
        offline=offline,
        timeout_seconds=timeout_seconds,
    )


def _json_response(
    payload: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    return HttpResponse(
        status=status,
        headers=headers or {"content-type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
    )


@dataclass
class _RecordedRequest:
    method: Literal["GET", "POST"]
    path: str
    headers: Mapping[str, str]
    body: bytes | None
    deadline: float
    max_response_bytes: int


class _FakeOsvTransport:
    """Mock transport implementing the exact _OsvHttpTransport Protocol."""

    def __init__(
        self,
        handler: Callable[[_RecordedRequest], HttpResponse],
    ) -> None:
        self._handler = handler
        self.requests: list[_RecordedRequest] = []
        self.closed = False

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
        req = _RecordedRequest(
            method=method,
            path=path,
            headers=headers,
            body=body,
            deadline=deadline,
            max_response_bytes=max_response_bytes,
        )
        self.requests.append(req)
        return self._handler(req)

    def close(self) -> None:
        self.closed = True


class _FakeClock:
    def __init__(self, values: list[float]) -> None:
        self._values = list(values)
        self._last = values[-1]

    def __call__(self) -> float:
        if self._values:
            self._last = self._values.pop(0)
        return self._last


class _FakeStreamSocket:
    """Deterministic fake SSLSocket supporting recv_into, send, connect, handshake."""

    def __init__(
        self,
        chunks: list[bytes] | None = None,
        *,
        on_connect: Callable[[], None] | None = None,
        on_handshake: Callable[[], None] | None = None,
        on_send: Callable[[bytes], int] | None = None,
        on_recv: Callable[[int], bytes | BaseException] | None = None,
    ) -> None:
        self._chunks = list(chunks or [])
        self._on_connect = on_connect
        self._on_handshake = on_handshake
        self._on_send = on_send
        self._on_recv = on_recv
        self.timeouts: list[float | None] = []
        self.sent_data = bytearray()
        self.closed = False
        self._recv_count = 0

    def settimeout(self, timeout: float | None) -> None:
        self.timeouts.append(timeout)

    def connect(self, _addr: Any) -> None:
        if self._on_connect is not None:
            self._on_connect()

    def do_handshake(self) -> None:
        if self._on_handshake is not None:
            self._on_handshake()

    def send(self, data: memoryview | bytes) -> int:
        raw = bytes(data)
        self.sent_data.extend(raw)
        if self._on_send is not None:
            return self._on_send(raw)
        return len(raw)

    def recv_into(self, buffer: bytearray | memoryview) -> int:
        self._recv_count += 1
        if self._on_recv is not None:
            result = self._on_recv(self._recv_count)
            if isinstance(result, BaseException):
                raise result
            chunk = result
        elif self._chunks:
            chunk = self._chunks.pop(0)
        else:
            chunk = b""

        n = len(chunk)
        buffer[:n] = chunk
        return n

    def close(self) -> None:
        self.closed = True


class _FakeSslContext:
    def __init__(self, wrapped_sock: _FakeStreamSocket) -> None:
        self._wrapped = wrapped_sock

    def wrap_socket(
        self,
        sock: Any,
        *,
        server_hostname: str,
        do_handshake_on_connect: bool = False,
    ) -> _FakeStreamSocket:
        assert server_hostname == "api.osv.dev"
        assert do_handshake_on_connect is False
        return self._wrapped


# ---------------------------------------------------------------------------
# Protocol, constructor, and offline tests
# ---------------------------------------------------------------------------


def test_scanner_conforms_to_protocol_and_no_network_on_is_available() -> None:
    scanner: Scanner = OsvScanner()
    assert scanner.name == "osv"
    assert callable(scanner.is_available)
    assert callable(scanner.scan)
    assert scanner.is_available() is True


def test_constructor_rejects_arbitrary_api_base_url_and_invalid_transport() -> None:
    with pytest.raises(TypeError):
        OsvScanner(api_base_url="https://evil.example")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        OsvScanner(transport="invalid")  # type: ignore[arg-type]


def test_offline_mode_returns_skipped_with_zero_network_calls(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    transport = _FakeOsvTransport(
        lambda _req: pytest.fail("network transport must not be called offline")
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, offline=True)
    )
    assert result.status is ScannerStatus.SKIPPED
    assert result.error is None
    assert result.raw_findings == ()
    assert transport.requests == []
    assert any("offline" in w.lower() for w in result.warnings)


# ---------------------------------------------------------------------------
# Target & lockfile discovery tests
# ---------------------------------------------------------------------------


def test_target_missing_or_file_fails_atomically(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    res1 = OsvScanner().scan(_make_context(missing))
    assert res1.status is ScannerStatus.FAILED
    assert res1.raw_findings == ()
    assert res1.error is not None
    assert str(missing) not in res1.error

    file_target = tmp_path / "file.txt"
    file_target.write_text("x", encoding="utf-8")
    res2 = OsvScanner().scan(_make_context(file_target))
    assert res2.status is ScannerStatus.FAILED
    assert res2.raw_findings == ()


def test_no_lockfiles_returns_success_with_warning(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements-dev.txt").write_text(
        "pytest==8.0.0\n", encoding="utf-8"
    )
    (target / "package.json").write_text(
        '{"dependencies": {"lodash": "^4.17.21"}}', encoding="utf-8"
    )
    transport = _FakeOsvTransport(
        lambda _req: pytest.fail("no network calls expected")
    )
    result = OsvScanner(transport=transport).scan(_make_context(target))
    assert result.status is ScannerStatus.SUCCESS
    assert result.error is None
    assert result.raw_findings == ()
    assert any(
        "no supported dependency lockfiles" in w.lower()
        for w in result.warnings
    )


def test_discovery_ignores_node_modules_git_excludes_symlinks_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / ".git").mkdir()
    (target / ".git" / "requirements.txt").write_text(
        "bad==1.0.0\n", encoding="utf-8"
    )
    (target / "node_modules").mkdir()
    (target / "node_modules" / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {}}', encoding="utf-8"
    )
    (target / "excluded").mkdir()
    (target / "excluded" / "requirements.txt").write_text(
        "ignored==1.0.0\n", encoding="utf-8"
    )
    oversized = target / "poetry.lock"
    oversized.write_text("x" * 200, encoding="utf-8")

    valid_req = target / "services" / "api" / "requirements.txt"
    valid_req.parent.mkdir(parents=True)
    valid_req.write_text("requests==2.31.0\n", encoding="utf-8")

    symlink_lock = target / "uv.lock"
    symlink_lock.write_text("version = 1\n", encoding="utf-8")

    original_scandir = os.scandir

    class _FakeDirEntry:
        def __init__(self, inner: os.DirEntry[str], force_symlink: bool) -> None:
            self._inner = inner
            self._force_symlink = force_symlink

        @property
        def name(self) -> str:
            return self._inner.name

        @property
        def path(self) -> str:
            return self._inner.path

        def is_symlink(self) -> bool:
            return True if self._force_symlink else self._inner.is_symlink()

        def is_junction(self) -> bool:
            return False

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return self._inner.is_dir(follow_symlinks=follow_symlinks)

    class _FakeScanCtx:
        def __init__(self, path: Path) -> None:
            self._inner = original_scandir(path)

        def __enter__(self) -> list[Any]:
            entries = self._inner.__enter__()
            return [
                _FakeDirEntry(e, force_symlink=(Path(e.path) == symlink_lock))
                for e in entries
            ]

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

    monkeypatch.setattr(os, "scandir", lambda p: _FakeScanCtx(Path(p)))

    def handler(req: _RecordedRequest) -> HttpResponse:
        assert req.path == "/v1/querybatch"
        body = json.loads(req.body or b"{}")
        assert body["queries"] == [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "version": "2.31.0",
            }
        ]
        return _json_response({"results": [{}]})

    transport = _FakeOsvTransport(handler)
    result = OsvScanner(transport=transport).scan(
        _make_context(
            target,
            exclude=["  excluded  ", "   "],
            max_file_size=100,
        )
    )
    assert result.status is ScannerStatus.SUCCESS
    assert transport.closed is True
    assert any("blank exclude" in w.lower() for w in result.warnings)
    assert any("symlinked" in w.lower() for w in result.warnings)
    assert any("max_file_size" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# requirements.txt security & parsing tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source_line",
    [
        "-i https://private.corp/simple",
        "-ihttps://private.corp/simple",
        "--index-url https://private.corp/simple",
        "--index-url=https://private.corp/simple",
        "--index-url https://pypi.org/simple",
        "--extra-index-url https://extra.corp/simple",
        "--extra-index-url=https://extra.corp/simple",
        "--no-index",
        "-f ./wheelhouse",
        "-f./wheelhouse",
        "--find-links https://wheels.corp/",
        "--find-links=./wheelhouse",
        "--trusted-host private.corp",
        "--trusted-host=private.corp",
        "-r base.txt",
        "-rbase.txt",
        "--requirement base.txt",
        "--requirement=base.txt",
        "-c constraints.txt",
        "-cconstraints.txt",
        "--constraint constraints.txt",
        "--constraint=constraints.txt",
    ],
)
def test_requirements_source_affecting_and_nested_options_skip_entire_file(
    tmp_path: Path, source_line: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        f"{source_line}\nrequests==2.31.0\n",
        encoding="utf-8",
    )

    transport = _FakeOsvTransport(
        lambda _req: pytest.fail("skipped requirements.txt must not trigger OSV")
    )
    result = OsvScanner(transport=transport).scan(_make_context(target))
    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ()
    assert any(
        "custom index options or nested -r/-c" in w for w in result.warnings
    )
    assert all("private.corp" not in w for w in result.warnings)


def test_requirements_comment_with_trailing_backslash_does_not_swallow_next_line(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "  # indented comment ending with \\\n"
        "requests==2.31.0\n",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "version": "2.31.0",
        }
    ]

    # A comment ending with '\' must also NOT mask a following --index-url line.
    masked_target = tmp_path / "masked_repo"
    masked_target.mkdir()
    (masked_target / "requirements.txt").write_text(
        "# comment ending with \\\n"
        "--index-url https://private.corp/simple\n"
        "requests==2.31.0\n",
        encoding="utf-8",
    )
    masked_res = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("masked index-url must skip entire file")
        )
    ).scan(_make_context(masked_target))
    assert masked_res.status is ScannerStatus.SUCCESS
    assert masked_res.raw_findings == ()
    assert any(
        "custom index options or nested -r/-c" in w
        for w in masked_res.warnings
    )


def test_requirements_source_option_alongside_valid_other_lockfile(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "--index-url=https://user:secret-tok@private.corp/simple\n"
        "internal-pkg==1.0.0\n",
        encoding="utf-8",
    )
    (target / "poetry.lock").write_text(
        '[metadata]\nlock-version = "2.0"\n\n'
        '[[package]]\nname = "urllib3"\nversion = "2.0.7"\n',
        encoding="utf-8",
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        assert body["queries"] == [
            {
                "package": {"ecosystem": "PyPI", "name": "urllib3"},
                "version": "2.0.7",
            }
        ]
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert any("requirements.txt" in w for w in result.warnings)
    assert all("secret-tok" not in w for w in result.warnings)


def test_requirements_syntax_error_with_index_url_fails_atomically(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        '--index-url https://private.corp/simple\nfoo=="unclosed\n',
        encoding="utf-8",
    )
    result = OsvScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_requirements_parsing_continuations_comments_hashes_and_pins(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "\ufeff"
        "# full-line comment \\\n"
        "Flask_SQLAlchemy[dev]==3.1.1 \\\n"
        "  --hash=sha256:aaa \\\n"
        "  --hash sha256:bbb ; python_version >= '3.10' # inline comment\n"
        "exact-arb===1.2.3+local ; sys_platform == 'linux' --hash=sha256:ccc\n"
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url\n"
        "unpinned-pkg\n"
        "range-pkg>=1.0.0\n"
        "wildcard-pkg==1.2.*\n"
        "-e ./local_pkg\n",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "exact-arb"},
            "version": "1.2.3+local",
        },
        {
            "package": {"ecosystem": "PyPI", "name": "flask-sqlalchemy"},
            "version": "3.1.1",
        },
    ]
    assert any("unpinned" in w.lower() for w in result.warnings)
    assert any("non-registry" in w.lower() for w in result.warnings)
    assert any("markers" in w.lower() for w in result.warnings)


def test_requirements_accepts_valid_pep440_and_arbitrary_exact_pins(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "epoch-pkg==1!2.3.4a1.post2.dev3+ubuntu.1\n"
        "v-prefix-pkg==v1.0.0\n"
        "arb-pkg===2024.1+custom\n"
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url # trailing note\n",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "arb-pkg"},
            "version": "2024.1+custom",
        },
        {
            "package": {"ecosystem": "PyPI", "name": "epoch-pkg"},
            "version": "1!2.3.4a1.post2.dev3+ubuntu.1",
        },
        {
            "package": {"ecosystem": "PyPI", "name": "v-prefix-pkg"},
            "version": "v1.0.0",
        },
    ]
    assert any("non-registry" in w.lower() for w in result.warnings)


def test_requirements_url_fragment_with_trailing_inline_comment_and_middle_comment(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url # trailing note\n"
        "requests==2.31.0 \\\n"
        "  # comment breaks continuation in pip\n"
        "urllib3==2.0.7\n",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "version": "2.31.0",
        },
        {
            "package": {"ecosystem": "PyPI", "name": "urllib3"},
            "version": "2.0.7",
        },
    ]
    assert any("non-registry" in w.lower() for w in result.warnings)


@pytest.mark.parametrize(
    "direct_url_line",
    [
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url # trailing note",
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url",
        "pkg-url[extra] @ https://example.com/pkg.tar.gz#egg=pkg-url&subdirectory=sub # note",
        "pkg-url@https://example.com/pkg.tar.gz#egg=pkg-url # no spaces around @",
        'pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url ; python_version >= "3.10" # note',
        "pkg-url @ https://example.com/pkg.tar.gz#egg=pkg-url --hash=sha256:abc # note",
    ],
)
def test_requirements_pep508_direct_url_with_egg_fragment_is_skipped_not_failed(
    tmp_path: Path, direct_url_line: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        f"{direct_url_line}\nrequests==2.31.0\n",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "version": "2.31.0",
        }
    ]
    assert any("non-registry" in w.lower() for w in result.warnings)


def test_requirements_url_egg_variants_quoted_hash_marker_and_eof_backslash(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "https://example.com/a.tar.gz#egg=alpha # bare url comment\n"
        "git+https://github.com/org/repo.git@v1#egg=beta # vcs comment\n"
        'gamma==1.0.0 ; extra == "a # b" # trailing comment\n'
        "delta==2.0.0 \\",
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {"package": {"ecosystem": "PyPI", "name": "delta"}, "version": "2.0.0"},
        {"package": {"ecosystem": "PyPI", "name": "gamma"}, "version": "1.0.0"},
    ]
    assert any("non-registry" in w.lower() for w in result.warnings)
    assert any("markers" in w.lower() for w in result.warnings)


@pytest.mark.parametrize(
    "bad_line",
    [
        "requests==2.31.0#notacomment\n",
        "requests===2.31.0#notacomment\n",
        "requests==1.2.3+local#frag\n",
        "requests==1.2.*#frag\n",
        "requests==1.2.3#egg=requests\n",
        "pkg-url @ # trailing comment without url\n",
        "@ https://example.com/pkg.tar.gz#egg=pkg\n",
        "requests=2.31.0\n",
    ],
)
def test_requirements_invalid_syntax_and_malformed_direct_urls_stay_rejected(
    tmp_path: Path, bad_line: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(bad_line, encoding="utf-8")

    result = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("malformed requirement must fail before OSV")
        )
    ).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


# ---------------------------------------------------------------------------
# poetry.lock, uv.lock, package-lock.json, pnpm-lock.yaml, yarn.lock tests
# ---------------------------------------------------------------------------


def test_poetry_lock_parses_v1_v2_and_skips_non_registry_and_legacy(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "poetry.lock").write_text(
        '[metadata]\nlock-version = "2.1"\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n'
        '[[package]]\nname = "priv"\nversion = "1.0.0"\n'
        '[package.source]\ntype = "legacy"\nurl = "https://priv.corp/simple"\n\n'
        '[[package]]\nname = "gitpkg"\nversion = "0.1.0"\n'
        '[package.source]\ntype = "git"\nurl = "https://github.com/x/y.git"\n',
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "version": "2.31.0",
        }
    ]
    assert any("custom/private registry" in w.lower() for w in result.warnings)
    assert any("non-registry" in w.lower() for w in result.warnings)


def test_uv_lock_parses_pypi_and_skips_virtual_and_custom_registry(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "uv.lock").write_text(
        "version = 1\n\n"
        '[[package]]\nname = "my-app"\nsource = { virtual = "." }\n\n'
        '[[package]]\nname = "corp-lib"\nversion = "1.0.0"\n'
        'source = { registry = "https://artifactory.corp/simple" }\n\n'
        '[[package]]\nname = "httpx"\nversion = "0.27.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {
            "package": {"ecosystem": "PyPI", "name": "httpx"},
            "version": "0.27.0",
        }
    ]


def test_package_lock_v1_v2_v3_aliases_scoped_and_custom_registry(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    v1_dir = target / "v1"
    v1_dir.mkdir()
    (v1_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "my-alias": {"version": "npm:lodash@4.17.20"},
                    "priv": {
                        "version": "1.0.0",
                        "resolved": "https://priv.corp/priv-1.0.0.tgz",
                    },
                    "nested-parent": {
                        "version": "1.0.0",
                        "dependencies": {
                            "@babel/core": {"version": "7.24.0"}
                        },
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    v3_dir = target / "v3"
    v3_dir.mkdir()
    (v3_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "root", "version": "1.0.0"},
                    "packages/web": {"version": "1.0.0"},
                    "node_modules/linked": {"version": "1.0.0", "link": True},
                    "node_modules/a/node_modules/@scope/pkg": {
                        "version": "2.0.0",
                        "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {"package": {"ecosystem": "npm", "name": "@babel/core"}, "version": "7.24.0"},
        {"package": {"ecosystem": "npm", "name": "@scope/pkg"}, "version": "2.0.0"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"},
        {"package": {"ecosystem": "npm", "name": "nested-parent"}, "version": "1.0.0"},
    ]


@pytest.mark.parametrize(
    ("lockfile_version", "packages_block"),
    [
        (
            5.4,
            {
                "/lodash/4.17.21": {"resolution": {"integrity": "sha512-x"}},
                "/@babel/core/7.24.0_react@18.2.0": {
                    "resolution": {"integrity": "sha512-y"}
                },
                "/priv/1.0.0": {
                    "resolution": {
                        "tarball": "https://private.corp/priv-1.0.0.tgz"
                    }
                },
                "/local/1.0.0": {
                    "resolution": {"type": "directory", "directory": "../loc"}
                },
            },
        ),
        (
            "6.1",
            {
                "/lodash@4.17.21": {"resolution": {"integrity": "sha512-x"}},
                "/@babel/core@7.24.0(react@18.2.0)": {
                    "resolution": {
                        "tarball": "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz"
                    }
                },
                "link:../local": {"resolution": {"type": "directory"}},
            },
        ),
        (
            "9.0",
            {
                "lodash@4.17.21": {"resolution": {"integrity": "sha512-x"}},
                "registry.npmjs.org/@babel/core@7.24.0": {
                    "resolution": {
                        "tarball": "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz"
                    }
                },
                "custom.corp/internal@1.0.0": {
                    "resolution": {"integrity": "sha512-z"}
                },
            },
        ),
    ],
)
def test_pnpm_lock_supported_versions_and_named_registries(
    tmp_path: Path, lockfile_version: Any, packages_block: dict[str, Any]
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    doc: dict[str, Any] = {
        "lockfileVersion": lockfile_version,
        "packages": packages_block,
    }
    if lockfile_version == "9.0":
        doc["snapshots"] = {"lodash@4.17.21(extra@1.0.0)": {}}
    (target / "pnpm-lock.yaml").write_text(
        yaml.safe_dump(doc), encoding="utf-8"
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {"package": {"ecosystem": "npm", "name": "@babel/core"}, "version": "7.24.0"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.21"},
    ]


@pytest.mark.parametrize(
    ("lockfile_version", "packages_block", "expected_queries"),
    [
        (
            5.4,
            {
                "private.corp/secret-pkg/1.0.0": {
                    "name": "secret-pkg",
                    "version": "1.0.0",
                    "resolution": {"integrity": "sha512-priv"},
                },
                "file:../local-pkg": {
                    "name": "local-pkg",
                    "version": "0.1.0",
                },
                "/my-alias/1.0.0": {
                    "name": "lodash",
                    "version": "4.17.21",
                    "resolution": {"integrity": "sha512-pub"},
                },
            },
            [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "version": "4.17.21",
                }
            ],
        ),
        (
            "6.1",
            {
                "private.corp/secret-pkg@1.0.0": {
                    "name": "secret-pkg",
                    "version": "1.0.0",
                    "resolution": {"integrity": "sha512-priv"},
                },
                "/local-pkg@file:../local-pkg": {
                    "name": "local-pkg",
                    "version": "0.1.0",
                },
                "/my-alias@npm:lodash@4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21",
                    "resolution": {"integrity": "sha512-pub"},
                },
            },
            [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "version": "4.17.21",
                }
            ],
        ),
        (
            "9.0",
            {
                "private.corp/secret-pkg@1.0.0": {
                    "name": "secret-pkg",
                    "version": "1.0.0",
                    "resolution": {"integrity": "sha512-priv"},
                },
                "private.corp/@scope/priv@2.0.0": {
                    "name": "@scope/priv",
                    "version": "2.0.0",
                    "resolution": {"integrity": "sha512-priv2"},
                },
                "local-pkg@file:../local-pkg": {
                    "name": "local-pkg",
                    "version": "0.1.0",
                },
                "registry.npmjs.org/my-alias@npm:lodash@4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21",
                    "resolution": {"integrity": "sha512-pub"},
                },
            },
            [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "version": "4.17.21",
                }
            ],
        ),
    ],
)
def test_pnpm_explicit_name_version_does_not_bypass_registry_key_checks(
    tmp_path: Path,
    lockfile_version: Any,
    packages_block: dict[str, Any],
    expected_queries: list[dict[str, Any]],
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    doc = {
        "lockfileVersion": lockfile_version,
        "packages": packages_block,
    }
    (target / "pnpm-lock.yaml").write_text(
        yaml.safe_dump(doc), encoding="utf-8"
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == expected_queries
    assert any("custom/private registry" in w.lower() for w in result.warnings)
    assert any("non-registry" in w.lower() for w in result.warnings)


def test_yarn_classic_and_berry_supported_versions(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    classic_dir = target / "classic"
    classic_dir.mkdir()
    (classic_dir / "yarn.lock").write_text(
        "# yarn lockfile v1\n\n"
        '"@babel/core@^7.24.0", "@babel/core@^7.24.1":\n'
        '  version "7.24.0"\n'
        '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz"\n\n'
        'priv-pkg@^1.0.0:\n'
        '  version "1.0.0"\n'
        '  resolved "https://priv.corp/priv-1.0.0.tgz"\n',
        encoding="utf-8",
    )

    berry_dir = target / "berry"
    berry_dir.mkdir()
    (berry_dir / "yarn.lock").write_text(
        "__metadata:\n"
        "  version: 8\n"
        "  cacheKey: 10c0\n\n"
        '"lodash@npm:^4.17.21":\n'
        "  version: 4.17.21\n"
        '  resolution: "lodash@npm:4.17.21"\n\n'
        '"resolve@patch:resolve@npm:1.22.8#~/.yarn/patches/x.patch":\n'
        "  version: 1.22.8\n"
        '  resolution: "resolve@patch:resolve@npm:1.22.8#~/.yarn/patches/x.patch"\n\n'
        '"my-app@workspace:.":\n'
        "  version: 0.0.0-use.local\n"
        '  resolution: "my-app@workspace:."\n',
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {"package": {"ecosystem": "npm", "name": "@babel/core"}, "version": "7.24.0"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.21"},
    ]


def test_yarn_classic_selector_unquoting_multiple_selectors_and_malformed_quotes(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "yarn.lock").write_text(
        "# yarn lockfile v1\n\n"
        '"@scope/pkg@^1.0.0", @scope/pkg@~1.1.0, "my-alias@npm:@scope/pkg@^1.2.0":\n'
        '  version "1.1.5"\n'
        '  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.1.5.tgz"\n\n'
        'lodash@^4.17.20, "lodash@^4.17.21":\n'
        '  version "4.17.21"\n'
        '  resolved "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"\n',
        encoding="utf-8",
    )

    seen_queries: list[dict[str, Any]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        body = json.loads(req.body or b"{}")
        seen_queries.extend(body["queries"])
        return _json_response({"results": [{} for _ in body["queries"]]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert seen_queries == [
        {"package": {"ecosystem": "npm", "name": "@scope/pkg"}, "version": "1.1.5"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.21"},
    ]

    bad_target = tmp_path / "bad_repo"
    bad_target.mkdir()
    (bad_target / "yarn.lock").write_text(
        "# yarn lockfile v1\n\n"
        '"pkg@^1.0.0"trailing:\n'
        '  version "1.0.0"\n'
        '  resolved "https://registry.yarnpkg.com/pkg/-/pkg-1.0.0.tgz"\n',
        encoding="utf-8",
    )
    bad_res = OsvScanner().scan(_make_context(bad_target))
    assert bad_res.status is ScannerStatus.FAILED
    assert bad_res.raw_findings == ()


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("poetry.lock", '[metadata]\nlock-version = "3.0"\n'),
        ("uv.lock", "version = 2\n"),
        ("uv.lock", "version = true\n"),
        ("package-lock.json", '{"lockfileVersion": 4, "packages": {}}'),
        ("package-lock.json", '{"lockfileVersion": 3, "packages": {}, "x": NaN}'),
        ("pnpm-lock.yaml", "lockfileVersion: '7.0'\npackages: {}\n"),
        ("pnpm-lock.yaml", "!!python/object/apply:os.system ['echo pwn']\n"),
        ("yarn.lock", "__metadata:\n  version: 7\n"),
        ("yarn.lock", "__metadata:\n  version: 9\n"),
        ("yarn.lock", "no-header@^1.0.0:\n  version \"1.0.0\"\n"),
    ],
)
def test_unsupported_or_malformed_lockfiles_fail_atomically(
    tmp_path: Path, filename: str, content: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "sub").mkdir()
    (target / "sub" / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )
    (target / filename).write_text(content, encoding="utf-8")

    result = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("malformed lockfile must fail before OSV")
        )
    ).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


@pytest.mark.parametrize(
    ("filename", "payload_builder"),
    [
        (
            "package-lock.json",
            lambda d: ('{"a":' * d) + "1" + ("}" * d),
        ),
        (
            "pnpm-lock.yaml",
            lambda d: ("[" * d) + "1" + ("]" * d),
        ),
        (
            "yarn.lock",
            lambda d: ("[" * d) + "1" + ("]" * d),
        ),
        (
            "poetry.lock",
            lambda d: "a = " + ("[" * d) + "1" + ("]" * d),
        ),
        (
            "uv.lock",
            lambda d: "a = " + ("[" * d) + "1" + ("]" * d),
        ),
    ],
)
def test_excessively_nested_lockfiles_fail_atomically_without_recursion_error(
    tmp_path: Path,
    filename: str,
    payload_builder: Callable[[int], str],
) -> None:
    depth = max(sys.getrecursionlimit(), 1500) + 500
    target = tmp_path / "repo"
    target.mkdir()
    (target / "sub").mkdir()
    (target / "sub" / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )
    (target / filename).write_text(payload_builder(depth), encoding="utf-8")

    result = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("nested lockfile must fail before OSV")
        )
    ).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None


@pytest.mark.parametrize(
    ("filename", "module_obj", "attr_name"),
    [
        ("poetry.lock", osv_module.tomllib, "loads"),
        ("uv.lock", osv_module.tomllib, "loads"),
        ("package-lock.json", osv_module.json, "loads"),
        ("pnpm-lock.yaml", osv_module.yaml, "safe_load"),
        ("yarn.lock", osv_module.yaml, "safe_load"),
    ],
)
def test_parsers_handle_explicit_recursion_error_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    filename: str,
    module_obj: Any,
    attr_name: str,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "valid").mkdir()
    (target / "valid" / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )
    (target / filename).write_text("placeholder", encoding="utf-8")

    def raise_recursion(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(module_obj, attr_name, raise_recursion)

    result = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("RecursionError must fail before OSV")
        )
    ).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None


def test_read_and_parse_lockfile_handles_recursion_error_directly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    def raise_recursion(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(osv_module, "_parse_requirements_txt", raise_recursion)

    result = OsvScanner(
        transport=_FakeOsvTransport(
            lambda _req: pytest.fail("RecursionError must fail before OSV")
        )
    ).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "excessive nesting depth" in result.error


# ---------------------------------------------------------------------------
# Deduplication, dual-query npm, batching, pagination, GET id, severity & CWE
# ---------------------------------------------------------------------------


def test_deduplication_across_multiple_lockfiles_preserves_all_locations(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "Requests==2.31.0\n", encoding="utf-8"
    )
    sub = target / "backend"
    sub.mkdir()
    (sub / "poetry.lock").write_text(
        '[metadata]\nlock-version = "2.0"\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
        encoding="utf-8",
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            queries = json.loads(req.body or b"{}")["queries"]
            assert len(queries) == 1
            return _json_response(
                {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "PYSEC-1"}]}]}
            )
        vuln_id = req.path.rsplit("/", 1)[1]
        return _json_response(
            {"id": vuln_id, "aliases": ["CVE-2024-9999"]}
        )

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert len(result.raw_findings) == 2
    assert [f["id"] for f in result.raw_findings] == ["GHSA-1", "PYSEC-1"]
    for finding in result.raw_findings:
        assert finding["locations"] == [
            {
                "file_path": "backend/poetry.lock",
                "line": None,
                "lockfile_format": "poetry.lock",
            },
            {
                "file_path": "requirements.txt",
                "line": 1,
                "lockfile_format": "requirements.txt",
            },
        ]
        assert finding["lockfile_path"] == "backend/poetry.lock"


def test_npm_mixed_case_dual_query_preserves_identity_and_purl(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/@MyOrg/JSONStream": {"version": "1.3.5"},
                    "node_modules/jsonstream": {"version": "1.3.5"},
                },
            }
        ),
        encoding="utf-8",
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            body = json.loads(req.body or b"{}")
            assert body["queries"] == [
                {
                    "package": {"ecosystem": "npm", "name": "@MyOrg/JSONStream"},
                    "version": "1.3.5",
                },
                {
                    "package": {"ecosystem": "npm", "name": "@myorg/jsonstream"},
                    "version": "1.3.5",
                },
                {
                    "package": {"ecosystem": "npm", "name": "jsonstream"},
                    "version": "1.3.5",
                },
            ]
            return _json_response(
                {
                    "results": [
                        {},
                        {"vulns": [{"id": "GHSA-1111-2222-3333"}]},
                        {},
                    ]
                }
            )
        return _json_response(
            {
                "id": "GHSA-1111-2222-3333",
                "aliases": ["CVE-2024-0001"],
                "affected": [
                    {
                        "package": {
                            "ecosystem": "npm",
                            "name": "@myorg/jsonstream",
                        },
                        "severity": [
                            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}
                        ],
                    }
                ],
            }
        )

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert len(result.raw_findings) == 1
    finding = result.raw_findings[0]
    assert finding["package_name"] == "@MyOrg/JSONStream"
    assert finding["purl"] == "pkg:npm/%40MyOrg/JSONStream@1.3.5"
    assert finding["severity_source"] == "affected"


def test_affected_matches_dep_preserves_npm_case_sensitivity_and_query_names(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/jsonstream": {"version": "1.3.5"},
                    "node_modules/MixedPkg": {"version": "2.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            return _json_response(
                {
                    "results": [
                        {"vulns": [{"id": "GHSA-MIXED-COMPAT"}]},
                        {},
                        {"vulns": [{"id": "GHSA-LOWER-STRICT"}]},
                    ]
                }
            )
        if req.path.endswith("GHSA-LOWER-STRICT"):
            return _json_response(
                {
                    "id": "GHSA-LOWER-STRICT",
                    "severity": [
                        {"type": "CVSS_V3", "score": "VULN-FALLBACK"}
                    ],
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "JSONStream",
                                "purl": "pkg:npm/JSONStream@1.3.5",
                            },
                            "severity": [
                                {"type": "CVSS_V3", "score": "WRONG-UPPER"}
                            ],
                            "database_specific": {"cwe_ids": ["CWE-999"]},
                        },
                        {
                            "package": {
                                "purl": "pkg:npm/JsonStream@1.3.5",
                            },
                            "severity": [
                                {"type": "CVSS_V3", "score": "WRONG-PURL"}
                            ],
                        },
                    ],
                }
            )
        return _json_response(
            {
                "id": "GHSA-MIXED-COMPAT",
                "affected": [
                    {
                        "package": {
                            "purl": "pkg:npm/MIXEDPKG@2.0.0",
                        },
                        "severity": [
                            {"type": "CVSS_V3", "score": "WRONG-ALL-CAPS"}
                        ],
                    },
                    {
                        "package": {
                            "purl": "pkg:npm/mixedpkg@2.0.0",
                        },
                        "severity": [
                            {"type": "CVSS_V3", "score": "COMPAT-LOWER-PURL"}
                        ],
                    },
                ],
            }
        )

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    by_pkg = {f["package_name"]: f for f in result.raw_findings}

    lower_f = by_pkg["jsonstream"]
    assert lower_f["severity"] == [{"type": "CVSS_V3", "score": "VULN-FALLBACK"}]
    assert lower_f["severity_source"] == "vulnerability"
    assert lower_f["cwe_ids"] == []

    mixed_f = by_pkg["MixedPkg"]
    assert mixed_f["severity"] == [
        {"type": "CVSS_V3", "score": "COMPAT-LOWER-PURL"}
    ]
    assert mixed_f["severity_source"] == "affected"


def test_per_query_pagination_and_batch_chunking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_module, "VIBEGUARD_MAX_BATCH_QUERIES", 2)
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "pkg-a==1.0.0\npkg-b==1.0.0\npkg-c==1.0.0\n",
        encoding="utf-8",
    )

    batch_calls: list[list[dict[str, Any]]] = []

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            queries = json.loads(req.body or b"{}")["queries"]
            batch_calls.append(queries)
            if len(batch_calls) == 1:
                return _json_response(
                    {
                        "results": [
                            {
                                "vulns": [{"id": "PYSEC-1"}],
                                "next_page_token": "tok-a-2",
                            },
                            {},
                        ]
                    }
                )
            if len(batch_calls) == 2:
                return _json_response({"results": [{}]})
            assert queries == [
                {
                    "package": {"ecosystem": "PyPI", "name": "pkg-a"},
                    "version": "1.0.0",
                    "page_token": "tok-a-2",
                }
            ]
            return _json_response({"results": [{"vulns": [{"id": "GHSA-2"}]}]})

        vuln_id = req.path.rsplit("/", 1)[1]
        return _json_response({"id": vuln_id})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert len(batch_calls) == 3
    assert [f["id"] for f in result.raw_findings] == ["GHSA-2", "PYSEC-1"]


@pytest.mark.parametrize(
    "bad_vuln_payload",
    [
        {},
        {"id": ""},
        {"id": 123},
        {"id": ["GHSA-1111-2222-3333"]},
        {"id": "GHSA-9999-8888-7777", "aliases": ["GHSA-1111-2222-3333"]},
    ],
)
def test_vuln_get_id_validation_rejects_missing_invalid_or_mismatched_id(
    tmp_path: Path, bad_vuln_payload: dict[str, Any]
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            return _json_response(
                {"results": [{"vulns": [{"id": "GHSA-1111-2222-3333"}]}]}
            )
        return _json_response(bad_vuln_payload)

    transport = _FakeOsvTransport(handler)
    result = OsvScanner(transport=transport).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert transport.closed is True
    assert len(transport.requests) == 2


def test_severity_precedence_no_cross_package_mixing_and_cwe_extraction(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "target-pkg==1.2.3\nno-sev-pkg==1.0.0\n", encoding="utf-8"
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            return _json_response(
                {
                    "results": [
                        {"vulns": [{"id": "GHSA-NO-SEV"}]},
                        {"vulns": [{"id": "GHSA-TARGET"}]},
                    ]
                }
            )
        if req.path.endswith("GHSA-TARGET"):
            return _json_response(
                {
                    "id": "GHSA-TARGET",
                    "aliases": ["CVE-2025-1234"],
                    "severity": [{"type": "CVSS_V3", "score": "VULN-FALLBACK"}],
                    "database_specific": {"cwe_ids": ["cwe-79"]},
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "PyPI",
                                "name": "unrelated-pkg",
                            },
                            "severity": [
                                {"type": "CVSS_V3", "score": "UNRELATED"}
                            ],
                            "database_specific": {"cwe_ids": ["CWE-999"]},
                        },
                        {
                            "package": {
                                "ecosystem": "PyPI",
                                "name": "target-pkg",
                            },
                            "versions": ["1.2.3"],
                            "severity": [
                                {"type": "CVSS_V3", "score": "PKG-SPECIFIC"}
                            ],
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [
                                        {"introduced": "0"},
                                        {"fixed": "1.2.4"},
                                    ],
                                }
                            ],
                            "ecosystem_specific": {"cwes": [{"id": "CWE-89"}]},
                            "database_specific": {"severity": "HIGH"},
                        },
                    ],
                }
            )
        return _json_response({"id": "GHSA-NO-SEV"})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    by_pkg = {f["package_name"]: f for f in result.raw_findings}

    target_f = by_pkg["target-pkg"]
    assert target_f["severity"] == [
        {"type": "CVSS_V3", "score": "PKG-SPECIFIC"}
    ]
    assert target_f["severity_source"] == "affected"
    assert target_f["ecosystem_severity"] == "HIGH"
    assert target_f["cwe_ids"] == ["CWE-79", "CWE-89"]
    assert target_f["fixed_versions"] == ["1.2.4"]

    no_sev_f = by_pkg["no-sev-pkg"]
    assert no_sev_f["severity"] == []
    assert no_sev_f["severity_source"] is None
    assert no_sev_f["ecosystem_severity"] is None
    assert no_sev_f["cwe_ids"] == []


# ---------------------------------------------------------------------------
# Retries, HTTP/JSON errors, partial failures, and sanitization
# ---------------------------------------------------------------------------


def test_partial_vuln_fetch_failure_returns_atomic_failed(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    def handler(req: _RecordedRequest) -> HttpResponse:
        if req.path == "/v1/querybatch":
            return _json_response(
                {
                    "results": [
                        {"vulns": [{"id": "GHSA-OK"}, {"id": "GHSA-FAIL"}]}
                    ]
                }
            )
        if req.path.endswith("GHSA-OK"):
            return _json_response({"id": "GHSA-OK"})
        return HttpResponse(
            status=404,
            headers={},
            body=b"SENSITIVE_UPSTREAM_BODY",
        )

    transport = _FakeOsvTransport(handler)
    result = OsvScanner(transport=transport).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert transport.closed is True
    assert result.error is not None
    assert "SENSITIVE_UPSTREAM_BODY" not in result.error


def test_429_and_503_retries_succeed_without_leaking_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_module.time, "sleep", lambda _d: None)
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    attempts = 0

    def handler(_req: _RecordedRequest) -> HttpResponse:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return HttpResponse(
                status=429,
                headers={"retry-after": "1"},
                body=b"SECRET_BODY",
            )
        return _json_response({"results": [{}]})

    result = OsvScanner(transport=_FakeOsvTransport(handler)).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert attempts == 2


@pytest.mark.parametrize(
    "bad_body",
    [
        b"{not-json",
        b'{"results": [{"vulns": []}], "extra": NaN}',
        b'{"results": []}',
        b'{"results": [{"vulns": [{"id": "../escape"}]}]}',
        b'{"results": [{"next_page_token": ""}]}',
    ],
)
def test_malformed_osv_batch_responses_fail_atomically(
    tmp_path: Path, bad_body: bytes
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    transport = _FakeOsvTransport(
        lambda _req: HttpResponse(status=200, headers={}, body=bad_body)
    )
    result = OsvScanner(transport=transport).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert transport.closed is True


# ---------------------------------------------------------------------------
# Production _StdlibOsvTransport deadline & post-operation tests
# ---------------------------------------------------------------------------


def test_prod_transport_dns_completes_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    clock = _FakeClock([100.0, 100.5, 100.5, 115.0])
    monkeypatch.setattr(osv_module.time, "monotonic", clock)

    fake_sock = _FakeStreamSocket()
    connect_called = False

    def fake_getaddrinfo(*_args: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))]

    def fake_sock_factory(*_args: Any) -> _FakeStreamSocket:
        nonlocal connect_called
        connect_called = True
        return fake_sock

    transport = _StdlibOsvTransport(
        getaddrinfo=fake_getaddrinfo,
        socket_factory=fake_sock_factory,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert connect_called is False


def test_prod_transport_connect_completes_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    clock = _FakeClock([100.0, 101.0, 101.0, 101.0, 101.0, 112.0])
    monkeypatch.setattr(osv_module.time, "monotonic", clock)

    handshake_called = False

    def mark_handshake() -> None:
        nonlocal handshake_called
        handshake_called = True

    fake_sock = _FakeStreamSocket(on_handshake=mark_handshake)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert handshake_called is False
    assert fake_sock.closed is True


def test_prod_transport_handshake_completes_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    clock = _FakeClock(
        [100.0, 101.0, 101.0, 101.0, 101.0, 101.0, 101.0, 101.0, 115.0]
    )
    monkeypatch.setattr(osv_module.time, "monotonic", clock)

    send_called = False

    def mark_send(_data: bytes) -> int:
        nonlocal send_called
        send_called = True
        return len(_data)

    fake_sock = _FakeStreamSocket(on_send=mark_send)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert send_called is False
    assert fake_sock.closed is True


def test_prod_transport_send_completes_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    recv_called = False

    def slow_send(raw: bytes) -> int:
        now[0] = 115.0
        return len(raw)

    def mark_recv(_count: int) -> bytes:
        nonlocal recv_called
        recv_called = True
        return b""

    fake_sock = _FakeStreamSocket(on_send=slow_send, on_recv=mark_recv)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert recv_called is False
    assert fake_sock.closed is True


def test_prod_transport_slow_headers_exceeds_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    def trickle_headers(call_no: int) -> bytes:
        if call_no == 1:
            now[0] += 4.0
            return b"HTTP/1.1 200 OK\r\n"
        if call_no == 2:
            now[0] += 4.0
            return b"Content-Type: application/json\r\n"
        now[0] += 4.0
        return b"X-Slow: 1\r\n\r\n{}"

    fake_sock = _FakeStreamSocket(on_recv=trickle_headers)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert fake_sock.closed is True


def test_prod_transport_headers_finish_after_deadline_before_body_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    recv_calls = 0

    def late_headers(_call_no: int) -> bytes:
        nonlocal recv_calls
        recv_calls += 1
        now[0] = 110.5
        return b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n"

    fake_sock = _FakeStreamSocket(on_recv=late_headers)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert recv_calls == 1
    assert fake_sock.closed is True


def test_prod_transport_trickle_chunked_body_and_post_recv_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    def trickle_chunked(call_no: int) -> bytes:
        if call_no == 1:
            return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        if call_no == 2:
            now[0] += 4.0
            return b'10\r\n{"results": [{}]\r\n'
        now[0] += 7.0
        return b"0\r\n\r\n"

    fake_sock = _FakeStreamSocket(on_recv=trickle_chunked)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert fake_sock.closed is True


def test_prod_transport_body_finishes_after_deadline_before_return(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])
    payload = b'{"results": [{}]}'

    def body_finishes_late(call_no: int) -> bytes:
        if call_no == 1:
            return (
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            )
        now[0] = 110.5
        return payload

    fake_sock = _FakeStreamSocket(on_recv=body_finishes_late)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert fake_sock.closed is True


def test_prod_transport_close_delimited_eof_finishes_after_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    def close_delimited_late_eof(call_no: int) -> bytes:
        if call_no == 1:
            return (
                b"HTTP/1.1 200 OK\r\n"
                b"Connection: close\r\n\r\n"
                b'{"results": [{}]}'
            )
        now[0] = 110.5
        return b""

    fake_sock = _FakeStreamSocket(on_recv=close_delimited_late_eof)
    transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: fake_sock,
        ssl_context=_FakeSslContext(fake_sock),  # type: ignore[arg-type]
    )
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert fake_sock.closed is True


def test_transport_returns_200_right_as_deadline_expires_fails_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    now = [100.0]
    monkeypatch.setattr(osv_module.time, "monotonic", lambda: now[0])

    def late_response(_req: _RecordedRequest) -> HttpResponse:
        now[0] = 110.5
        return _json_response({"results": [{}]})

    transport = _FakeOsvTransport(late_response)
    result = OsvScanner(transport=transport).scan(
        _make_context(target, timeout_seconds=10)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert transport.closed is True


def test_prod_transport_rejects_oversized_response_and_redirects(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    oversized_sock = _FakeStreamSocket(
        chunks=[
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n",
        ]
    )
    oversized_transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: oversized_sock,
        ssl_context=_FakeSslContext(oversized_sock),  # type: ignore[arg-type]
    )
    res_oversized = OsvScanner(transport=oversized_transport).scan(
        _make_context(target)
    )
    assert res_oversized.status is ScannerStatus.FAILED
    assert res_oversized.raw_findings == ()
    assert oversized_sock.closed is True

    redirect_sock = _FakeStreamSocket(
        chunks=[
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
        ]
    )
    redirect_transport = _StdlibOsvTransport(
        getaddrinfo=lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 443))
        ],
        socket_factory=lambda *_a: redirect_sock,
        ssl_context=_FakeSslContext(redirect_sock),  # type: ignore[arg-type]
    )
    res_redirect = OsvScanner(transport=redirect_transport).scan(
        _make_context(target)
    )
    assert res_redirect.status is ScannerStatus.FAILED
    assert res_redirect.raw_findings == ()
