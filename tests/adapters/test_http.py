"""Tests split from orig_adapters.py."""

import http.client
import io
import socket
import threading
import urllib.error
import urllib.request

import pytest

from easy_x.adapters.http import UrllibHttpClient, _HttpsOnlyRedirectHandler
from easy_x.domain.errors import (
    ExternalCommandError,
    ValidationError,
)
from tests.adapters.support import (
    _redirect,
)


def test_https_client_rejects_plain_http_and_invalid_pinned_ip() -> None:
    client = UrllibHttpClient()
    with pytest.raises(ValidationError):
        client.request("GET", "http://example.com/manifest.json")
    with pytest.raises(ValidationError):
        client.request("GET", "https://example.com/manifest.json", resolve_ip="127.0.0.1/8")
    with pytest.raises(ValidationError):
        client.request("GET", "https://example.com/manifest.json", resolve_ip="localhost")


def test_https_client_rejects_downgrade_and_cross_host_redirects() -> None:
    with pytest.raises(ValidationError):
        _redirect(_HttpsOnlyRedirectHandler(None), "http://example.com/next")
    followed = _redirect(_HttpsOnlyRedirectHandler(None), "https://example.com/next")
    assert followed is not None
    assert followed.full_url == "https://example.com/next"
    with pytest.raises(ValidationError):
        _redirect(_HttpsOnlyRedirectHandler("example.com"), "https://elsewhere.example/next")


def test_https_client_drops_the_bearer_token_on_a_cross_host_redirect() -> None:
    def follow(newurl: str) -> urllib.request.Request:
        request = urllib.request.Request(
            "https://api.cloudflare.com/client/v4/zones",
            headers={"Authorization": "Bearer secret-token"},
        )
        followed = _HttpsOnlyRedirectHandler(None).redirect_request(
            request, io.BytesIO(b""), 302, "Found", http.client.HTTPMessage(), newurl
        )
        assert followed is not None
        return followed

    assert follow("https://api.cloudflare.com/client/v4/other").headers["Authorization"] == (
        "Bearer secret-token"
    )
    assert "Authorization" not in follow("https://attacker.example/collect").headers


def test_https_client_deadline_includes_connect_before_the_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"now": 0.0}
    monkeypatch.setattr("easy_x.adapters.http.time.monotonic", lambda: clock["now"])

    class _Response(io.BytesIO):
        status = 200
        headers: dict[str, str] = {}

        def geturl(self) -> str:
            return "https://example.com/x"

        def __enter__(self) -> "_Response":
            return self

        def __exit__(self, *args: object) -> None:
            self.close()

    class _SlowOpener:
        def open(self, request: urllib.request.Request, timeout: float = 0.0) -> _Response:
            clock["now"] += timeout + 1.0
            return _Response(b"body")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, **_k: _SlowOpener())
    with pytest.raises(ExternalCommandError, match="exceeded 5 seconds"):
        UrllibHttpClient().request("GET", "https://example.com/x", timeout=5.0)


def test_https_client_deadline_rejects_an_empty_body_after_a_slow_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"now": 0.0}
    monkeypatch.setattr("easy_x.adapters.http.time.monotonic", lambda: clock["now"])

    class _Response(io.BytesIO):
        status = 204
        headers: dict[str, str] = {}

        def geturl(self) -> str:
            return "https://example.com/x"

        def __enter__(self) -> "_Response":
            return self

        def __exit__(self, *args: object) -> None:
            self.close()

    class _SlowOpener:
        def open(self, request: urllib.request.Request, timeout: float = 0.0) -> _Response:
            clock["now"] += timeout + 1.0
            return _Response(b"")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, **_k: _SlowOpener())
    with pytest.raises(ExternalCommandError, match="exceeded 5 seconds"):
        UrllibHttpClient().request("GET", "https://example.com/x", timeout=5.0)


def test_https_client_deadline_bounds_http_error_bodies(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"now": 0.0}
    monkeypatch.setattr("easy_x.adapters.http.time.monotonic", lambda: clock["now"])

    class _SlowBody(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            clock["now"] += 10.0
            return b"error-body"

    class _ErrorOpener:
        def open(self, request: urllib.request.Request, timeout: float = 0.0) -> object:
            raise urllib.error.HTTPError(
                "https://example.com/x", 500, "boom", http.client.HTTPMessage(), _SlowBody()
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, **_k: _ErrorOpener())
    with pytest.raises(ExternalCommandError, match="exceeded 5 seconds"):
        UrllibHttpClient().request("GET", "https://example.com/x", timeout=5.0)


def test_https_client_maps_connection_failures() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def close_immediately() -> None:
        connection, _ = server.accept()
        connection.close()

    worker = threading.Thread(target=close_immediately, daemon=True)
    worker.start()
    try:
        with pytest.raises(ExternalCommandError):
            UrllibHttpClient().request("GET", f"https://127.0.0.1:{port}/probe", timeout=5.0)
    finally:
        server.close()
        worker.join(timeout=5.0)
