"""HTTPS-only HTTP client with strict redirects, optional IP pinning and CA file."""

import http.client
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import IO

from easy_x.domain.errors import ExternalCommandError, ValidationError
from easy_x.domain.validators import validate_ipv4
from easy_x.ports.system import HttpResponse

_MAX_BODY_BYTES = 64 * 1024 * 1024
_CHUNK_BYTES = 64 * 1024


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Rejects redirects that leave https or hop to another host while pinned."""

    def __init__(self, pinned_host: str | None) -> None:
        self._pinned_host = pinned_host

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https":
            raise ValidationError("https request must not redirect to a non-https url")
        if self._pinned_host is not None and target.hostname != self._pinned_host:
            raise ValidationError("pinned https request must not redirect to another host")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        if target.hostname != urllib.parse.urlsplit(req.full_url).hostname:
            # urllib copies every request header onto the new hop; a bearer token must not
            # travel to a host that merely redirected us.
            redirected.remove_header("Authorization")
        return redirected


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    """Connects to a pinned IPv4 address while keeping the url host name for TLS."""

    def __init__(
        self,
        host: str,
        *,
        port: int,
        resolve_ip: str,
        context: ssl.SSLContext,
        timeout: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._resolve_ip = resolve_ip
        self._port_number = port
        self._timeout_value = timeout
        self._ssl_context = context

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolve_ip, self._port_number), self._timeout_value
        )
        try:
            self.sock = self._ssl_context.wrap_socket(raw_socket, server_hostname=self.host)
        except BaseException:
            raw_socket.close()
            raise


class _PinnedHttpsHandler(urllib.request.HTTPSHandler):
    """HTTPS handler that dials the pinned address for every hop of one request."""

    def __init__(self, *, resolve_ip: str, context: ssl.SSLContext, timeout: float) -> None:
        super().__init__()
        self._resolve_ip = resolve_ip
        self._ssl_context = context
        self._timeout_value = timeout

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        parsed = urllib.parse.urlsplit(req.full_url)
        if not parsed.hostname:
            raise ValidationError("https url must include a host name")
        connection = _PinnedHttpsConnection(
            parsed.hostname,
            port=parsed.port or 443,
            resolve_ip=self._resolve_ip,
            context=self._ssl_context,
            timeout=self._timeout_value,
        )
        try:
            request_headers = dict(req.header_items())
            request_headers["Connection"] = "close"
            connection.request(
                req.get_method(), req.selector, body=req.data, headers=request_headers
            )
            response = connection.getresponse()
            # do_open() normally sets this; the pinned path bypasses it. Without it
            # HTTPResponse.geturl() returns None (or raises on older Pythons).
            response.url = req.get_full_url()
            return response
        except BaseException:
            connection.close()
            raise


def _read_body(response: IO[bytes], *, hostname: str, deadline: float, timeout: float) -> bytes:
    """Read a bounded response body while enforcing one overall deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            # socket 级 timeout 拦不住慢速滴流，整体下载时长也要封顶；
            # 放在读取之前，空响应体（204 / HEAD / 空 500）也不会跳过检查。
            raise ExternalCommandError(f"https request to {hostname} exceeded {timeout:g} seconds")
        chunk = response.read(_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_BODY_BYTES:
            raise ExternalCommandError(
                f"https response from {hostname} exceeds {_MAX_BODY_BYTES} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


class UrllibHttpClient:
    """HttpClient implementation built only on the standard library."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
        resolve_ip: str | None = None,
        ca_file: Path | None = None,
    ) -> HttpResponse:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https":
            raise ValidationError("only https urls are allowed")
        if not parsed.hostname:
            raise ValidationError("https url must include a host name")
        # 每次按需新建：系统包升级（ca-certificates）后不必担心进程内残留旧上下文。
        context = ssl.create_default_context(cafile=None if ca_file is None else str(ca_file))
        if resolve_ip is None:
            opener = urllib.request.build_opener(
                _HttpsOnlyRedirectHandler(None), urllib.request.HTTPSHandler(context=context)
            )
        else:
            validate_ipv4(resolve_ip)
            opener = urllib.request.build_opener(
                _HttpsOnlyRedirectHandler(parsed.hostname),
                _PinnedHttpsHandler(resolve_ip=resolve_ip, context=context, timeout=timeout),
            )
        request = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
        deadline = time.monotonic() + timeout
        try:
            with opener.open(request, timeout=timeout) as response:
                return HttpResponse(
                    status=response.status,
                    headers=dict(response.headers.items()),
                    body=_read_body(
                        response,
                        hostname=parsed.hostname,
                        deadline=deadline,
                        timeout=timeout,
                    ),
                    final_url=response.geturl(),
                )
        except urllib.error.HTTPError as exc:
            try:
                return HttpResponse(
                    status=exc.code,
                    headers=dict(exc.headers.items()) if exc.headers is not None else {},
                    body=_read_body(
                        exc,
                        hostname=parsed.hostname,
                        deadline=deadline,
                        timeout=timeout,
                    ),
                    final_url=exc.geturl(),
                )
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            raise ExternalCommandError(
                f"https request to {parsed.hostname} failed: {exc.reason}"
            ) from None
        except (OSError, http.client.HTTPException) as exc:
            raise ExternalCommandError(
                f"https request to {parsed.hostname} failed: {exc.__class__.__name__}"
            ) from None
