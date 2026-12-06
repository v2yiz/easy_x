"""Post-change acceptance: local deployment probes plus the public edge check."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    ORIGIN_KEY_HEADER,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import ConfigError, EasyXError, VerificationError
from easy_x.domain.models import State
from easy_x.domain.topology import ProtocolId, get_topology, required_listen_ports
from easy_x.workflows._common import listening_tcp_ports
from easy_x.workflows.container import CADDY_UNIT, ServiceContainer

_SUBSCRIBE_PROBE = "/subscribe?token=invalid"
_NOT_FOUND_PROBE = "/__easy_x_404_check__"
_GRPC_PROBE_CONTENT_TYPE = "Content-Type: application/grpc"
_GRPC_PROBE_USER_AGENT = "easy_x/grpc-probe"
_GRPC_PROBE_TIMEOUT_SECONDS = 10.0
_CF_ORIGIN_ERROR_STATUSES = frozenset({502, 520, 521, 522, 523, 524, 525, 526})
_GRPC_DISABLED_MESSAGE = (
    "公网 gRPC 探活返回 403：请先确认 Cloudflare 控制台 Network → gRPC 已设为 On；"
    "若已开启，则可能被安全规则拦截（WAF / Bot Fight / 速率限制），"
    "请为 /__easy_x_404_check__ 放行或跳过相应规则"
)
_GRPC_MISSING_ORIGIN_HEADER_MESSAGE = (
    "未收到源站头注入（状态 405）：请检查 Cloudflare Transform Rule 是否存在或已更新"
)
_SITE_PORTS: Mapping[ProtocolId, int] = {
    ProtocolId.REALITY: PORT_LOCAL_REALITY_CAMOUFLAGE,
    ProtocolId.REALITY_CLOUDFRONT: PORT_LOCAL_REALITY_CAMOUFLAGE,
    ProtocolId.REALITY_CLOUDFLARE: PORT_LOCAL_REALITY_CAMOUFLAGE,
    ProtocolId.REALITY_CLOUDFLARE_SINGBOX: PORT_LOCAL_REALITY_CAMOUFLAGE,
}

# 端口就绪与 systemd 的 active 不同步：Type=simple 的单元一 fork 就报 active，监听是随后才绑上的。
_READY_POLL_ATTEMPTS = 25
_READY_POLL_SECONDS = 0.2

_Check = tuple[str, bool, str]


@dataclass(frozen=True)
class VerificationReport:
    """Every acceptance check that ran, with its verdict and evidence."""

    checks: tuple[tuple[str, bool, str], ...]


def _origin_guard_headers(state: State) -> dict[str, str]:
    """The origin guard header this topology must send; empty when none is used."""
    if get_topology(state.protocol).edge_guard != "origin_secret":
        return {}
    secret = state.origin_header_secret
    if secret is None:
        raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
    return {ORIGIN_KEY_HEADER: secret.reveal()}


def verify_local_deployment(
    container: ServiceContainer, state: State, *, blocked: bool = False
) -> VerificationReport:
    """Assert the local services, ports, TLS material and Caddy guards are live."""
    spec = get_topology(state.protocol)
    if spec.cert_topology == "single_le" and spec.cdn_provider != "none":
        site_host = state.direct_domain
    elif spec.cdn_provider == "cloudflare":
        site_host = state.cf_node_domain
    elif state.deploy_subscription:
        site_host = state.subscription_domain
    else:
        # 模式 1 不部署订阅时只剩直连站点。
        site_host = state.direct_domain
    if site_host is None:
        raise ConfigError(f"{state.protocol.value} 缺少本机站点域名")
    origin_headers = _origin_guard_headers(state)
    checks: list[_Check] = [
        ("caddy_service", container.systemd.is_active(CADDY_UNIT), CADDY_UNIT),
        (
            "proxy_service",
            container.systemd.is_active(container.proxy_unit(state)),
            container.proxy_unit(state),
        ),
    ]
    skip_port = PORT_LOCAL_CDN_BACKEND if blocked else None
    required = [port for port in required_listen_ports(state.protocol) if port != skip_port]
    listening = listening_tcp_ports(container)
    for _ in range(_READY_POLL_ATTEMPTS - 1):
        if set(required) <= listening:
            break
        container.clock.sleep(_READY_POLL_SECONDS)
        listening = listening_tcp_ports(container)
    for port in required:
        checks.append((f"listen_{port}", port in listening, f"端口 {port} 未监听"))
    # 模式 1 不部署订阅时只有直连域名一张证书；模式 2/3 的第二站点与订阅无关。
    second_site = spec.cert_topology == "split_le" and (
        spec.cdn_provider == "cloudflare" or state.deploy_subscription
    )
    lineage = CERTBOT_LINEAGE_CDN if second_site else CERTBOT_LINEAGE_DIRECT
    info = container.certbot.read_cert_info(lineage)
    if info is None:
        checks.append(
            ("origin_tls_fingerprint", False, f"lineage {lineage} 不存在，无法校验指纹")
        )
    else:
        try:
            container.certbot.verify_tls_handshake_fingerprint(
                site_host,
                _SITE_PORTS[state.protocol],
                expected_sha256=info.sha256_fingerprint,
                resolve_ip="127.0.0.1",
            )
            checks.append(("origin_tls_fingerprint", True, lineage))
        except EasyXError as exc:
            checks.append(("origin_tls_fingerprint", False, str(exc)))
    base = f"https://{site_host}:{_SITE_PORTS[state.protocol]}"
    probe = "subscribe_token_guard" if state.deploy_subscription else "subscribe_closed"
    try:
        response = container.http.request(
            "GET",
            f"{base}{_SUBSCRIBE_PROBE}",
            headers=origin_headers or None,
            resolve_ip="127.0.0.1",
        )
        if state.deploy_subscription:
            header_names = {name.lower() for name in response.headers}
            checks.append(
                ("subscribe_token_guard", response.status == 403, f"状态 {response.status}")
            )
            checks.append(
                ("subscribe_noindex_header", "x-robots-tag" in header_names, "缺少 X-Robots-Tag")
            )
        else:
            # 未部署订阅：订阅路径必须和其它未知路径一样 404，才算真的关掉了。
            checks.append(("subscribe_closed", response.status == 404, f"状态 {response.status}"))
    except EasyXError as exc:
        checks.append((probe, False, str(exc)))
    try:
        missing = container.http.request(
            "GET",
            f"{base}{_NOT_FOUND_PROBE}",
            headers=origin_headers or None,
            resolve_ip="127.0.0.1",
        )
        checks.append(("unknown_path_404", missing.status == 404, f"状态 {missing.status}"))
    except EasyXError as exc:
        checks.append(("unknown_path_404", False, str(exc)))
    domain = state.direct_domain
    if domain is None:
        raise ConfigError(f"{state.protocol.value} 缺少直连域名")
    try:
        response = container.http.request(
            "GET", f"https://{domain}:{PORT_LOCAL_REALITY_CAMOUFLAGE}/", resolve_ip="127.0.0.1"
        )
        expected = container.fs.read_bytes(container.paths.camouflage_dir / "index.html")
        checks.append(
            (
                "camouflage_bytes",
                response.status == 200 and response.body == expected,
                f"状态 {response.status}",
            )
        )
    except (EasyXError, OSError) as exc:
        checks.append(("camouflage_bytes", False, str(exc)))
    _raise_on_failure(checks, "本机验收失败")
    return VerificationReport(checks=tuple(checks))


@dataclass(frozen=True)
class _GrpcProbeResult:
    """Outcome of one HTTP/2 gRPC-typed probe through Cloudflare."""

    ok: bool
    detail: str
    is_403: bool = False


def _probe_cloudflare_grpc(container: ServiceContainer, host: str) -> _GrpcProbeResult:
    """Send one HTTP/2 gRPC-typed POST through Cloudflare without the origin guard header.

    不带 X-Easy-X-Origin-Key：返回 404 同时证明 Cloudflare 已放行 gRPC 且 Transform Rule
    正确注入了源站头；未注入源站头时 Caddy 会落入伪装站 POST 守卫返回 405。
    Cloudflare 在未开 gRPC 与 WAF 拦截时均可能返回 HTML 403，因此统一按 403 处理并允许重试。
    """
    result = container.runner.run(
        [
            "curl",
            "--http2",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            str(int(_GRPC_PROBE_TIMEOUT_SECONDS)),
            "-A",
            _GRPC_PROBE_USER_AGENT,
            "-X",
            "POST",
            "-H",
            _GRPC_PROBE_CONTENT_TYPE,
            f"https://{host}{_NOT_FOUND_PROBE}",
        ],
        timeout=_GRPC_PROBE_TIMEOUT_SECONDS + 5.0,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or f"curl 退出码 {result.returncode}"
        return _GrpcProbeResult(False, detail)
    status_text = result.stdout.strip()
    if not status_text.isdigit():
        return _GrpcProbeResult(False, f"无法解析状态码 {status_text!r}")
    status = int(status_text)
    if status == 403:
        return _GrpcProbeResult(False, _GRPC_DISABLED_MESSAGE, is_403=True)
    if status == 405:
        return _GrpcProbeResult(False, _GRPC_MISSING_ORIGIN_HEADER_MESSAGE)
    if status in _CF_ORIGIN_ERROR_STATUSES:
        return _GrpcProbeResult(
            False,
            f"状态 {status}（Cloudflare 回源失败，请检查安全组 443、Caddy 服务与源站证书）",
        )
    return _GrpcProbeResult(status == 404, f"状态 {status}")


def verify_public_deployment(
    container: ServiceContainer,
    state: State,
    *,
    expected_cert_sha256: str | None = None,
    retry_zone_setting: Callable[[str], None] | None = None,
    on_grpc_403_warning: Callable[[str], None] | None = None,
) -> VerificationReport:
    """Assert the public edge rejects an invalid token, or still serves the node site.

    已部署订阅时要求带无效 Token 拿 403，验 Token 守卫；未部署订阅时只要求公网入口可达
    （未知路径 404），验 CDN 到源站的链路没被切断。模式 3 另经 HTTP/2 探活同时验证
    Cloudflare Zone 已开启 gRPC 且 Transform Rule 源站头注入生效。
    """
    spec = get_topology(state.protocol)
    if spec.cdn_provider == "cloudflare":
        host = state.cf_node_domain
    elif spec.cdn_provider == "none" and not state.deploy_subscription:
        # 纯 Reality 不部署订阅时公网只剩直连站点（Reality 回落伪装站）。
        host = state.direct_domain
    else:
        host = state.subscription_domain
    if host is None:
        raise ConfigError(f"{state.protocol.value} 缺少公网验收域名")
    checks: list[_Check] = []
    if expected_cert_sha256 is not None:
        try:
            container.certbot.verify_tls_handshake_fingerprint(
                host, PORT_PUBLIC_HTTPS, expected_sha256=expected_cert_sha256
            )
            checks.append(("public_tls_fingerprint", True, host))
        except EasyXError as exc:
            checks.append(("public_tls_fingerprint", False, str(exc)))
    if state.deploy_subscription:
        name, path, expected = "public_token_guard", _SUBSCRIBE_PROBE, 403
    else:
        name, path, expected = "public_unknown_path_404", _NOT_FOUND_PROBE, 404
    try:
        response = container.http.request(
            "GET", f"https://{host}{path}", headers=_origin_guard_headers(state) or None
        )
        checks.append((name, response.status == expected, f"状态 {response.status}"))
    except EasyXError as exc:
        checks.append((name, False, str(exc)))
    if spec.cdn_provider == "cloudflare" and spec.cdn_transport == "xhttp":
        probe = _probe_cloudflare_grpc(container, host)
        retried = False
        if probe.is_403 and retry_zone_setting is not None:
            retry_zone_setting(probe.detail)
            probe = _probe_cloudflare_grpc(container, host)
            retried = True
        detail = "重试后 404" if retried and probe.ok else probe.detail
        if probe.is_403 and on_grpc_403_warning is not None:
            on_grpc_403_warning(detail)
            checks.append(("public_cloudflare_grpc", True, f"已告警降级：{detail}"))
        else:
            checks.append(("public_cloudflare_grpc", probe.ok, detail))
    _raise_on_failure(checks, "公网验收失败")
    return VerificationReport(checks=tuple(checks))


def _raise_on_failure(checks: list[_Check], summary: str) -> None:
    failed = [f"{name}: {detail}" for name, ok, detail in checks if not ok]
    if failed:
        raise VerificationError(f"{summary}：" + "; ".join(failed))
