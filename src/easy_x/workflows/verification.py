"""Post-change acceptance: local deployment probes plus the public edge check."""

import base64
import binascii
from collections.abc import Mapping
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
_SITE_PORTS: Mapping[ProtocolId, int] = {
    ProtocolId.REALITY: PORT_LOCAL_REALITY_CAMOUFLAGE,
    ProtocolId.CLOUDFLARE: PORT_PUBLIC_HTTPS,
    ProtocolId.REALITY_CLOUDFRONT: PORT_LOCAL_REALITY_CAMOUFLAGE,
    ProtocolId.REALITY_CLOUDFLARE: PORT_LOCAL_REALITY_CAMOUFLAGE,
}

# 端口就绪与 systemd 的 active 不同步：Type=simple 的单元一 fork 就报 active，监听是随后才绑上的。
_READY_POLL_ATTEMPTS = 25
_READY_POLL_SECONDS = 0.2

_Check = tuple[str, bool, str]


@dataclass(frozen=True)
class VerificationReport:
    """Every acceptance check that ran, with its verdict and evidence."""

    checks: tuple[tuple[str, bool, str], ...]


def verify_local_deployment(
    container: ServiceContainer, state: State, *, blocked: bool = False
) -> VerificationReport:
    """Assert the local services, ports, TLS material and Caddy guards are live."""
    spec = get_topology(state.protocol)
    if spec.cdn_provider == "cloudflare":
        site_host = state.cf_node_domain
    elif spec.cert_topology == "single_le" and spec.cdn_provider != "none":
        site_host = state.direct_domain
    elif state.deploy_subscription:
        site_host = state.subscription_domain
    else:
        # 模式 1 不部署订阅时只剩直连站点。
        site_host = state.direct_domain
    if site_host is None:
        raise ConfigError(f"{state.protocol.value} 缺少本机站点域名")
    origin_headers: dict[str, str] = {}
    if spec.edge_guard == "origin_secret":
        if state.origin_header_secret is None:
            raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
        origin_headers = {ORIGIN_KEY_HEADER: state.origin_header_secret.reveal()}
    checks: list[_Check] = [
        ("caddy_service", container.systemd.is_active(CADDY_UNIT), CADDY_UNIT),
        (
            "proxy_service",
            container.systemd.is_active(container.proxy_unit(state)),
            container.proxy_unit(state),
        ),
    ]
    # 阻断态只摘掉 CDN 回源口 10086：Xray 的本地 StatsService 口（10085）在任何拓扑、
    # 任何阻断态都必须在线，否则按用户计量整段停摆，所以这里绝不跳它。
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
    # 模式 1 不部署订阅时只有直连域名一张证书；模式 4 的第二站点与订阅无关。
    second_site = spec.cert_topology == "split_le" and (
        spec.cdn_provider == "cloudflare" or state.deploy_subscription
    )
    lineage = CERTBOT_LINEAGE_CDN if second_site else CERTBOT_LINEAGE_DIRECT
    info = container.certbot.read_cert_info(lineage)
    if info is None:
        checks.append(("origin_tls_fingerprint", False, f"lineage {lineage} 不存在，无法校验指纹"))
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
    probe_method = "POST" if spec.edge_guard == "origin_secret" else "GET"
    try:
        missing = container.http.request(
            probe_method,
            f"{base}{_NOT_FOUND_PROBE}",
            headers=origin_headers or None,
            resolve_ip="127.0.0.1",
        )
        detail = (
            "状态 405（本机源站头守卫未命中，请检查 Caddy 配置或重载）"
            if missing.status == 405 and probe_method == "POST"
            else f"状态 {missing.status}"
        )
        checks.append(("unknown_path_404", missing.status == 404, detail))
    except EasyXError as exc:
        checks.append(("unknown_path_404", False, str(exc)))
    camo_domain = state.direct_domain if spec.direct_reality else state.cf_node_domain
    if camo_domain is None:
        raise ConfigError(f"{state.protocol.value} 缺少伪装站域名")
    camo_port = (
        PORT_LOCAL_REALITY_CAMOUFLAGE if spec.direct_reality else _SITE_PORTS[state.protocol]
    )
    try:
        response = container.http.request(
            "GET", f"https://{camo_domain}:{camo_port}/", resolve_ip="127.0.0.1"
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
    if state.deploy_subscription and state.user_vless_uuids:
        # 订阅已按户分发时，用首个合法 Token 实测一次：200 且产物里必须有该用户专属 UUID，
        # 否则订阅按户路由（Caddy map/root）或按户渲染有一头没生效。报告只留状态码。
        probe_user = sorted(state.subscription_config.allowed_tokens)[0]
        secret = state.subscription_config.allowed_tokens[probe_user].reveal()
        uid_bytes = state.user_vless_uuids[probe_user].encode("utf-8")
        try:
            response = container.http.request(
                "GET",
                f"{base}/subscribe?token={secret}",
                headers=origin_headers or None,
                resolve_ip="127.0.0.1",
            )
            try:
                decoded = base64.b64decode(response.body.strip())
            except binascii.Error:
                # 订阅产物不保证是 base64（如 mihomo.yaml）：解不开就只按原文比对。
                decoded = b""
            has_uid = uid_bytes in response.body or uid_bytes in decoded
            detail = f"状态 {response.status}"
            if not has_uid:
                detail += "，响应未包含该用户专属 UUID"
            checks.append(("subscribe_user_uuid", response.status == 200 and has_uid, detail))
        except EasyXError as exc:
            # 探测 URL 里带的是合法 Token：明细先抹掉 Token 再写进验收报告。
            checks.append(("subscribe_user_uuid", False, str(exc).replace(secret, "***")))
    _raise_on_failure(checks, "本机验收失败")
    return VerificationReport(checks=tuple(checks))


def verify_public_deployment(
    container: ServiceContainer,
    state: State,
    *,
    expected_cert_sha256: str | None = None,
) -> VerificationReport:
    """Assert the public edge rejects an invalid token, or still serves the node site.

    已部署订阅时要求带无效 Token 拿 403，验 Token 守卫；未部署订阅时只要求公网入口可达
    （未知路径 404），验 CDN 到源站的链路没被切断。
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
        method, name, path, expected = "GET", "public_token_guard", _SUBSCRIBE_PROBE, 403
    elif spec.edge_guard == "origin_secret":
        # 不带源站头且用 POST 探测未知路径：CDN 正确注入源站头时进入 @easy_x_valid_origin
        # 兜底返回 404；缺失源站头时落入伪装站 @easy_x_camo_bad_method 返回 405。
        method, name, path, expected = "POST", "public_unknown_path_404", _NOT_FOUND_PROBE, 404
    else:
        method, name, path, expected = "GET", "public_unknown_path_404", _NOT_FOUND_PROBE, 404
    try:
        response = container.http.request(method, f"https://{host}{path}")
        detail = (
            "状态 405（CDN 未注入源站头，请检查 Cloudflare Transform Rule 或 CloudFront 源站头）"
            if response.status == 405 and method == "POST"
            else f"状态 {response.status}"
        )
        checks.append((name, response.status == expected, detail))
    except EasyXError as exc:
        checks.append((name, False, str(exc)))
    _raise_on_failure(checks, "公网验收失败")
    return VerificationReport(checks=tuple(checks))


def _raise_on_failure(checks: list[_Check], summary: str) -> None:
    failed = [f"{name}: {detail}" for name, ok, detail in checks if not ok]
    if failed:
        raise VerificationError(f"{summary}：" + "; ".join(failed))
