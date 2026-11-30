"""Post-change acceptance: local deployment probes plus the public edge check."""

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
from easy_x.workflows.container import CADDY_UNIT, ServiceContainer

_SUBSCRIBE_PROBE = "/subscribe?token=invalid"
_NOT_FOUND_PROBE = "/__easy_x_404_check__"
_SITE_PORTS: Mapping[ProtocolId, int] = {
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


def _origin_guard_headers(state: State) -> dict[str, str]:
    """The origin guard header this topology must send; empty when none is used."""
    if get_topology(state.protocol).edge_guard != "origin_secret":
        return {}
    secret = state.origin_header_secret
    if secret is None:
        raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
    return {ORIGIN_KEY_HEADER: secret.reveal()}


def _listening_ports(container: ServiceContainer) -> set[int]:
    """Every TCP port `ss` reports as listening."""
    ports: set[int] = set()
    for line in container.runner.run(["ss", "-ltnH"]).stdout.splitlines():
        tokens = line.split()
        if len(tokens) >= 4 and tokens[3].rpartition(":")[2].isdigit():
            ports.add(int(tokens[3].rpartition(":")[2]))
    return ports


def verify_local_deployment(
    container: ServiceContainer, state: State, *, blocked: bool = False
) -> VerificationReport:
    """Assert the local services, ports, TLS material and Caddy guards are live."""
    site_host = state.direct_domain if state.protocol is ProtocolId.REALITY_CLOUDFRONT else (
        state.cf_node_domain
    )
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
    listening = _listening_ports(container)
    for _ in range(_READY_POLL_ATTEMPTS - 1):
        if set(required) <= listening:
            break
        container.clock.sleep(_READY_POLL_SECONDS)
        listening = _listening_ports(container)
    for port in required:
        checks.append((f"listen_{port}", port in listening, f"端口 {port} 未监听"))
    cert_topology = get_topology(state.protocol).cert_topology
    lineage = CERTBOT_LINEAGE_CDN if cert_topology == "split_le" else CERTBOT_LINEAGE_DIRECT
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
    try:
        denied = container.http.request(
            "GET",
            f"{base}{_SUBSCRIBE_PROBE}",
            headers=origin_headers or None,
            resolve_ip="127.0.0.1",
        )
        header_names = {name.lower() for name in denied.headers}
        checks.append(("subscribe_token_guard", denied.status == 403, f"状态 {denied.status}"))
        checks.append(
            ("subscribe_noindex_header", "x-robots-tag" in header_names, "缺少 X-Robots-Tag")
        )
    except EasyXError as exc:
        checks.append(("subscribe_token_guard", False, str(exc)))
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


def verify_public_deployment(
    container: ServiceContainer,
    state: State,
    *,
    expected_cert_sha256: str | None = None,
) -> VerificationReport:
    """Assert the public edge rejects an invalid subscription token."""
    spec = get_topology(state.protocol)
    host = state.subscription_domain if spec.cdn_provider == "cloudfront" else state.cf_node_domain
    if host is None:
        raise ConfigError(f"{state.protocol.value} 缺少公网订阅域名")
    checks: list[_Check] = []
    if expected_cert_sha256 is not None:
        try:
            container.certbot.verify_tls_handshake_fingerprint(
                host, PORT_PUBLIC_HTTPS, expected_sha256=expected_cert_sha256
            )
            checks.append(("public_tls_fingerprint", True, host))
        except EasyXError as exc:
            checks.append(("public_tls_fingerprint", False, str(exc)))
    url = f"https://{host}{_SUBSCRIBE_PROBE}"
    try:
        # 模式 1 必须带源站头，否则 403 只能证明回源守卫在拦，而不是 Token 守卫。
        response = container.http.request("GET", url, headers=_origin_guard_headers(state) or None)
        checks.append(("public_token_guard", response.status == 403, f"状态 {response.status}"))
    except EasyXError as exc:
        checks.append(("public_token_guard", False, str(exc)))
    _raise_on_failure(checks, "公网验收失败")
    return VerificationReport(checks=tuple(checks))


def _raise_on_failure(checks: list[_Check], summary: str) -> None:
    failed = [f"{name}: {detail}" for name, ok, detail in checks if not ok]
    if failed:
        raise VerificationError(f"{summary}：" + "; ".join(failed))
