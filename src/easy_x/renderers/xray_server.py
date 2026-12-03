"""Xray Core server configuration and client node rendering for every mode."""

from collections.abc import Mapping
from dataclasses import dataclass

from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
    PRIVATE_IPV4_CIDRS,
    REALITY_PUBLIC_KEY_RE,
)
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import TopologySpec, get_topology
from easy_x.renderers._shared import (
    as_mapping,
    as_sequence,
    json_scalar,
    render_vless_mihomo_yaml,
    render_vless_uri,
)

_LOG_LEVEL = "warning"
_DNS_SERVER = "8.8.8.8"
_REALITY_TAG = "vless-reality-in"
_CDN_TAG = "vless-cdn-in"
_BLOCKED_CIDRS: tuple[str, ...] = (*PRIVATE_IPV4_CIDRS, "::/0")


@dataclass(frozen=True)
class RealityKeypair:
    """Reality keypair parsed from ``xray x25519`` output."""

    private_key: SecretStr
    public_key: str


def parse_xray_x25519_output(output: str) -> RealityKeypair:
    """Parse ``xray x25519`` output across the old and new field names."""
    fields: dict[str, str] = {}
    observed: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        label, separator, value = line.partition(":")
        observed.append(label.strip()[:40])
        if separator:
            # 新版把公钥标成 Password (PublicKey)：括号内注解不算字段名。
            name = label.partition("(")[0].replace(" ", "").lower()
            fields.setdefault(name, value.strip())
    private_key = fields.get("privatekey")
    chosen_public = fields.get("password") or fields.get("publickey")
    if not private_key or not chosen_public:
        raise ValidationError(
            "xray x25519 输出缺少私钥或公钥"
            f"（实际字段：{'、'.join(observed) or '无输出'}）"
        )
    for candidate in (private_key, chosen_public):
        if REALITY_PUBLIC_KEY_RE.match(candidate) is None:
            raise ValidationError("xray x25519 输出的密钥格式无效")
    return RealityKeypair(private_key=SecretStr(private_key), public_key=chosen_public)


def _topology(state: State, *, core: str) -> TopologySpec:
    spec = get_topology(state.protocol)
    if spec.proxy_core != core:
        raise ConfigError(f"{spec.protocol.value} 使用 {spec.proxy_core} 核心，不能按 {core} 渲染")
    return spec


def _reality_identity(state: State) -> tuple[str, str, str, str]:
    domain = state.direct_domain
    node_name = state.direct_node_name
    public_key = state.reality_public_key
    short_id = state.reality_short_id
    if domain is None or node_name is None or public_key is None or short_id is None:
        raise ConfigError("Reality 拓扑缺少直连域名、节点名、公钥或 short_id")
    return domain, node_name, public_key, short_id


def _cdn_public_host(state: State, spec: TopologySpec) -> str:
    if spec.cdn_provider == "none":
        raise ConfigError(f"{state.protocol.value} 没有 CDN 节点域名")
    if spec.cdn_provider == "cloudfront":
        if state.subscription_domain is None:
            raise ConfigError("CloudFront 拓扑缺少订阅域名")
        return state.subscription_domain
    if state.cf_node_domain is None:
        raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点域名")
    return state.cf_node_domain


def _cdn_node_name(state: State) -> str:
    """The CDN node display name, which only a CDN topology owns."""
    if state.cf_node_prefix is None:
        raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点名")
    return state.cf_node_prefix


def _cdn_edge_address(state: State, spec: TopologySpec) -> str:
    return state.subscription_config.cdn_edge_address or _cdn_public_host(state, spec)


def render_xray_server_config(state: State, *, blocked: bool = False) -> dict[str, object]:
    """Render the Xray Core server config for the state's topology."""
    spec = _topology(state, core="xray")
    inbounds: list[object] = [_inbound(state, spec, cdn=False)]
    if spec.cdn_provider != "none" and not blocked:
        inbounds.append(_inbound(state, spec, cdn=True))
    return {
        "log": {"loglevel": _LOG_LEVEL},
        "dns": {"servers": [_DNS_SERVER], "queryStrategy": "UseIPv4"},
        "inbounds": inbounds,
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"domainStrategy": "UseIPv4"},
            },
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "ip": list(_BLOCKED_CIDRS), "outboundTag": "block"}],
        },
    }


def _inbound(state: State, spec: TopologySpec, *, cdn: bool) -> dict[str, object]:
    """One VLESS inbound: the public Reality listener or the loopback CDN backend."""
    if cdn:
        inbound: dict[str, object] = {
            "tag": _CDN_TAG,
            "listen": "127.0.0.1",
            "port": PORT_LOCAL_CDN_BACKEND,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": state.vless_uuid, "email": "easy_x"}],
                "decryption": "none",
            },
        }
        if spec.cdn_transport == "ws":
            inbound["streamSettings"] = {
                "network": "ws",
                "wsSettings": {"path": state.vless_path},
            }
            return inbound
        inbound["streamSettings"] = {
            "network": "xhttp",
            "xhttpSettings": {
                "path": state.vless_path,
                "host": _cdn_public_host(state, spec),
                "mode": "auto",
                "extra": {"xPaddingBytes": "100-1000", "scStreamUpServerSecs": "20-80"},
            },
        }
        return inbound
    domain, _, _, short_id = _reality_identity(state)
    private_key = state.reality_private_key
    if private_key is None:
        raise ConfigError("Reality 拓扑缺少 Reality 私钥")
    return {
        "tag": _REALITY_TAG,
        "listen": "0.0.0.0",
        "port": PORT_PUBLIC_HTTPS,
        "protocol": "vless",
        "settings": {
            "clients": [
                {"id": state.vless_uuid, "email": "easy_x", "flow": "xtls-rprx-vision"}
            ],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "target": f"127.0.0.1:{PORT_LOCAL_REALITY_CAMOUFLAGE}",
                "xver": 0,
                "serverNames": [domain],
                "privateKey": private_key.reveal(),
                "shortIds": [short_id],
                "maxTimeDiff": 120000,
            },
        },
    }


def validate_xray_server_config(
    config: Mapping[str, object], *, spec: TopologySpec, blocked: bool = False
) -> None:
    """Assert the server config keeps the SSRF routing, DNS and inbound invariants."""
    root = as_mapping(config, label="xray 配置")
    log = as_mapping(root.get("log"), label="log")
    if not isinstance(log.get("loglevel"), str):
        raise ConfigError("xray 配置缺少 log.loglevel")
    dns = as_mapping(root.get("dns"), label="dns")
    if dns.get("queryStrategy") != "UseIPv4":
        raise ConfigError("xray dns.queryStrategy 必须是 UseIPv4")
    if not as_sequence(dns.get("servers"), label="dns.servers"):
        raise ConfigError("xray dns.servers 不能为空")
    outbounds = as_sequence(root.get("outbounds"), label="outbounds")
    tags = {outbound.get("tag"): outbound for outbound in map(_mapping, outbounds)}
    if tags.get("direct", {}).get("protocol") != "freedom":
        raise ConfigError("xray 缺少 freedom 直连出站")
    if tags.get("block", {}).get("protocol") != "blackhole":
        raise ConfigError("xray 缺少 blackhole 出站")
    if not outbounds or _mapping(outbounds[0]).get("tag") != "direct":
        raise ConfigError("xray 首个出站必须是 tag=direct 的直连")
    routing = as_mapping(root.get("routing"), label="routing")
    if routing.get("domainStrategy") != "IPIfNonMatch":
        raise ConfigError("xray routing.domainStrategy 必须是 IPIfNonMatch")
    blocked_cidrs = {
        value
        for rule in as_sequence(routing.get("rules"), label="routing.rules")
        for mapped in [_mapping(rule)]
        if mapped.get("outboundTag") == "block" and "ip" in mapped
        for value in as_sequence(mapped.get("ip"), label="routing.rules.ip")
        if isinstance(value, str)
    }
    if not set(_BLOCKED_CIDRS) <= blocked_cidrs:
        raise ConfigError("xray routing.rules 缺少私网 IPv4 与 IPv6 拦截网段")
    inbounds = {
        inbound.get("tag"): inbound
        for inbound in map(_mapping, as_sequence(root.get("inbounds"), label="inbounds"))
    }
    if (_REALITY_TAG in inbounds) != spec.direct_reality:
        raise ConfigError("xray Reality 入站与拓扑不一致")
    expect_cdn = spec.cdn_provider != "none" and not blocked
    if (_CDN_TAG in inbounds) is not expect_cdn:
        raise ConfigError("xray CDN 入站与拓扑或阻断状态不一致")
    if spec.direct_reality:
        _validate_inbound(inbounds[_REALITY_TAG], spec, cdn=False)
    if expect_cdn:
        _validate_inbound(inbounds[_CDN_TAG], spec, cdn=True)


def _mapping(value: object) -> Mapping[str, object]:
    """Narrow one config value that must be an object."""
    return as_mapping(value, label="xray 配置")


def _validate_inbound(
    inbound: Mapping[str, object], spec: TopologySpec, *, cdn: bool
) -> None:
    """Assert one inbound listens where the topology says it must."""
    listen, port = ("127.0.0.1", PORT_LOCAL_CDN_BACKEND) if cdn else (
        "0.0.0.0",
        PORT_PUBLIC_HTTPS,
    )
    if inbound.get("listen") != listen or inbound.get("port") != port:
        raise ConfigError(f"xray 入站必须监听 {listen}:{port}")
    stream = as_mapping(inbound.get("streamSettings"), label="streamSettings")
    settings = as_mapping(inbound.get("settings"), label="settings")
    if settings.get("decryption") != "none":
        raise ConfigError("xray 入站 decryption 必须是 none")
    clients = as_sequence(settings.get("clients"), label="settings.clients")
    if cdn:
        if stream.get("network") != spec.cdn_transport:
            raise ConfigError("xray CDN 入站传输与拓扑不一致")
        if spec.cdn_transport == "ws":
            path = as_mapping(stream.get("wsSettings"), label="wsSettings").get("path")
            if not isinstance(path, str) or not path:
                raise ConfigError("xray CDN 入站缺少 WebSocket path")
            return
        xhttp = as_mapping(stream.get("xhttpSettings"), label="xhttpSettings")
        if xhttp.get("mode") != "auto":
            raise ConfigError("xray CDN 入站 xhttp mode 必须是 auto")
        for key in ("path", "host"):
            value = xhttp.get(key)
            if not isinstance(value, str) or not value:
                raise ConfigError(f"xray CDN 入站 xhttpSettings 缺少 {key}")
        as_mapping(xhttp.get("extra"), label="xhttpSettings.extra")
        return
    client = _mapping(clients[0]) if clients else None
    if client is None or client.get("flow") != "xtls-rprx-vision":
        raise ConfigError("xray Reality 入站缺少 xtls-rprx-vision 客户端")
    if stream.get("security") != "reality" or stream.get("network") != "raw":
        raise ConfigError("xray Reality 入站必须使用 raw + reality 传输")
    reality = as_mapping(stream.get("realitySettings"), label="realitySettings")
    if reality.get("target") != f"127.0.0.1:{PORT_LOCAL_REALITY_CAMOUFLAGE}":
        raise ConfigError("xray Reality 回落目标必须是本机伪装站")
    if reality.get("xver") != 0 or reality.get("maxTimeDiff") != 120000:
        raise ConfigError("xray Reality 入站必须关闭 PROXY 协议并限制 2 分钟时间窗")
    for key in ("serverNames", "shortIds"):
        if not as_sequence(reality.get(key), label=f"realitySettings.{key}"):
            raise ConfigError(f"xray Reality 入站缺少 {key}")
    if not isinstance(reality.get("privateKey"), str) or not reality.get("privateKey"):
        raise ConfigError("xray Reality 入站缺少私钥")


def build_xray_reality_uri(state: State) -> str:
    """VLESS Reality share link served to subscribers."""
    domain, node_name, public_key, short_id = _reality_identity(state)
    return render_vless_uri(
        uuid=state.vless_uuid,
        host=domain,
        port=PORT_PUBLIC_HTTPS,
        name=node_name,
        query=[
            ("encryption", "none"),
            ("flow", "xtls-rprx-vision"),
            ("security", "reality"),
            ("sni", domain),
            ("fp", "chrome"),
            ("pbk", public_key),
            ("sid", short_id),
            ("type", "tcp"),
            ("packetEncoding", "xudp"),
        ],
    )


def build_xray_cdn_uri(
    state: State, *, server_override: str | None = None, name_override: str | None = None
) -> str:
    """VLESS CDN share link; SNI/Host stay the public CDN host even behind cdnEdgeAddress."""
    spec = _topology(state, core="xray")
    host = _cdn_public_host(state, spec)
    transport = "ws" if spec.cdn_transport == "ws" else "xhttp"
    query = [
        ("encryption", "none"),
        ("security", "tls"),
        ("type", transport),
        ("sni", host),
        ("fp", "chrome"),
    ]
    if spec.cdn_transport != "ws":
        query.append(("alpn", "h2"))
    elif spec.cdn_provider == "gcore":
        # WebSocket 只能跑 HTTP/1.1；不 pin 时 Gcore 边缘可能协商到 h2，Upgrade 直接失败。
        query.append(("alpn", "http/1.1"))
    query += [
        ("host", host),
        ("path", state.vless_path),
    ]
    if spec.cdn_transport != "ws":
        # mode 是 XHTTP 专属参数（auto/stream-up/stream-one）；WebSocket 链接带上只会误导排障。
        query.append(("mode", "auto"))
    query.append(("packetEncoding", "xudp"))
    return render_vless_uri(
        uuid=state.vless_uuid,
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        name=name_override or _cdn_node_name(state),
        query=query,
    )


def build_mihomo_xray_reality_yaml(state: State) -> str:
    """Mihomo proxy entry for the Reality inbound (hybrid ML-KEM key exchange)."""
    domain, node_name, public_key, short_id = _reality_identity(state)
    return render_vless_mihomo_yaml(
        name=node_name,
        host=domain,
        port=PORT_PUBLIC_HTTPS,
        uuid=state.vless_uuid,
        network="tcp",
        sni=domain,
        flow="xtls-rprx-vision",
        extra=[
            "    reality-opts:",
            f"      public-key: {json_scalar(public_key)}",
            f"      short-id: {json_scalar(short_id)}",
            "      support-x25519mlkem768: true",
        ],
    )


def build_mihomo_xray_cdn_yaml(
    state: State, *, server_override: str | None = None, name_override: str | None = None
) -> str:
    """Mihomo proxy entry for the CDN inbound (WebSocket or XHTTP)."""
    spec = _topology(state, core="xray")
    host = _cdn_public_host(state, spec)
    if spec.cdn_transport == "ws":
        extra = [
            *(
                ["    alpn:", "      - http/1.1"]
                if spec.cdn_provider == "gcore"
                else []
            ),
            "    ws-opts:",
            f"      path: {json_scalar(state.vless_path)}",
            "      headers:",
            f"        Host: {json_scalar(host)}",
        ]
    else:
        extra = [
            "    alpn:",
            "      - h2",
            "    xhttp-opts:",
            f"      host: {json_scalar(host)}",
            f"      path: {json_scalar(state.vless_path)}",
            '      mode: "auto"',
        ]
    return render_vless_mihomo_yaml(
        name=name_override or _cdn_node_name(state),
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        uuid=state.vless_uuid,
        network=spec.cdn_transport,
        sni=host,
        extra=extra,
    )
