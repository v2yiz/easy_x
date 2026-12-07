"""sing-box server configuration, client node rendering and client JSON validation."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
    PRIVATE_IPV4_CIDRS,
    REALITY_PUBLIC_KEY_RE,
)
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.domain.models import ExternalNode, SecretStr, State, VlessRealityNode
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
_DNS_PRIMARY_TAG = "easy_x-ipv4-primary"
_IP_LITERAL_RE = re.compile(r"^[0-9.]+$|:")


@dataclass(frozen=True)
class RealityKeypair:
    """Reality keypair parsed from ``sing-box generate reality-keypair`` output."""

    private_key: SecretStr
    public_key: str


# 指纹名单取自 sing-box 1.14+ 的 utls 枚举：不在名单里的值会让 sing-box 拒绝整份配置。
SUPPORTED_SINGBOX_FINGERPRINTS: frozenset[str] = frozenset(
    {
        "chrome_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
        "chrome",
        "firefox",
        "edge",
        "safari",
        "360",
        "qq",
        "ios",
        "android",
        "random",
        "randomized",
    }
)


def parse_singbox_reality_keypair_output(output: str) -> RealityKeypair:
    """Parse ``sing-box generate reality-keypair`` output into private/public keys."""
    fields: dict[str, str] = {}
    observed: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        label, separator, value = line.partition(":")
        observed.append(label.strip()[:40])
        if separator:
            name = label.replace(" ", "").lower()
            fields.setdefault(name, value.strip())
    private_key = fields.get("privatekey")
    public_key = fields.get("publickey")
    if not private_key or not public_key:
        raise ValidationError(
            "sing-box generate reality-keypair 输出缺少私钥或公钥"
            f"（实际字段：{'、'.join(observed) or '无输出'}）"
        )
    for candidate in (private_key, public_key):
        if REALITY_PUBLIC_KEY_RE.match(candidate) is None:
            raise ValidationError("sing-box generate reality-keypair 输出的密钥格式无效")
    return RealityKeypair(private_key=SecretStr(private_key), public_key=public_key)


def _topology(state: State) -> TopologySpec:
    spec = get_topology(state.protocol)
    if spec.proxy_core != "sing-box":
        raise ConfigError(
            f"{spec.protocol.value} 使用 {spec.proxy_core} 核心，不能按 sing-box 渲染"
        )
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


def _cdn_edge_address(state: State, spec: TopologySpec) -> str:
    return state.subscription_config.cdn_edge_address or _cdn_public_host(state, spec)


def _cdn_node_name(state: State) -> str:
    if state.cf_node_prefix is None:
        raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点名")
    return state.cf_node_prefix


def render_singbox_server_config(state: State, *, blocked: bool = False) -> dict[str, object]:
    """Render the sing-box server config (optional Reality 443 + optional CDN 10086)."""
    spec = _topology(state)
    inbounds: list[object] = []
    if spec.direct_reality:
        domain, _, _, short_id = _reality_identity(state)
        private_key = state.reality_private_key
        if private_key is None:
            raise ConfigError("Reality 拓扑缺少 Reality 私钥")
        inbounds.append(
            {
                "type": "vless",
                "tag": _REALITY_TAG,
                "listen": "0.0.0.0",
                "listen_port": PORT_PUBLIC_HTTPS,
                "users": [
                    {"name": "easy_x", "uuid": state.vless_uuid, "flow": "xtls-rprx-vision"}
                ],
                "tls": {
                    "enabled": True,
                    "server_name": domain,
                    "reality": {
                        "enabled": True,
                        "handshake": {
                            "server": "127.0.0.1",
                            "server_port": PORT_LOCAL_REALITY_CAMOUFLAGE,
                        },
                        "private_key": private_key.reveal(),
                        "short_id": [short_id],
                        "max_time_difference": "2m",
                    },
                },
            }
        )
    if spec.cdn_provider != "none" and not blocked:
        inbounds.append(
            {
                "type": "vless",
                "tag": _CDN_TAG,
                "listen": "127.0.0.1",
                "listen_port": PORT_LOCAL_CDN_BACKEND,
                "users": [{"name": "easy_x", "uuid": state.vless_uuid}],
                "transport": {"type": spec.cdn_transport, "path": state.vless_path},
            }
        )
    return {
        "log": {"level": _LOG_LEVEL, "timestamp": True},
        "dns": {
            "servers": [{"type": "udp", "tag": _DNS_PRIMARY_TAG, "server": _DNS_SERVER}],
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "default_domain_resolver": _DNS_PRIMARY_TAG,
            "rules": [
                {"action": "resolve"},
                {"ip_is_private": True, "action": "reject"},
                {"ip_cidr": list(PRIVATE_IPV4_CIDRS), "action": "reject"},
            ],
            "final": "direct",
        },
    }


def validate_singbox_server_config(
    config: Mapping[str, object], *, spec: TopologySpec, blocked: bool = False
) -> None:
    """Assert the sing-box server config keeps SSRF routing, DNS and inbound invariants."""
    root = as_mapping(config, label="sing-box 配置")
    log = as_mapping(root.get("log"), label="log")
    if not isinstance(log.get("level"), str):
        raise ConfigError("sing-box 配置缺少 log.level")
    dns = as_mapping(root.get("dns"), label="dns")
    if dns.get("strategy") != "ipv4_only":
        raise ConfigError("sing-box dns.strategy 必须是 ipv4_only")
    servers = [
        as_mapping(item, label="dns.servers")
        for item in as_sequence(dns.get("servers"), label="dns.servers")
    ]
    if (
        len(servers) != 1
        or servers[0].get("type") != "udp"
        or servers[0].get("server") != _DNS_SERVER
    ):
        raise ConfigError(
            "sing-box 服务端 dns.servers 必须是单源海外上游 udp/8.8.8.8：服务端在海外出口解析"
            "目标域名并依赖 ECS 就近调度，换成国内 DoH 会引入污染与跨国延迟"
        )
    outbounds = as_sequence(root.get("outbounds"), label="outbounds")
    if not outbounds or as_mapping(outbounds[0], label="outbounds[0]").get("type") != "direct":
        raise ConfigError("sing-box 缺少 direct 出站")
    route = as_mapping(root.get("route"), label="route")
    if route.get("default_domain_resolver") != servers[0].get("tag"):
        raise ConfigError("sing-box route.default_domain_resolver 必须指向服务端唯一的 DNS 上游")
    rules = [
        as_mapping(rule, label="route.rules")
        for rule in as_sequence(route.get("rules"), label="route.rules")
    ]
    if not rules or rules[0].get("action") != "resolve":
        raise ConfigError("sing-box route.rules 首条必须是 action=resolve")
    has_private_reject = any(
        rule.get("ip_is_private") is True and rule.get("action") == "reject"
        for rule in rules
    )
    if not has_private_reject:
        raise ConfigError("sing-box route.rules 缺少 ip_is_private reject 规则")
    blocked_cidrs = {
        cidr
        for rule in rules
        if rule.get("action") == "reject" and "ip_cidr" in rule
        for cidr in as_sequence(rule.get("ip_cidr"), label="route.rules.ip_cidr")
        if isinstance(cidr, str)
    }
    if not set(PRIVATE_IPV4_CIDRS) <= blocked_cidrs:
        raise ConfigError("sing-box route.rules 缺少私网 IPv4 拦截网段")
    inbounds: dict[str, Mapping[str, object]] = {}
    for item in as_sequence(root.get("inbounds"), label="inbounds"):
        inbound = as_mapping(item, label="inbounds")
        tag = inbound.get("tag")
        if isinstance(tag, str):
            inbounds[tag] = inbound
    if (_REALITY_TAG in inbounds) != spec.direct_reality:
        raise ConfigError("sing-box Reality 入站与拓扑不一致")
    expect_cdn = spec.cdn_provider != "none" and not blocked
    if (_CDN_TAG in inbounds) is not expect_cdn:
        raise ConfigError("sing-box CDN 入站与拓扑或阻断状态不一致")
    if spec.direct_reality:
        reality_in = inbounds[_REALITY_TAG]
        if (
            reality_in.get("listen") != "0.0.0.0"
            or reality_in.get("listen_port") != PORT_PUBLIC_HTTPS
        ):
            raise ConfigError(f"sing-box Reality 入站必须监听 0.0.0.0:{PORT_PUBLIC_HTTPS}")
        tls = as_mapping(reality_in.get("tls"), label="tls")
        reality = as_mapping(tls.get("reality"), label="tls.reality")
        handshake = as_mapping(reality.get("handshake"), label="tls.reality.handshake")
        if (
            handshake.get("server") != "127.0.0.1"
            or handshake.get("server_port") != PORT_LOCAL_REALITY_CAMOUFLAGE
        ):
            raise ConfigError("sing-box Reality 回落目标必须是本机伪装站")
        if reality.get("max_time_difference") != "2m":
            raise ConfigError("sing-box Reality 必须限制 2m 时间窗")
    if expect_cdn:
        cdn_in = inbounds[_CDN_TAG]
        if (
            cdn_in.get("listen") != "127.0.0.1"
            or cdn_in.get("listen_port") != PORT_LOCAL_CDN_BACKEND
        ):
            raise ConfigError(f"sing-box CDN 入站必须监听 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}")
        transport = as_mapping(cdn_in.get("transport"), label="transport")
        if transport.get("type") != spec.cdn_transport:
            raise ConfigError("sing-box CDN 入站传输与拓扑不一致")
        path = transport.get("path")
        if not isinstance(path, str) or not path:
            raise ConfigError("sing-box CDN 入站缺少 transport.path")


def build_singbox_reality_uri(state: State) -> str:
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


def build_singbox_cdn_uri(
    state: State, *, server_override: str | None = None, name_override: str | None = None
) -> str:
    """VLESS CDN share link (ws or httpupgrade); locks ALPN http/1.1."""
    spec = _topology(state)
    host = _cdn_public_host(state, spec)
    return render_vless_uri(
        uuid=state.vless_uuid,
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        name=name_override or _cdn_node_name(state),
        query=[
            ("encryption", "none"),
            ("security", "tls"),
            ("type", spec.cdn_transport),
            ("alpn", "http/1.1"),
            ("sni", host),
            ("fp", "chrome"),
            ("host", host),
            ("path", state.vless_path),
            ("packetEncoding", "xudp"),
        ],
    )


def build_mihomo_singbox_reality_yaml(state: State) -> str:
    """Mihomo proxy entry for sing-box Reality (classic X25519, without ML-KEM)."""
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
        ],
    )


def build_mihomo_singbox_cdn_yaml(
    state: State, *, server_override: str | None = None, name_override: str | None = None
) -> str:
    """Mihomo proxy entry for sing-box CDN (WebSocket or HTTPUpgrade)."""
    spec = _topology(state)
    host = _cdn_public_host(state, spec)
    extra = [
        "    alpn:",
        "      - http/1.1",
        "    ws-opts:",
        f"      path: {json_scalar(state.vless_path)}",
        "      headers:",
        f"        Host: {json_scalar(host)}",
    ]
    if spec.cdn_transport == "httpupgrade":
        extra.append("      v2ray-http-upgrade: true")
    return render_vless_mihomo_yaml(
        name=name_override or _cdn_node_name(state),
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        uuid=state.vless_uuid,
        network="ws",
        sni=host,
        extra=extra,
    )


def build_singbox_client_reality_outbound(state: State) -> dict[str, object]:
    """sing-box JSON outbound for the local VLESS Reality node."""
    domain, node_name, public_key, short_id = _reality_identity(state)
    return {
        "type": "vless",
        "tag": node_name,
        "server": domain,
        "server_port": PORT_PUBLIC_HTTPS,
        "uuid": state.vless_uuid,
        "flow": "xtls-rprx-vision",
        "tls": {
            "enabled": True,
            "server_name": domain,
            "utls": {"enabled": True, "fingerprint": "chrome"},
            "reality": {
                "enabled": True,
                "public_key": public_key,
                "short_id": short_id,
            },
        },
        "packet_encoding": "xudp",
    }


def build_singbox_client_cdn_outbound(
    state: State, *, server_override: str | None = None, name_override: str | None = None
) -> dict[str, object]:
    """sing-box JSON outbound for the local VLESS CDN node."""
    spec = _topology(state)
    host = _cdn_public_host(state, spec)
    transport: dict[str, object] = (
        {"type": "ws", "path": state.vless_path, "headers": {"Host": host}}
        if spec.cdn_transport == "ws"
        else {"type": spec.cdn_transport, "path": state.vless_path, "host": host}
    )
    return {
        "type": "vless",
        "tag": name_override or _cdn_node_name(state),
        "server": server_override or _cdn_edge_address(state, spec),
        "server_port": PORT_PUBLIC_HTTPS,
        "uuid": state.vless_uuid,
        "tls": {
            "enabled": True,
            "server_name": host,
            "utls": {"enabled": True, "fingerprint": "chrome"},
            "alpn": ["http/1.1"],
        },
        "transport": transport,
        "packet_encoding": "xudp",
    }


def partition_singbox_external_nodes(
    nodes: Sequence[ExternalNode],
) -> tuple[tuple[VlessRealityNode, ...], tuple[tuple[str, str], ...]]:
    """Split external aggregated nodes into sing-box-compatible and excluded with reasons."""
    supported: list[VlessRealityNode] = []
    excluded: list[tuple[str, str]] = []
    for node in nodes:
        if not isinstance(node, VlessRealityNode):
            excluded.append((node.name, "xhttp 传输"))
            continue
        if node.fp not in SUPPORTED_SINGBOX_FINGERPRINTS:
            excluded.append((node.name, "客户端指纹不受支持"))
            continue
        supported.append(node)
    return tuple(supported), tuple(excluded)


def build_singbox_external_reality_outbound(node: VlessRealityNode) -> dict[str, object]:
    """Convert one supported external Reality node into a sing-box outbound."""
    outbound: dict[str, object] = {
        "type": "vless",
        "tag": node.name,
        "server": node.host,
        "server_port": node.port,
        "uuid": node.uuid,
        "flow": "xtls-rprx-vision",
        "tls": {
            "enabled": True,
            "server_name": node.sni,
            "utls": {"enabled": True, "fingerprint": node.fp},
            "reality": {
                "enabled": True,
                "public_key": node.pbk,
                "short_id": node.sid,
            },
        },
    }
    if node.udp:
        outbound["packet_encoding"] = "xudp"
    else:
        outbound["network"] = "tcp"
    return outbound


def validate_singbox_client_config(config: Mapping[str, object]) -> None:
    """Validate structural references and sing-box 1.14 DNS/outbound invariants."""
    root = as_mapping(config, label="sing-box 客户端配置")
    outbounds = [
        as_mapping(item, label="outbounds")
        for item in as_sequence(root.get("outbounds"), label="outbounds")
    ]
    tags = [item.get("tag") for item in outbounds]
    if not tags or any(not isinstance(tag, str) or not tag for tag in tags):
        raise ConfigError("sing-box 客户端配置 outbounds 缺少合法 tag")
    if len(tags) != len(set(tags)):
        raise ConfigError("sing-box 客户端配置 outbounds 存在重复 tag")
    tag_set = {tag for tag in tags if isinstance(tag, str)}
    has_proxy = any(
        item.get("type") == "selector" and item.get("tag") == "PROXY"
        for item in outbounds
    )
    if not has_proxy:
        raise ConfigError("sing-box 客户端配置缺少 PROXY selector")
    for item in outbounds:
        members = item.get("outbounds")
        if members is not None:
            for member in as_sequence(members, label="outbound.outbounds"):
                if member not in tag_set:
                    raise ConfigError(f"sing-box 策略组引用了不存在的出站：{member!r}")
        if (
            item.get("type") == "selector"
            and item.get("default") is not None
            and item["default"] not in tag_set
        ):
            raise ConfigError(f"sing-box selector 默认出站不存在：{item['default']!r}")
    route = as_mapping(root.get("route"), label="route")
    if route.get("final") not in tag_set:
        raise ConfigError(f"sing-box route.final 不存在：{route.get('final')!r}")
    rule_sets = [
        as_mapping(item, label="route.rule_set")
        for item in as_sequence(route.get("rule_set"), label="route.rule_set")
    ]
    set_tags = {item.get("tag") for item in rule_sets if isinstance(item.get("tag"), str)}
    route_rules = [
        as_mapping(r, label="route.rules")
        for r in as_sequence(route.get("rules"), label="route.rules")
    ]
    for rule in route_rules:
        outbound_ref = rule.get("outbound")
        if outbound_ref is not None and outbound_ref not in tag_set:
            raise ConfigError(f"sing-box route.rules 引用了不存在的出站：{outbound_ref!r}")
        rs_refs = rule.get("rule_set")
        if rs_refs is not None:
            for ref in as_sequence(rs_refs, label="route.rules.rule_set"):
                if ref not in set_tags:
                    raise ConfigError(f"sing-box route.rules 引用了不存在的规则集：{ref!r}")
    dns = as_mapping(root.get("dns"), label="dns")
    dns_servers = [
        as_mapping(item, label="dns.servers")
        for item in as_sequence(dns.get("servers"), label="dns.servers")
    ]
    server_tags = {item.get("tag") for item in dns_servers if isinstance(item.get("tag"), str)}
    if dns.get("final") not in server_tags:
        raise ConfigError(f"sing-box dns.final 不存在：{dns.get('final')!r}")
    default_resolver = route.get("default_domain_resolver")
    if isinstance(default_resolver, str):
        if default_resolver not in server_tags:
            raise ConfigError(
                f"sing-box route.default_domain_resolver 不存在：{default_resolver!r}"
            )
    elif (
        isinstance(default_resolver, Mapping)
        and default_resolver.get("server") not in server_tags
    ):
        raise ConfigError("sing-box route.default_domain_resolver.server 不存在")
    default_http_client = route.get("default_http_client")
    if isinstance(default_http_client, str) and default_http_client:
        http_clients = [
            as_mapping(item, label="http_clients")
            for item in as_sequence(root.get("http_clients") or [], label="http_clients")
        ]
        client_tags = {item.get("tag") for item in http_clients if isinstance(item.get("tag"), str)}
        if default_http_client not in client_tags:
            raise ConfigError(f"sing-box route.default_http_client 不存在：{default_http_client!r}")
    for srv in dns_servers:
        detour = srv.get("detour")
        if detour is not None and detour not in tag_set:
            raise ConfigError(f"sing-box dns.servers.detour 不存在：{detour!r}")
        server_addr = srv.get("server")
        if isinstance(server_addr, str) and not _IP_LITERAL_RE.search(
            re.sub(r":[0-9]+$", "", server_addr)
        ):
            resolver = srv.get("domain_resolver")
            resolver_ok = (
                (isinstance(resolver, str) and resolver in server_tags)
                or (isinstance(resolver, Mapping) and resolver.get("server") in server_tags)
            )
            if not resolver_ok:
                raise ConfigError(
                    f"sing-box 域名型 DNS 服务器缺少合法 domain_resolver：{server_addr}"
                )
    dns_rules = [
        as_mapping(r, label="dns.rules")
        for r in as_sequence(dns.get("rules"), label="dns.rules")
    ]
    eval_tags: set[str] = set()
    respond_tags: set[str] = set()
    for rule in dns_rules:
        if rule.get("server") is not None and rule["server"] not in server_tags:
            raise ConfigError(f"sing-box dns.rules 引用了不存在的 DNS 服务器：{rule['server']!r}")
        if rule.get("rule_set") is not None:
            for ref in as_sequence(rule["rule_set"], label="dns.rules.rule_set"):
                if ref not in set_tags:
                    raise ConfigError(f"sing-box dns.rules 引用了不存在的规则集：{ref!r}")
        eval_tag = rule.get("tag")
        if rule.get("action") == "evaluate" and isinstance(eval_tag, str):
            eval_tags.add(eval_tag)
        match_resp = rule.get("match_response")
        if rule.get("action") == "respond" and isinstance(match_resp, str):
            respond_tags.add(match_resp)
    if eval_tags != respond_tags:
        raise ConfigError(
            f"sing-box dns.rules 的 evaluate 与 respond 标签不匹配："
            f"evaluate={sorted(eval_tags)}, respond={sorted(respond_tags)}"
        )
