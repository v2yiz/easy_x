"""Xray server configuration, client node rendering and REALITY keypair parsing."""

import json
from collections.abc import Mapping
from dataclasses import dataclass

from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_LOCAL_XRAY_API,
    PORT_PUBLIC_HTTPS,
    PRIVATE_IPV4_CIDRS,
    PRIVATE_IPV6_CIDRS,
    REALITY_PUBLIC_KEY_RE,
)
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import TopologySpec, get_topology
from easy_x.domain.validators import validate_uuid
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
_DIRECT_TAG = "easy_x-direct"
_BLOCK_TAG = "easy_x-block"
_PRIVATE_IP_CIDRS = (*PRIVATE_IPV4_CIDRS, *PRIVATE_IPV6_CIDRS)
_XHTTP_MODE = "stream-up"
_CLOUDFLARE_ECH_PUBLIC_NAME = "cloudflare-ech.com"
# Cloudflare 动态 ECH：外层 SNI 统一伪装为 cloudflare-ech.com，通过国内 DoH 动态拉取
# HTTPS 记录中的 ECHConfigList（与 mihomo.yaml 的 proxy-server-nameserver 保持一致）。
_CLOUDFLARE_XRAY_ECH = f"{_CLOUDFLARE_ECH_PUBLIC_NAME}+https://223.5.5.5/dns-query"
_XMUX = (
    ("maxConcurrency", "8-16"),
    ("cMaxReuseTimes", "64-128"),
    ("hMaxRequestTimes", "400-800"),
    ("hMaxReusableSecs", "900-1800"),
)
# 拓扑用 `ws`/`xhttp` 命名 CDN 传输，Xray 的 `streamSettings.method` 叫
# `websocket`/`xhttp`（`raw`/`websocket` 与旧别名 `tcp`/`ws` 都被 Build() 接受）。
_CDN_METHODS: Mapping[str, str] = {"xhttp": "xhttp", "ws": "websocket"}
# 简易模式 API：只挂只读 StatsService，供 `xray api statsquery` 按 email 读用户流量。
_API_TAG = "api"
_API_LISTEN = f"127.0.0.1:{PORT_LOCAL_XRAY_API}"
_STATS_SERVICE = "StatsService"
# level 0 是入站默认档位：两个用户计数开关都开，`user>>><email>` 计数器才会被累加。
_LEVEL0_STATS_POLICY = {"statsUserUplink": True, "statsUserDownlink": True}


@dataclass(frozen=True)
class RealityKeypair:
    """Reality keypair parsed from ``xray x25519`` output."""

    private_key: SecretStr
    public_key: str


def parse_xray_x25519_output(output: str) -> RealityKeypair:
    """Parse ``xray x25519`` output into private/public keys.

    ``xray x25519`` 的公钥标签随版本变化：老版本是 ``PublicKey``，当前版本是
    ``Password``，PR #5759 起是 ``Password (PublicKey)``；``Hash32`` 是另一码事
    （X25519 输入的短哈希），任何版本下都不得当作公钥。
    """
    fields: dict[str, str] = {}
    observed: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        label, separator, value = line.partition(":")
        observed.append(label.replace(" ", "")[:40])
        if separator:
            name = label.replace(" ", "").replace("(", "").replace(")", "").lower()
            fields.setdefault(name, value.strip())
    private_key = fields.get("privatekey")
    public_key = (
        fields.get("publickey") or fields.get("password") or fields.get("passwordpublickey")
    )
    if not private_key or not public_key:
        raise ValidationError(
            f"xray x25519 输出缺少私钥或公钥（实际字段：{'、'.join(observed) or '无输出'}）"
        )
    for candidate in (private_key, public_key):
        if REALITY_PUBLIC_KEY_RE.match(candidate) is None:
            raise ValidationError("xray x25519 输出的密钥格式无效")
    return RealityKeypair(private_key=SecretStr(private_key), public_key=public_key)


def _topology(state: State) -> TopologySpec:
    spec = get_topology(state.protocol)
    if spec.proxy_core != "xray":
        raise ConfigError(f"{spec.protocol.value} 使用 {spec.proxy_core} 核心，不能按 Xray 渲染")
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
    """The host clients put in ``sni``/``host``: the CDN's own public entry point."""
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
    """The address clients dial: the pinned edge override when set, else the public host."""
    return state.subscription_config.cdn_edge_address or _cdn_public_host(state, spec)


def _cdn_node_name(state: State) -> str:
    if state.cf_node_prefix is None:
        raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点名")
    return state.cf_node_prefix


def _cdn_method(transport: str) -> str:
    """The Xray ``streamSettings.method`` matching one topology CDN transport."""
    method = _CDN_METHODS.get(transport)
    if method is None:
        raise ConfigError(f"CDN 传输 {transport} 不能用 Xray 渲染")
    return method


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ConfigError(message)


def _expect_int(value: object, expected: int, message: str) -> None:
    """Assert one JSON number is a real ``int``: ``True`` and ``443.0`` both pass ``==``."""
    _expect(type(value) is int and value == expected, message)


def resolved_xray_clients(state: State) -> tuple[tuple[str, str], ...]:
    """Every allowed user's VLESS identity, as ``(email, uuid)`` sorted by username.

    渲染入口对 pending（``user_vless_uuids`` 为空）只在这里 fail-closed 一次：还没跑过
    ``apply`` 迁移的状态没有每用户 UUID，按旧共享 UUID 渲染会让所有用户共用一个统计器。
    """
    uuids = state.user_vless_uuids
    if not uuids:
        raise ConfigError("用户流量计量尚未迁移：请先执行 sudo easy_x apply")
    usernames = sorted(state.subscription_config.allowed_tokens)
    if set(uuids) != set(usernames):
        raise ConfigError("每用户 VLESS UUID 映射的用户名集合与订阅 Token 不一致")
    clients: list[tuple[str, str]] = []
    for username in usernames:
        try:
            clients.append((username, validate_uuid(uuids[username])))
        except ValidationError as exc:
            raise ConfigError(f"用户 {username} 的 VLESS UUID 非法") from exc
    if len({uid for _, uid in clients}) != len(clients):
        raise ConfigError("每用户 VLESS UUID 必须两两互异：重复值会让两个用户共用一个统计器")
    return tuple(clients)


def render_xray_server_config(state: State, *, blocked: bool = False) -> dict[str, object]:
    """Render the Xray server config (optional Reality 443 + optional CDN 10086)."""
    spec = _topology(state)
    clients = resolved_xray_clients(state)
    inbounds: list[object] = []
    if spec.direct_reality:
        domain, _, _, short_id = _reality_identity(state)
        private_key = state.reality_private_key
        if private_key is None:
            raise ConfigError("Reality 拓扑缺少 Reality 私钥")
        inbounds.append(
            {
                "tag": _REALITY_TAG,
                "listen": "0.0.0.0",
                "port": PORT_PUBLIC_HTTPS,
                "protocol": "vless",
                "settings": {
                    "clients": [
                        {"id": uid, "flow": "xtls-rprx-vision", "email": email}
                        for email, uid in clients
                    ],
                    "decryption": "none",
                },
                "streamSettings": {
                    "method": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "target": f"127.0.0.1:{PORT_LOCAL_REALITY_CAMOUFLAGE}",
                        "serverNames": [domain],
                        "privateKey": private_key.reveal(),
                        "shortIds": [short_id],
                        "maxTimeDiff": 120000,
                    },
                },
            }
        )
    if spec.cdn_provider != "none" and not blocked:
        method = _cdn_method(spec.cdn_transport)
        # 服务端固定 auto：它同时接受 packet-up / stream-up / stream-one，客户端热切不用改服务端。
        options: dict[str, object] = (
            {"xhttpSettings": {"path": state.vless_path, "mode": "auto"}}
            if method == "xhttp"
            else {"wsSettings": {"path": state.vless_path}}
        )
        inbounds.append(
            {
                "tag": _CDN_TAG,
                "listen": "127.0.0.1",
                "port": PORT_LOCAL_CDN_BACKEND,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": uid, "email": email} for email, uid in clients],
                    "decryption": "none",
                },
                "streamSettings": {"method": method, "security": "none", **options},
            }
        )
    config: dict[str, object] = {
        "log": {"loglevel": _LOG_LEVEL},
        "dns": {"servers": [_DNS_SERVER], "queryStrategy": "UseIPv4"},
        "stats": {},
        "policy": {"levels": {"0": dict(_LEVEL0_STATS_POLICY)}},
        "api": {
            "tag": _API_TAG,
            "listen": _API_LISTEN,
            "services": [_STATS_SERVICE],
        },
        "inbounds": inbounds,
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": _DIRECT_TAG,
                "settings": {},
                "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}},
            },
            {"protocol": "blackhole", "tag": _BLOCK_TAG},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "ip": list(_PRIVATE_IP_CIDRS), "outboundTag": _BLOCK_TAG}],
        },
    }
    return config


def validate_xray_server_config(
    config: Mapping[str, object],
    *,
    state: State,
    spec: TopologySpec,
    blocked: bool = False,
) -> None:
    """Assert the Xray server config keeps DNS, SSRF routing and inbound invariants.

    断言全部是串行的 ``_expect``：每条判据都落在同一层，读起来就是这份配置必须成立的
    清单，而不是一层层「不成立就抛」的嵌套。
    """
    root = as_mapping(config, label="Xray 配置")
    _expect(
        set(root) == {"log", "dns", "stats", "policy", "api", "inbounds", "outbounds", "routing"},
        "Xray 配置顶层只能有 log/dns/stats/policy/api/inbounds/outbounds/routing：`reverse` "
        "会把本机变成中转桥、其它未评审顶层块会改写流量走向；`api` 已锁定为只读的 "
        f"{_STATS_SERVICE}（只含 tag/listen/services 三个键），要挂 HandlerService/"
        "RoutingService/LoggerService 必须显式评审",
    )
    log = as_mapping(root.get("log"), label="log")
    _expect(set(log) == {"loglevel"}, "Xray log 只能有 loglevel：多出的键不受这份校验约束")
    _expect(
        log.get("loglevel") == "warning",
        'Xray log.loglevel 必须是字面量 "warning"：debug/info 会把每条连接的客户端地址与路由'
        "决定写进日志，长期留存等于把节点使用情况落盘",
    )
    _expect(
        dict(as_mapping(root.get("dns"), label="dns"))
        == {"servers": [_DNS_SERVER], "queryStrategy": "UseIPv4"},
        "Xray 服务端 dns 必须是单源海外上游 8.8.8.8 且 queryStrategy=UseIPv4：服务端在海外出口"
        "解析目标域名并依赖 ECS 就近调度，换成国内 DoH 会引入污染与跨国延迟；查询策略只发 A 记录，"
        "IPv6 已整条禁用",
    )
    stats = root.get("stats")
    _expect(
        isinstance(stats, Mapping) and dict(stats) == {},
        "Xray stats 必须是空对象：统计项的开关与保留策略都写在 policy 里，多出的键会改变计数口径",
    )
    policy = as_mapping(root.get("policy"), label="policy")
    _expect(
        set(policy) == {"levels"},
        "Xray policy 只能有 levels：`system` 等键能改写进程级限制，必须显式评审才能加",
    )
    levels = as_mapping(policy.get("levels"), label="policy.levels")
    _expect(
        set(levels) == {"0"},
        "Xray policy.levels 只能有 level 0：入站不设 level 时默认就是 0，"
        "其它档位即使开了计数也统计不到",
    )
    level0 = as_mapping(levels.get("0"), label="policy.levels.0")
    _expect(
        set(level0) == {"statsUserUplink", "statsUserDownlink"}
        and all(type(value) is bool and value is True for value in level0.values()),
        "Xray policy.levels.0 必须逐字是 statsUserUplink=true 与 statsUserDownlink=true："
        "少一个开关就少记一半流量，换成非布尔值会被 Xray 静默忽略",
    )
    api = as_mapping(root.get("api"), label="api")
    _expect(
        set(api) == {"tag", "listen", "services"}
        and api.get("tag") == _API_TAG
        and api.get("listen") == _API_LISTEN
        and api.get("services") == [_STATS_SERVICE],
        f"Xray api 必须逐字是 tag={_API_TAG}、listen={_API_LISTEN}、"
        f"services=[{_STATS_SERVICE}]：多一个服务就多一份能在本机改写路由与主动断开用户"
        "连接的 gRPC 权限，改 listen 则把这份权限放到回环之外",
    )
    outbounds = [
        as_mapping(item, label="outbounds")
        for item in as_sequence(root.get("outbounds"), label="outbounds")
    ]
    _expect(
        len(outbounds) == 2,
        "Xray 出站必须恰好两条（freedom 直连 + blackhole）：多一条出站就多一个能被路由选中、"
        "绕开私网黑洞的出口",
    )
    direct = outbounds[0]
    _expect(
        set(direct) == {"protocol", "tag", "settings", "streamSettings"},
        "Xray freedom 出站只能有 protocol/tag/settings/streamSettings",
    )
    _expect(direct.get("protocol") == "freedom", "Xray 首条出站必须是 freedom")
    _expect(direct.get("tag") == _DIRECT_TAG, f"Xray freedom 出站的 tag 必须是 {_DIRECT_TAG}")
    _expect(
        dict(as_mapping(direct.get("settings"), label="outbounds[0].settings")) == {},
        "Xray freedom 出站的 settings 必须为空对象：settings.redirect 与 settings.sendThrough "
        "能在拨号阶段改写目标，直接打穿 SSRF 黑洞",
    )
    _expect(
        dict(outbounds[1]) == {"protocol": "blackhole", "tag": _BLOCK_TAG},
        f"Xray 第二条出站必须逐字是 protocol=blackhole 且 tag={_BLOCK_TAG}：挂上 settings/"
        "streamSettings 就不再是纯黑洞",
    )
    direct_stream = as_mapping(direct.get("streamSettings"), label="outbounds[0].streamSettings")
    _expect(
        set(direct_stream) == {"sockopt"},
        "Xray freedom 出站的 streamSettings 只能有 sockopt：多出的字段会改写拨号行为",
    )
    sockopt = as_mapping(direct_stream.get("sockopt"), label="outbounds[0].streamSettings.sockopt")
    _expect(
        dict(sockopt) == {"domainStrategy": "ForceIPv4"},
        "Xray freedom 出站的 sockopt 必须逐字是 domainStrategy=ForceIPv4：Use* 系列解析失败会"
        "回落到系统解析器（AsIs），让 IPIfNonMatch 的私网黑洞规则失效并拨通内网；Force* 解析失败"
        "即拒连。dialerProxy 之类的额外键会把 freedom 变成非最终出站，同样让黑洞失效",
    )
    routing = as_mapping(root.get("routing"), label="routing")
    _expect(
        set(routing) == {"domainStrategy", "rules"},
        "Xray routing 只能有 domainStrategy 与 rules：多出的键会改写路由判定",
    )
    _expect(
        routing.get("domainStrategy") == "IPIfNonMatch",
        "Xray routing.domainStrategy 必须是 IPIfNonMatch：域名先按 field 规则匹配，解析出 IP 后"
        "再补匹配一次私网段",
    )
    rules = [
        as_mapping(rule, label="routing.rules")
        for rule in as_sequence(routing.get("rules"), label="routing.rules")
    ]
    _expect(
        bool(rules)
        and rules[0].get("type") == "field"
        and rules[0].get("outboundTag") == _BLOCK_TAG,
        f"Xray routing.rules 首条必须是 outboundTag={_BLOCK_TAG} 的 field 规则",
    )
    _expect(
        len(rules) == 1,
        "Xray routing.rules 必须恰好一条：IPIfNonMatch 下第一遍只匹配非 IP 条件，任何附带的"
        "network/domain 等规则都会在域名解析前先命中直连出口，私网黑洞根本没有机会生效",
    )
    ip_list = list(as_sequence(rules[0].get("ip"), label="routing.rules[0].ip"))
    _expect(
        all(isinstance(cidr, str) for cidr in ip_list),
        "Xray routing.rules 首条的 ip 每一项都必须是字符串网段",
    )
    blocked_ips = {cidr for cidr in ip_list if isinstance(cidr, str)}
    _expect(
        blocked_ips == set(_PRIVATE_IP_CIDRS),
        "Xray routing.rules 首条的 ip 必须恰好是私网 IPv4 与私网/保留 IPv6 全集：少一段"
        "（尤其 IPv6 里内嵌 IPv4 的映射字面量）会漏掉内网目标，多一段（例如 0.0.0.0/0）"
        "则阻断了全部代理流量",
    )
    _expect(
        len(ip_list) == len(blocked_ips),
        "Xray routing.rules 首条的 ip 不得有重复项",
    )
    _expect(
        set(rules[0]) == {"type", "ip", "outboundTag"},
        "Xray routing.rules 首条只能有 type/ip/outboundTag：多出 port/domain/network 等字段会把"
        "「所有私网目标」的黑洞收窄成某个端口或域名，SSRF 防护随之失效",
    )
    inbounds: dict[str, Mapping[str, object]] = {}
    for item in as_sequence(root.get("inbounds"), label="inbounds"):
        inbound = as_mapping(item, label="inbounds")
        tag = inbound.get("tag")
        # 无 tag 的入站不会被下面的集合断言看见，但它照样会被 Xray 监听，所以先拒掉。
        _expect(
            isinstance(tag, str) and tag != "",
            "Xray 入站缺少非空 tag：无 tag 入站不会被入站集合断言覆盖，却会静默监听",
        )
        assert isinstance(tag, str)  # _expect 不收窄类型，这里让 mypy 看见 tag 是字符串
        _expect(
            set(inbound) == {"tag", "listen", "port", "protocol", "settings", "streamSettings"},
            f"Xray 入站 {tag} 只能有 tag/listen/port/protocol/settings/streamSettings：`sniffing` "
            "能改写连接的目标地址与端口，直接动到私网黑洞的判定依据，必须显式评审才能加",
        )
        _expect(
            tag not in inbounds,
            f"Xray 入站 tag 重复（{tag}）：重复 tag 会让校验只看到其中一份，另一份照样上线",
        )
        inbounds[tag] = inbound
    _expect((_REALITY_TAG in inbounds) == spec.direct_reality, "Xray Reality 入站与拓扑不一致")
    expect_cdn = spec.cdn_provider != "none" and not blocked
    _expect((_CDN_TAG in inbounds) == expect_cdn, "Xray CDN 入站与拓扑或阻断状态不一致")
    expected_tags = [
        *([_REALITY_TAG] if spec.direct_reality else []),
        *([_CDN_TAG] if expect_cdn else []),
    ]
    _expect(
        sorted(inbounds) == sorted(expected_tags),
        f"Xray 入站集合必须恰好是 {expected_tags}：多出一个监听就会静默上线",
    )
    # 每个用户一个客户端：Xray 的 `user>>><email>` 统计器就是按这里的 email 建账。
    expected_clients = resolved_xray_clients(state)
    expected_reality_clients = [
        {"id": uid, "flow": "xtls-rprx-vision", "email": email} for email, uid in expected_clients
    ]
    expected_cdn_clients = [{"id": uid, "email": email} for email, uid in expected_clients]
    if spec.direct_reality:
        reality_in = inbounds[_REALITY_TAG]
        reality_settings = as_mapping(reality_in.get("settings"), label="reality.settings")
        reality_clients = [
            as_mapping(item, label="reality.settings.clients")
            for item in as_sequence(reality_settings.get("clients"), label="reality.clients")
        ]
        reality_stream = as_mapping(
            reality_in.get("streamSettings"), label="reality.streamSettings"
        )
        reality = as_mapping(reality_stream.get("realitySettings"), label="reality.realitySettings")
        private_key = state.reality_private_key
        if private_key is None:
            raise ConfigError("Reality 拓扑缺少 Reality 私钥")
        _expect(reality_in.get("listen") == "0.0.0.0", "Xray Reality 入站必须监听 0.0.0.0")
        _expect_int(
            reality_in.get("port"),
            PORT_PUBLIC_HTTPS,
            f"Xray Reality 入站端口必须恰是整型 {PORT_PUBLIC_HTTPS}：`443.0` 在 Python 里等于 443，"
            "但 Xray 的 Go 结构体把它 unmarshal 进 int 时会直接拒绝整份配置",
        )
        _expect(reality_in.get("protocol") == "vless", "Xray Reality 入站协议必须是 vless")
        _expect(
            set(reality_settings) == {"clients", "decryption"},
            "Xray Reality 入站的 settings 只能有 clients/decryption：多出 fallbacks 等字段会改写"
            "回落行为",
        )
        _expect(
            reality_settings.get("decryption") == "none",
            "Xray Reality 入站 settings.decryption 必须是 none",
        )
        _expect(
            [dict(client) for client in reality_clients] == expected_reality_clients,
            "Xray Reality 入站的 settings.clients 必须逐项等于每用户客户端清单（id/flow/email，"
            "email 逐字等于 Token 用户名）：多一个客户端就是多一个能拨通节点的身份，少一个则"
            "合法用户被拒，flow 与 email 缺一不可（少了 flow 用不了 Vision，少了 email 就"
            "记不到用户统计器上）",
        )
        _expect(
            len({client["id"] for client in reality_clients}) == len(reality_clients)
            and len({str(client["email"]).lower() for client in reality_clients})
            == len(reality_clients),
            "Xray Reality 入站的 clients 必须 id 与 email 都两两互异：重复的 email 会让两个"
            "身份记进同一个用户统计器（谁用的流量就分不清了），重复的 id 让计数归属取决于"
            "Xray 的匹配顺序",
        )
        _expect(
            all("level" not in client for client in reality_clients),
            "Xray 入站客户端不得设置 level：入站默认 level 0 才套得上开了用户计数的 policy，"
            "自设 level 会绕开计数",
        )
        _expect(
            set(reality_stream) == {"method", "security", "realitySettings"},
            "Xray Reality 入站的 streamSettings 只能有 method/security/realitySettings",
        )
        _expect(
            set(reality) == {"target", "serverNames", "privateKey", "shortIds", "maxTimeDiff"},
            "Xray Reality 的 realitySettings 只能有 target/serverNames/privateKey/shortIds/"
            "maxTimeDiff：xver 会给回落目标补 PROXY protocol 头让伪装站握手全挂，"
            "minClientVer 能把所有客户端锁在门外",
        )
        _expect(
            reality_stream.get("method") == "raw",
            "Xray Reality 入站的 streamSettings.method 必须是 raw",
        )
        _expect(
            reality_stream.get("security") == "reality",
            "Xray Reality 入站的 streamSettings.security 必须是 reality",
        )
        _expect(
            reality.get("target") == f"127.0.0.1:{PORT_LOCAL_REALITY_CAMOUFLAGE}",
            "Xray Reality 的回落目标必须是本机伪装站",
        )
        _expect_int(
            reality.get("maxTimeDiff"),
            120000,
            "Xray Reality 必须把 realitySettings.maxTimeDiff 限制成整型 120000ms（毫秒）时间窗",
        )
        _expect(
            reality.get("serverNames") == [state.direct_domain],
            "Xray Reality 入站的 realitySettings.serverNames 必须恰好是本拓扑的直连域名",
        )
        _expect(
            reality.get("privateKey") == private_key.reveal(),
            "Xray Reality 入站的 realitySettings.privateKey 必须与状态里的私钥逐字一致",
        )
        _expect(
            reality.get("shortIds") == [state.reality_short_id],
            "Xray Reality 入站的 realitySettings.shortIds 必须恰好是本拓扑的 short_id",
        )
    if expect_cdn:
        cdn_in = inbounds[_CDN_TAG]
        cdn_settings = as_mapping(cdn_in.get("settings"), label="cdn.settings")
        cdn_clients = [
            as_mapping(item, label="cdn.settings.clients")
            for item in as_sequence(cdn_settings.get("clients"), label="cdn.clients")
        ]
        cdn_stream = as_mapping(cdn_in.get("streamSettings"), label="cdn.streamSettings")
        method = _cdn_method(spec.cdn_transport)
        key = "xhttpSettings" if method == "xhttp" else "wsSettings"
        options = as_mapping(cdn_stream.get(key), label=f"cdn.streamSettings.{key}")
        _expect(cdn_in.get("listen") == "127.0.0.1", "Xray CDN 入站必须监听 127.0.0.1")
        _expect_int(
            cdn_in.get("port"),
            PORT_LOCAL_CDN_BACKEND,
            f"Xray CDN 入站端口必须恰是整型 {PORT_LOCAL_CDN_BACKEND}",
        )
        _expect(cdn_in.get("protocol") == "vless", "Xray CDN 入站协议必须是 vless")
        _expect(
            set(cdn_settings) == {"clients", "decryption"},
            "Xray CDN 入站的 settings 只能有 clients/decryption",
        )
        _expect(
            cdn_settings.get("decryption") == "none",
            "Xray CDN 入站 settings.decryption 必须是 none",
        )
        _expect(
            [dict(client) for client in cdn_clients] == expected_cdn_clients,
            "Xray CDN 入站的 settings.clients 必须逐项等于每用户客户端清单（id/email，"
            "email 逐字等于 Token 用户名）：多一个客户端就是多一个能经 CDN 拨通的身份，"
            "少一个则合法用户被拒",
        )
        _expect(
            len({client["id"] for client in cdn_clients}) == len(cdn_clients)
            and len({str(client["email"]).lower() for client in cdn_clients}) == len(cdn_clients),
            "Xray CDN 入站的 clients 必须 id 与 email 都两两互异：重复的 email 会让两个身份"
            "记进同一个用户统计器（谁用的流量就分不清了）",
        )
        _expect(
            all("level" not in client for client in cdn_clients),
            "Xray CDN 入站客户端不得设置 level：入站默认 level 0 才套得上开了用户计数的 policy",
        )
        _expect(
            set(cdn_stream) == {"method", "security", key},
            f"Xray CDN 入站的 streamSettings 只能有 method/security/{key}",
        )
        _expect(
            cdn_stream.get("method") == method,
            "Xray CDN 入站的 streamSettings.method 与拓扑传输不一致",
        )
        _expect(
            cdn_stream.get("security") == "none",
            "Xray CDN 入站的 streamSettings.security 必须是 none：Caddy 以明文回源",
        )
        # XHTTP 的 mode 固定 auto：它同时接受 packet-up / stream-up / stream-one，
        # 客户端热切不用改服务端。
        expected_options: dict[str, object] = (
            {"path": state.vless_path, "mode": "auto"}
            if method == "xhttp"
            else {"path": state.vless_path}
        )
        _expect(
            dict(options) == expected_options,
            f"Xray CDN 入站的 {key} 必须与拓扑的 path/mode 逐字一致",
        )


def build_xray_reality_uri(state: State, *, uuid: str) -> str:
    """VLESS Reality share link for one user's UUID."""
    domain, node_name, public_key, short_id = _reality_identity(state)
    return render_vless_uri(
        uuid=uuid,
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
    state: State,
    *,
    uuid: str,
    server_override: str | None = None,
    name_override: str | None = None,
) -> str:
    """VLESS CDN share link: XHTTP (stream-up + h2 + XMUX + ECH) for modes 2/4, WS for mode 3."""
    spec = _topology(state)
    host = _cdn_public_host(state, spec)
    if spec.cdn_transport == "xhttp":
        # stream-up 只能跑在 H2 上：alpn 钉死 h2，extra.xmux 让客户端按复用上限轮换连接；
        # Cloudflare 链路另开启 ECH 隐藏真实 SNI。
        query = [
            ("encryption", "none"),
            ("security", "tls"),
            ("type", "xhttp"),
            ("alpn", "h2"),
            ("sni", host),
            ("fp", "chrome"),
            ("host", host),
            ("path", state.vless_path),
            ("mode", _XHTTP_MODE),
            ("extra", json.dumps({"xmux": dict(_XMUX)}, ensure_ascii=False, separators=(",", ":"))),
            *([("ech", _CLOUDFLARE_XRAY_ECH)] if spec.cdn_provider == "cloudflare" else []),
            ("packetEncoding", "xudp"),
        ]
    elif spec.cdn_transport == "ws":
        query = [
            ("encryption", "none"),
            ("security", "tls"),
            ("type", "ws"),
            ("alpn", "http/1.1"),
            ("sni", host),
            ("fp", "chrome"),
            ("host", host),
            ("path", state.vless_path),
            ("packetEncoding", "xudp"),
        ]
    else:
        raise ConfigError(f"{state.protocol.value} 的 CDN 传输 {spec.cdn_transport} 不受支持")
    return render_vless_uri(
        uuid=uuid,
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        name=name_override or _cdn_node_name(state),
        query=query,
    )


def build_mihomo_xray_reality_yaml(state: State, *, uuid: str) -> str:
    """Mihomo proxy entry for the Xray Reality node (X25519MLKEM768, Xray 25+ 密钥族).

    ``xray x25519`` 自 25.x 起生成的是 X25519MLKEM768 可用的密钥（输出标签变成
    ``Password (PublicKey)`` 并附带 ``Hash32``）；Mihomo 若不显式置
    ``support-x25519mlkem768: true``，就只会跑经典 X25519 握手，与这种密钥族协商不上。
    本仓的 Xray 始终跟随最新稳定版，所以直连节点固定下发这一开关。
    """
    domain, node_name, public_key, short_id = _reality_identity(state)
    return render_vless_mihomo_yaml(
        name=node_name,
        host=domain,
        port=PORT_PUBLIC_HTTPS,
        uuid=uuid,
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
    state: State,
    *,
    uuid: str,
    server_override: str | None = None,
    name_override: str | None = None,
) -> str:
    """Mihomo proxy entry for the CDN node: XHTTP (+ ECH) for modes 2/4, WS for mode 3."""
    spec = _topology(state)
    host = _cdn_public_host(state, spec)
    if spec.cdn_transport == "xhttp":
        network = "xhttp"
        extra = [
            "    alpn:",
            "      - h2",
            *(
                [
                    "    ech-opts:",
                    "      enable: true",
                    f"      query-server-name: {json_scalar(_CLOUDFLARE_ECH_PUBLIC_NAME)}",
                ]
                if spec.cdn_provider == "cloudflare"
                else []
            ),
            "    xhttp-opts:",
            f"      host: {json_scalar(host)}",
            f"      path: {json_scalar(state.vless_path)}",
            f"      mode: {_XHTTP_MODE}",
            "      reuse-settings:",
            '        max-concurrency: "8-16"',
            '        c-max-reuse-times: "64-128"',
            '        h-max-request-times: "400-800"',
            '        h-max-reusable-secs: "900-1800"',
        ]
    elif spec.cdn_transport == "ws":
        # CloudFront 只放行 HTTP/1.1：ws 反代保持标准 RFC 6455 升级，不加 v2ray-http-upgrade。
        network = "ws"
        extra = [
            "    alpn:",
            "      - http/1.1",
            "    ws-opts:",
            f"      path: {json_scalar(state.vless_path)}",
            "      headers:",
            f"        Host: {json_scalar(host)}",
        ]
    else:
        raise ConfigError(f"{state.protocol.value} 的 CDN 传输 {spec.cdn_transport} 不受支持")
    return render_vless_mihomo_yaml(
        name=name_override or _cdn_node_name(state),
        host=server_override or _cdn_edge_address(state, spec),
        port=PORT_PUBLIC_HTTPS,
        uuid=uuid,
        network=network,
        sni=host,
        extra=extra,
    )
