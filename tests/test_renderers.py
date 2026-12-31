"""End-to-end tests for the pure renderers (server configs, subscriptions, camouflage)."""

import ast
import base64
import copy
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

import pytest

from easy_x.domain.constants import (
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFRONT_FIXED_EDGE_ENDPOINTS,
    PRIVATE_IPV4_CIDRS,
    PRIVATE_IPV6_CIDRS,
    STATE_SCHEMA_VERSION,
)
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.domain.models import (
    SecretStr,
    State,
    SubscriptionConfig,
    VlessRealityNode,
    VlessXhttpNode,
)
from easy_x.domain.rulesets import REMOTE_RULESETS, ruleset_mirror_segment
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.renderers import (
    CaddyPaths,
    CamouflageArchetype,
    SubscriptionBundle,
    build_mihomo_xray_cdn_yaml,
    build_mihomo_xray_reality_yaml,
    build_xray_cdn_uri,
    build_xray_reality_uri,
    parse_xray_x25519_output,
    render_caddyfile,
    render_camouflage_site,
    render_subscription_bundle,
    render_user_subscription_bundles,
    render_xray_server_config,
    resolved_xray_clients,
    validate_caddyfile,
    validate_xray_server_config,
)
from easy_x.renderers.caddy import _CaddyNode, _parse_caddyfile

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE_DIR = _REPO_ROOT / "src" / "easy_x" / "templates"
_RENDERERS_DIR = _REPO_ROOT / "src" / "easy_x" / "renderers"

# 旧的共享 VLESS UUID：只留给外部聚合节点与 `vless_uuid` 字段，本机节点已改为每用户 UUID。
_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
# 每用户 VLESS UUID 表：alice/bob 各一份固定字面量，既不等于 `_UUID` 也互不相同，
# 任何「两个用户渲染成同一个 UUID」的回归都会被断言看见。
_UUID_ALICE = "3f6c3b82-be4d-4c9c-8a5f-7d8e9f0a1b23"
_UUID_BOB = "4a7d4c93-cf5e-4d0d-9b60-8e9fa0b1c234"
_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"
_OWNER_TOKEN = "owner-token-1234"
_TOKEN_ALICE = "token-alice-1"
_TOKEN_BOB = "zbiqp-wmzrt-6"
_ORIGIN_SECRET = "origin-secret-1234"
_REALITY_PRIVATE_KEY = "reality-private-key-1"

# REALITY_PUBLIC_KEY_RE 要求 43 位 base64url；样本取 43 个互不相同的字符，
# 任何「取错字段」的实现都会被字符级差异暴露出来。
_KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_SAMPLE_PRIVATE_KEY = _KEY_ALPHABET[:43]
_SAMPLE_PUBLIC_KEY = _KEY_ALPHABET[-43:]
_SAMPLE_HASH32 = "0123456789abcdef" * 4

_TOPOLOGIES = ("reality", "cloudflare", "reality-cloudfront", "reality-cloudflare")
_FORBIDDEN_IMPORTS = frozenset(
    {"os", "pathlib", "io", "shutil", "tempfile", "subprocess", "urllib", "socket"}
)


def _template(name: str) -> str:
    return (_TEMPLATE_DIR / name).read_text(encoding="utf-8")


def _subscription() -> SubscriptionConfig:
    return SubscriptionConfig(
        allowed_tokens={
            "alice": SecretStr(_TOKEN_ALICE),
            "bob": SecretStr(_TOKEN_BOB),
        },
        nodes=(
            VlessRealityNode(
                name="reality-ext",
                host="r.example.com",
                uuid=_UUID,
                sni="r.example.com",
                pbk=_PBK,
                sid="ab12cd34",
                fp="chrome",
            ),
            VlessXhttpNode(
                name="xhttp-ext",
                host="x.example.com",
                uuid=_UUID,
                sni="x.example.com",
                path="/xhttp",
            ),
            VlessRealityNode(
                name="legacy-ext",
                host="o.example.com",
                uuid=_UUID,
                sni="o.example.com",
                pbk=_PBK,
                sid="ab12cd34",
                fp="golang",
                udp=False,
                support_x25519_mlkem768=False,
            ),
            VlessRealityNode(
                name="opt-reality-ext",
                host="p.example.com",
                uuid=_UUID,
                sni="p.example.com",
                pbk=_PBK,
                sid="ab12cd34",
                optional=True,
            ),
        ),
        cdn_edge_address="edge.example.com",
    )


def _user_vless_uuids() -> dict[str, str]:
    """每用户 UUID 表：键集与 `_subscription()` 的 allowedTokens 逐字一致。"""
    return {"alice": _UUID_ALICE, "bob": _UUID_BOB}


def _state(protocol: str) -> State:
    spec = get_topology(protocol)
    payload: dict[str, object] = {
        "schema_version": STATE_SCHEMA_VERSION,
        "protocol": protocol,
        "tcp_acceleration": "bbr",
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cloudflare_zone_id": "zone-id",
        "sub_download_name": "main",
        "owner_token": _OWNER_TOKEN,
        "subscription_config": _subscription().to_json_dict(),
        "deploy_subscription": True,
        "mihomo_template_snapshot": "snapshot",
        "scheduled_reboot_enabled": False,
        "vless_uuid": _UUID,
        "vless_path": "/edge",
        # 键集必须逐字等于 allowedTokens 的用户名（alice/bob），否则加载边界直接拒收。
        "user_vless_uuids": _user_vless_uuids(),
    }
    if spec.cdn_provider != "none":
        payload["cf_node_domain"] = "node.example.com"
        payload["cf_node_prefix"] = "edge"
    if spec.cdn_provider in {"cloudfront", "none"}:
        payload["subscription_domain"] = "sub.example.com"
    if spec.direct_reality:
        payload.update(
            {
                "direct_domain": "direct.example.com",
                "direct_node_name": "direct-node",
                "reality_private_key": _REALITY_PRIVATE_KEY,
                "reality_public_key": _PBK,
                "reality_short_id": "ab12cd34",
            }
        )
    if spec.cdn_provider == "cloudfront":
        payload.update(
            {
                "cf_origin_domain": "origin.example.com",
                "aws_cloudfront_distribution_id": "E1ABCDEF234567",
                "aws_cloudfront_domain": "d111111abcdef8.cloudfront.net",
                "aws_acm_certificate_arn": "arn:aws:acm:us-east-1:1:certificate/abc",
                "cdn_traffic_protection_gb": 985,
            }
        )
    if spec.edge_guard == "origin_secret":
        payload["origin_header_secret"] = _ORIGIN_SECRET
    if spec.cf_rule_kind == "transform_rule_header":
        payload["cloudflare_transform_ruleset_id"] = "ruleset-transform-1"
        payload["cloudflare_transform_rule_id"] = "rule-transform-1"
    return State.from_json_dict(payload)


def _caddy_paths() -> CaddyPaths:
    return CaddyPaths(
        admin_socket="/run/easy_x-caddy/admin.sock",
        subscription_dir="/var/lib/easy_x/subscriptions",
        camouflage_dir="/var/www/easy_x/camouflage",
        userinfo_file="/etc/easy_x/caddy/subscription-userinfo",
        direct_cert_file="/etc/letsencrypt/live/easy_x/fullchain.pem",
        direct_key_file="/etc/letsencrypt/live/easy_x/privkey.pem",
        cdn_cert_file="/etc/letsencrypt/live/easy_x-cdn/fullchain.pem",
        cdn_key_file="/etc/letsencrypt/live/easy_x-cdn/privkey.pem",
    )


def _no_sub_state(protocol: str) -> State:
    """同一个拓扑关掉订阅：模式 1 连订阅域名一起消失。"""
    state = _state(protocol)
    if get_topology(protocol).cdn_provider == "none":
        return replace(state, deploy_subscription=False, subscription_domain=None)
    return replace(state, deploy_subscription=False)


def _pending_state(protocol: str) -> State:
    """还没跑过 `apply` 迁移的状态：`user_vless_uuids` 是空映射（fail-closed 输入）。"""
    return replace(_state(protocol), user_vless_uuids={})


def _bundle(protocol: str) -> SubscriptionBundle:
    """alice 那一份订阅产物（本机节点带她的专属 UUID）。"""
    return render_subscription_bundle(
        _state(protocol), mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
    )


def _uri_query(uri: str) -> dict[str, str]:
    """The decoded query of one share link, preserving parameter order."""
    head = uri.split("#", 1)[0]
    return {
        key: unquote(value)
        for key, _, value in (pair.partition("=") for pair in head.split("?", 1)[1].split("&"))
    }


def _inbound(config: dict[str, object], tag: str) -> dict[str, object]:
    inbounds = config["inbounds"]
    assert isinstance(inbounds, list)
    return next(inbound for inbound in inbounds if inbound["tag"] == tag)


def _mapping(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return value


def test_renderers_have_no_io_imports() -> None:
    violations: list[str] = []
    for path in sorted(_RENDERERS_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                violations += [
                    f"{path.name}: import {alias.name}"
                    for alias in node.names
                    if alias.name.split(".")[0] in _FORBIDDEN_IMPORTS
                ]
            elif isinstance(node, ast.ImportFrom):
                if (node.module or "").split(".")[0] in _FORBIDDEN_IMPORTS:
                    violations.append(f"{path.name}: from {node.module} import ...")
            elif isinstance(node, ast.Call):
                function = node.func
                if isinstance(function, ast.Name) and function.id == "open":
                    violations.append(f"{path.name}: open() call")
    assert violations == []


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
@pytest.mark.parametrize("blocked", [False, True])
def test_xray_server_config_modes(protocol: str, blocked: bool) -> None:
    spec = get_topology(protocol)
    state = _state(protocol)
    config = render_xray_server_config(state, blocked=blocked)
    validate_xray_server_config(config, state=state, spec=spec, blocked=blocked)
    # 顶层键序固定：stats/policy/api 三块在阻断态也照常渲染，用户流量计量不随阻断失效。
    assert list(config) == [
        "log",
        "dns",
        "stats",
        "policy",
        "api",
        "inbounds",
        "outbounds",
        "routing",
    ]
    assert config["log"] == {"loglevel": "warning"}
    # 单源海外上游 + 只发 A 查询：ECS 就近调度，IPv6 已整条禁用。
    assert config["dns"] == {"servers": ["8.8.8.8"], "queryStrategy": "UseIPv4"}
    # 统计开关写在 policy 里，stats 本身必须保持空对象。
    assert config["stats"] == {}
    assert config["policy"] == {
        "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}
    }
    # 简易模式 API 只挂只读的 StatsService，且只听回环：多一个服务就多一份本机写权限。
    assert config["api"] == {
        "tag": "api",
        "listen": "127.0.0.1:10085",
        "services": ["StatsService"],
    }
    outbounds = config["outbounds"]
    assert isinstance(outbounds, list)
    assert outbounds[0] == {
        "protocol": "freedom",
        "tag": "easy_x-direct",
        "settings": {},
        "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}},
    }
    assert outbounds[1] == {"protocol": "blackhole", "tag": "easy_x-block"}
    routing = config["routing"]
    assert isinstance(routing, dict)
    assert routing["domainStrategy"] == "IPIfNonMatch"
    rules = routing["rules"]
    assert isinstance(rules, list)
    assert rules[0]["type"] == "field"
    assert rules[0]["outboundTag"] == "easy_x-block"
    # SSRF 黑洞必须覆盖私网 IPv4 与私网/保留 IPv6 全集，顺序固定。
    assert rules[0]["ip"] == [*PRIVATE_IPV4_CIDRS, *PRIVATE_IPV6_CIDRS]
    inbounds = config["inbounds"]
    assert isinstance(inbounds, list)
    by_tag = {inbound["tag"]: inbound for inbound in inbounds}
    reality = by_tag.get("vless-reality-in")
    cdn = by_tag.get("vless-cdn-in")
    assert (reality is not None) is spec.direct_reality
    assert (cdn is not None) is (spec.cdn_provider != "none" and not blocked)
    if reality is not None:
        assert reality["listen"] == "0.0.0.0"
        assert reality["port"] == 443
        assert reality["protocol"] == "vless"
        # 每用户一个客户端，email 逐字等于 allowedTokens 用户名（`user>>><email>` 统计器的键）。
        assert reality["settings"] == {
            "clients": [
                {"id": _UUID_ALICE, "flow": "xtls-rprx-vision", "email": "alice"},
                {"id": _UUID_BOB, "flow": "xtls-rprx-vision", "email": "bob"},
            ],
            "decryption": "none",
        }
        stream = reality["streamSettings"]
        assert stream["method"] == "raw"
        assert stream["security"] == "reality"
        reality_cfg = stream["realitySettings"]
        assert reality_cfg == {
            "target": "127.0.0.1:9443",
            "serverNames": ["direct.example.com"],
            "privateKey": _REALITY_PRIVATE_KEY,
            "shortIds": ["ab12cd34"],
            "maxTimeDiff": 120000,
        }
    if cdn is not None:
        assert cdn["listen"] == "127.0.0.1"
        assert cdn["port"] == 10086
        assert cdn["protocol"] == "vless"
        # XHTTP/WS 没有 Vision 流控：CDN 入站不得带 flow，也不得自设 level。
        assert cdn["settings"] == {
            "clients": [
                {"id": _UUID_ALICE, "email": "alice"},
                {"id": _UUID_BOB, "email": "bob"},
            ],
            "decryption": "none",
        }
        stream = cdn["streamSettings"]
        assert stream["security"] == "none"
        if spec.cdn_transport == "xhttp":
            assert stream["method"] == "xhttp"
            assert stream["xhttpSettings"] == {"path": "/edge", "mode": "auto"}
            assert "wsSettings" not in stream
        else:
            assert stream["method"] == "websocket"
            assert stream["wsSettings"] == {"path": "/edge"}
            assert "xhttpSettings" not in stream


def test_resolved_xray_clients_lists_every_allowed_user() -> None:
    """服务端 clients[] 与订阅渲染共用的唯一身份清单：按用户名排序、每户一个 UUID。"""
    assert resolved_xray_clients(_state("reality-cloudflare")) == (
        ("alice", _UUID_ALICE),
        ("bob", _UUID_BOB),
    )


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
def test_pending_state_fails_closed_across_render_entry_points(protocol: str) -> None:
    """`user_vless_uuids` 为空 = 还没跑 `apply`：三个渲染入口都必须在那一处 fail-closed。

    按旧共享 UUID 渲染会让所有用户共用一个统计器，所以宁可整份配置渲染不出来。
    """
    state = _pending_state(protocol)
    for render in (
        resolved_xray_clients,
        render_xray_server_config,
        lambda candidate: render_user_subscription_bundles(
            candidate, mihomo_template=_template("mihomo.yaml")
        ),
    ):
        with pytest.raises(ConfigError, match="sudo easy_x apply"):
            render(state)


def test_validate_xray_server_config_rejects_tampered_identity() -> None:
    """模式 4 的 Reality 身份与 XHTTP 选项一旦偏离，精确相等断言必须拒绝。"""
    state = _state("reality-cloudflare")
    spec = get_topology("reality-cloudflare")
    pristine = render_xray_server_config(state)
    validate_xray_server_config(pristine, state=state, spec=spec)

    def reality_settings(config: dict[str, object]) -> dict[str, object]:
        stream = _mapping(_inbound(config, "vless-reality-in")["streamSettings"])
        return _mapping(stream["realitySettings"])

    def xhttp_settings(config: dict[str, object]) -> dict[str, object]:
        stream = _mapping(_inbound(config, "vless-cdn-in")["streamSettings"])
        return _mapping(stream["xhttpSettings"])

    def foreign_server_names(config: dict[str, object]) -> None:
        reality_settings(config)["serverNames"] = ["evil.example.com"]

    def foreign_short_ids(config: dict[str, object]) -> None:
        reality_settings(config)["shortIds"] = ["deadbeef"]

    def extra_xhttp_key(config: dict[str, object]) -> None:
        xhttp_settings(config)["extra"] = {}

    def client_side_mode(config: dict[str, object]) -> None:
        xhttp_settings(config)["mode"] = "packet-up"

    def other_path(config: dict[str, object]) -> None:
        xhttp_settings(config)["path"] = "/other"

    def foreign_cdn_client_id(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-cdn-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients[0]["id"] = "0f0e0d0c-0b0a-4909-8807-060504030209"

    def foreign_private_key(config: dict[str, object]) -> None:
        reality_settings(config)["privateKey"] = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"

    def extra_inbound(config: dict[str, object]) -> None:
        inbounds = config["inbounds"]
        assert isinstance(inbounds, list)
        inbounds.append({"tag": "vless-extra-in", "protocol": "vless"})

    def untagged_inbound(config: dict[str, object]) -> None:
        inbounds = config["inbounds"]
        assert isinstance(inbounds, list)
        inbounds.append({"listen": "0.0.0.0", "port": 1080, "protocol": "socks"})

    def duplicate_tag_inbound(config: dict[str, object]) -> None:
        # 末尾追加同 tag 的入站：dict 赋值会让后者覆盖前者，校验只看得见其中一份。
        inbounds = config["inbounds"]
        assert isinstance(inbounds, list)
        inbounds.append(copy.deepcopy(inbounds[0]))

    def conflicting_cdn_stream(config: dict[str, object]) -> None:
        stream = _mapping(_inbound(config, "vless-cdn-in")["streamSettings"])
        stream["wsSettings"] = {"path": "/edge"}

    def debug_log_level(config: dict[str, object]) -> None:
        # 键集合不变，只有级别从 warning 变成 info：按 keyset 校验会放行。
        _mapping(config["log"])["loglevel"] = "info"

    cases: list[tuple[str, Callable[[dict[str, object]], None]]] = [
        ("realitySettings.serverNames", foreign_server_names),
        ("realitySettings.shortIds", foreign_short_ids),
        ("xhttpSettings 多一个键", extra_xhttp_key),
        ("xhttpSettings.mode", client_side_mode),
        ("xhttpSettings.path", other_path),
        ("CDN 入站 clients[0].id", foreign_cdn_client_id),
        ("realitySettings.privateKey", foreign_private_key),
        ("多出来的入站", extra_inbound),
        ("无 tag 的入站", untagged_inbound),
        ("重复 tag 的入站", duplicate_tag_inbound),
        ("xhttpSettings 与 wsSettings 并存", conflicting_cdn_stream),
        ("log.loglevel", debug_log_level),
    ]
    for label, mutate in cases:
        # 每例独立深拷，前一例的篡改不会渗到下一例。
        config = copy.deepcopy(pristine)
        mutate(config)
        assert config != pristine, f"篡改 {label} 未生效"
        with pytest.raises(ConfigError):
            validate_xray_server_config(config, state=state, spec=spec)
    # 循环里改的都是副本，基准配置仍逐字等于重新渲染的结果。
    assert pristine == render_xray_server_config(state)


def test_xray_cdn_uris_and_mihomo_follow_transport() -> None:
    cloudfront = _state("reality-cloudfront")
    ws_uri = build_xray_cdn_uri(cloudfront, uuid=_UUID_ALICE)
    # 本机节点的 UUID 由调用方按用户传入，不再读 state.vless_uuid。
    assert ws_uri.startswith(f"vless://{_UUID_ALICE}@")
    assert _UUID not in ws_uri
    assert "type=ws" in ws_uri
    assert "type=xhttp" not in ws_uri
    assert "alpn=http%2F1.1" in ws_uri
    assert "@edge.example.com:443" in ws_uri
    assert "sni=sub.example.com" in ws_uri
    assert "host=sub.example.com" in ws_uri
    assert "path=%2Fedge" in ws_uri
    assert "mode=" not in ws_uri
    assert "extra=" not in ws_uri
    assert "ech=" not in ws_uri
    cloudfront_default = replace(
        cloudfront,
        subscription_config=SubscriptionConfig(
            allowed_tokens=cloudfront.subscription_config.allowed_tokens, nodes=()
        ),
    )
    assert "@sub.example.com:443" in build_xray_cdn_uri(cloudfront_default, uuid=_UUID_ALICE)

    cloudflare = _state("reality-cloudflare")
    xhttp_uri = build_xray_cdn_uri(cloudflare, uuid=_UUID_BOB)
    assert xhttp_uri.startswith(f"vless://{_UUID_BOB}@")
    assert list(_uri_query(xhttp_uri)) == [
        "encryption",
        "security",
        "type",
        "alpn",
        "sni",
        "fp",
        "host",
        "path",
        "mode",
        "extra",
        "ech",
        "packetEncoding",
    ]
    query = _uri_query(xhttp_uri)
    assert query["encryption"] == "none"
    assert query["type"] == "xhttp"
    assert query["alpn"] == "h2"
    assert query["sni"] == "node.example.com"
    assert query["host"] == "node.example.com"
    assert query["path"] == "/edge"
    assert query["mode"] == "stream-up"
    assert query["ech"] == "cloudflare-ech.com+https://223.5.5.5/dns-query"
    assert query["packetEncoding"] == "xudp"
    extra = json.loads(query["extra"])
    assert list(extra) == ["xmux"]
    assert extra["xmux"]["maxConcurrency"] == "8-16"
    assert extra["xmux"]["cMaxReuseTimes"] == "64-128"
    assert extra["xmux"]["hMaxRequestTimes"] == "400-800"
    assert extra["xmux"]["hMaxReusableSecs"] == "900-1800"

    reality_uri = build_xray_reality_uri(cloudfront, uuid=_UUID_ALICE)
    assert "#direct-node" in reality_uri
    assert reality_uri.startswith(f"vless://{_UUID_ALICE}@direct.example.com:443")

    ws_yaml = build_mihomo_xray_cdn_yaml(cloudfront, uuid=_UUID_ALICE)
    assert f'    uuid: "{_UUID_ALICE}"' in ws_yaml
    assert "    network: ws" in ws_yaml
    assert "    ws-opts:" in ws_yaml
    assert "      - http/1.1" in ws_yaml
    assert "ech-opts:" not in ws_yaml
    assert "v2ray-http-upgrade" not in ws_yaml
    assert '    server: "edge.example.com"' in ws_yaml
    xhttp_yaml = build_mihomo_xray_cdn_yaml(cloudflare, uuid=_UUID_BOB)
    assert f'    uuid: "{_UUID_BOB}"' in xhttp_yaml
    assert "    network: xhttp" in xhttp_yaml
    assert "    alpn:" in xhttp_yaml
    assert "      - h2" in xhttp_yaml
    assert "    ech-opts:" in xhttp_yaml
    assert "      enable: true" in xhttp_yaml
    assert '      query-server-name: "cloudflare-ech.com"' in xhttp_yaml
    assert "    xhttp-opts:" in xhttp_yaml
    assert "      mode: stream-up" in xhttp_yaml
    assert "      reuse-settings:" in xhttp_yaml
    for setting in (
        '        max-concurrency: "8-16"',
        '        c-max-reuse-times: "64-128"',
        '        h-max-request-times: "400-800"',
        '        h-max-reusable-secs: "900-1800"',
    ):
        assert setting in xhttp_yaml
    assert "v2ray-http-upgrade" not in xhttp_yaml
    # 直连节点必须显式声明 X25519MLKEM768：Xray 25+ 的 x25519 密钥族默认走混合握手。
    reality_yaml = build_mihomo_xray_reality_yaml(cloudflare, uuid=_UUID_BOB)
    assert f'    uuid: "{_UUID_BOB}"' in reality_yaml
    assert "      support-x25519mlkem768: true" in reality_yaml


def test_parse_xray_x25519_output_and_errors() -> None:
    private, public = _SAMPLE_PRIVATE_KEY, _SAMPLE_PUBLIC_KEY
    legacy = parse_xray_x25519_output(f"PrivateKey: {private}\nPublicKey: {public}\n")
    assert legacy.public_key == public
    assert legacy.private_key.reveal() == private
    assert str(legacy.private_key) == "***"
    current = parse_xray_x25519_output(
        f"PrivateKey: {private}\nPassword: {public}\nHash32: {_SAMPLE_HASH32}\n"
    )
    assert current.public_key == public
    assert current.public_key != _SAMPLE_HASH32
    assert current.private_key.reveal() == private
    merged = parse_xray_x25519_output(
        f"PrivateKey: {private}\nPassword (PublicKey): {public}\nHash32: {_SAMPLE_HASH32}\n"
    )
    assert merged.public_key == public
    assert merged.public_key != _SAMPLE_HASH32
    with pytest.raises(ValidationError) as missing_public:
        parse_xray_x25519_output(f"PrivateKey: {private}\nHash32: {_SAMPLE_HASH32}\n")
    assert "PrivateKey" in str(missing_public.value)
    with pytest.raises(ValidationError) as silent:
        parse_xray_x25519_output("")
    assert "无输出" in str(silent.value)
    with pytest.raises(ValidationError, match="密钥格式无效"):
        parse_xray_x25519_output(f"PrivateKey: too-short\nPassword: {public}\n")


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("subscription_ok", [True, False])
def test_caddyfile_full_matrix(protocol: str, blocked: bool, subscription_ok: bool) -> None:
    state = _state(protocol)
    spec = get_topology(protocol)
    content = render_caddyfile(
        state, _caddy_paths(), blocked=blocked, subscription_ok=subscription_ok
    )
    validate_caddyfile(content, state=state, blocked=blocked, subscription_ok=subscription_ok)
    assert "auto_https off" in content
    assert "grace_period 5s" in content
    assert "read_body_idle -1s" in content
    assert "write_idle -1s" in content
    assert "header -Server" in content
    assert "@easy_x_sub path /subscribe /sub" in content
    assert f"'{_TOKEN_ALICE}'" in content
    assert f"'{_TOKEN_BOB}'" in content
    assert "not method GET HEAD" in content
    assert "respond @easy_x_sub_bad_method 405" in content
    assert "handle @easy_x_camo_favicon {" in content
    assert "handle @easy_x_camo_bad_method {" in content
    assert "!({query.token} in [" in content
    # 订阅按户分发的全部边界：Token→用户目录的 map + 唯一 per-user root。旧的平铺
    # `root * <subscription_dir>` 已经从产物里彻底删除（它会把订阅根目录交给任何 Token）。
    assert f"root * {_caddy_paths().subscription_dir}\n" not in content
    per_user_root = f"root * {_caddy_paths().subscription_dir}/users/{{easy_x_sub_user}}\n"
    if subscription_ok:
        assert "map {query.token} {easy_x_sub_user} {" in content
        assert "default @invalid" in content
        assert content.count(per_user_root) == 1
        assert f"\t{_TOKEN_ALICE} alice\n" in content
        assert f"\t{_TOKEN_BOB} bob\n" in content
    else:
        # 不可用态整块 503：map 与 per-user root 一行都不能有，否则 503 之外还能读到产物。
        assert "map {query.token}" not in content
        assert "default @invalid" not in content
        assert per_user_root not in content
    if subscription_ok:
        # 客户端显示的订阅名取自下载名，不带 .yaml 后缀；产物文件名不受影响
        assert f'attachment; filename={state.sub_download_name}"' in content
        assert f"filename={state.sub_download_name}.yaml" not in content
    if spec.edge_guard == "origin_secret":
        uses_h2c = spec.cdn_transport == "xhttp" and not blocked
        assert "@easy_x_vless path /edge /edge/*" in content
        assert ("reverse_proxy" in content) is (not blocked)
        assert ("h2c://" in content) is uses_h2c
        assert ("flush_interval -1" in content) is uses_h2c
        assert "X-Easy-X-Origin-Key" in content
        assert "handle @easy_x_valid_origin" in content
    else:
        assert "reverse_proxy" not in content
        assert "h2c://" not in content
        assert "X-Easy-X-Origin-Key" not in content
        assert "handle @easy_x_valid_origin" not in content
    assert ("Subscription-Userinfo" in content) is spec.traffic_guard
    assert "/easy_x-health" not in content
    assert ("bind 0.0.0.0" in content) is (not spec.direct_reality)
    if spec.protocol == ProtocolId.REALITY_CLOUDFRONT:
        assert ":8443" not in content
        assert "h2c://" not in content
        assert "abort" not in content
    if spec.protocol == ProtocolId.CLOUDFLARE:
        assert "https://node.example.com:443 {" in content
        assert content.count("bind 0.0.0.0") == 1
        assert "bind 127.0.0.1" not in content
        assert "/etc/letsencrypt/live/easy_x/fullchain.pem" in content
        assert "easy_x-cdn" not in content
        assert ":9443" not in content
    if spec.protocol == ProtocolId.REALITY_CLOUDFLARE:
        assert "https://direct.example.com:9443 {" in content
        assert "https://node.example.com:9443 {" in content
        assert "/etc/letsencrypt/live/easy_x-cdn/fullchain.pem" in content
        assert ":8443" not in content
    if spec.protocol == ProtocolId.REALITY:
        assert "https://direct.example.com:9443 {" in content
        assert "https://sub.example.com:9443 {" in content
        assert "/etc/letsencrypt/live/easy_x-cdn/fullchain.pem" in content
        assert content.count("bind 127.0.0.1") == 2
        assert ":8443" not in content


def test_validate_caddyfile_rejects_blocked_cdn_handle_that_is_not_503() -> None:
    """阻断态断言必须落在 @easy_x_vless 块：嵌套的订阅块也有 respond 503，不能替它放行。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths(), blocked=True, subscription_ok=False)
    validate_caddyfile(content, state=state, blocked=True, subscription_ok=False)
    marker = "handle @easy_x_vless {"
    head, _, tail = content.partition(marker)
    assert head and "respond 503" in tail
    mutated = f"{head}{marker}{tail.replace('respond 503', 'respond 404', 1)}"
    # @easy_x_sub 块里的 respond 503 保持原样，只有 CDN handle 被改成 404。
    assert mutated.count("respond 503") + 1 == content.count("respond 503")
    with pytest.raises(ConfigError, match="阻断态缺少 503"):
        validate_caddyfile(mutated, state=state, blocked=True, subscription_ok=False)


def test_validate_caddyfile_rejects_subscription_moved_out_of_the_origin_guard() -> None:
    """订阅块搬出源站头守卫就裸奔到公网：按整份 content 搜会替它放行。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    sub_start, sub_end = _handle_block_span(lines, "@easy_x_sub")
    guard_start, guard_end = _handle_block_span(lines, "@easy_x_valid_origin")
    assert guard_start < sub_start and sub_end <= guard_end, "订阅块本应嵌在守卫块里"
    # 把整个 handle 块搬到守卫块的闭合花括号之后、伪装站兑底 handle 之前。
    mutated = "".join(
        [
            *lines[:sub_start],
            *lines[sub_end:guard_end],
            *lines[sub_start:sub_end],
            *lines[guard_end:],
        ]
    )
    assert mutated != content
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_503_on_a_live_cdn_handle() -> None:
    """非阻断态也能拦住 503：proxy_target 断言与 503 并不互斥，必须另判一条。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    marker = "handle @easy_x_vless {"
    head, _, tail = content.partition(marker)
    assert head and "reverse_proxy" in tail
    mutated = f"{head}{marker}\n\t\t\t\trespond 503{tail}"
    assert "respond 503" not in content
    with pytest.raises(ConfigError, match="非阻断态的 CDN 代理块不得输出 503"):
        validate_caddyfile(mutated, state=state)


def _handle_block_span(lines: list[str], matcher: str) -> tuple[int, int]:
    """The half-open line range of the `handle <matcher> { ... }` block in ``lines``."""
    marker = f"handle {matcher} {{"
    start = next(index for index, line in enumerate(lines) if line.strip().startswith(marker))
    depth = 0
    for index in range(start, len(lines)):
        depth += lines[index].count("{") - lines[index].count("}")
        if depth == 0:
            return start, index + 1
    raise AssertionError(f"块花括号不平衡：{marker}")


def _origin_guard_text() -> str:
    return (
        "@easy_x_valid_origin expression "
        f"{{http.request.header.X-Easy-X-Origin-Key}} == '{_ORIGIN_SECRET}'"
    )


def _token_guard_text() -> str:
    return f"@easy_x_sub_denied expression !({{query.token}} in ['{_TOKEN_ALICE}','{_TOKEN_BOB}'])"


def test_validate_caddyfile_rejects_a_tautological_origin_guard() -> None:
    """`expression true || …` 恒真：子串三连查会放行，整行逐字相等必须拒绝。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    guard = _origin_guard_text()
    assert content.count(guard) == 1
    tautology = guard.replace("expression ", "expression true || ", 1)
    mutated = content.replace(guard, tautology)
    # 守卫的密钥与头部名都还在文本里，只有语义被改成恒真。
    assert f"'{_ORIGIN_SECRET}'" in mutated
    assert mutated.count("{") == content.count("{")
    with pytest.raises(ConfigError, match="源站头守卫"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_guard_that_only_exists_as_a_comment() -> None:
    """整行注释能满足子串断言：把它注掉后就再也没有真正的源站头校验。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    guard = _origin_guard_text()
    assert content.count(guard) == 1
    mutated = content.replace(f"\t\t{guard}", f"\t\t# {guard}")
    # 注释里仍然逐字包含着守卫文本，旧的全文本子串查会直接放行。
    assert guard in mutated
    with pytest.raises(ConfigError, match="源站头守卫"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_disabled_token_guard() -> None:
    """`&& false` 把 403 守卫短路成永不触发：子串查会放行，整行相等必须拒绝。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    guard = _token_guard_text()
    assert content.count(guard) == 1
    disabled = content.replace(guard, f"{guard} && false")
    with pytest.raises(ConfigError, match="订阅鉴权守卫"):
        validate_caddyfile(disabled, state=state)
    # 同一个缺口也能用「多一个后门 Token」打开：白名单不再是渲染期那一份。
    backdoor = content.replace(f"'{_TOKEN_BOB}']", f"'{_TOKEN_BOB}','backdoor-token']")
    with pytest.raises(ConfigError, match="订阅鉴权守卫"):
        validate_caddyfile(backdoor, state=state)


@pytest.mark.parametrize("explicit_paths", [True, False], ids=["with-paths", "without-paths"])
def test_validate_caddyfile_rejects_a_tampered_user_map_and_root(explicit_paths: bool) -> None:
    """Token→用户目录的 map 与唯一 per-user root 是订阅按户分发的全部边界。

    `paths=` 传入时 per-user root 逐字比对到 `subscription_dir`，不传时只校验它收在
    `/users/{easy_x_sub_user}`：两种调用形态都必须拒收同一份篡改。
    """
    state = _state("reality-cloudflare")
    paths = _caddy_paths()
    per_user_root = f"root * {paths.subscription_dir}/users/{{easy_x_sub_user}}"
    content = render_caddyfile(state, paths)

    if explicit_paths:

        def validate(text: str) -> None:
            validate_caddyfile(text, state=state, paths=paths)
    else:

        def validate(text: str) -> None:
            validate_caddyfile(text, state=state)

    validate(content)
    body = "\t\t\t\t\t"
    map_row = f"{body}\t{_TOKEN_ALICE} alice"
    assert content.count(map_row) == 1
    assert content.count(f"{body}\tdefault @invalid") == 1
    assert content.count(f"{body}{per_user_root}") == 1

    def swapped_user(text: str) -> str:
        return text.replace(map_row, f"{body}\t{_TOKEN_ALICE} bob")

    def extra_map_row(text: str) -> str:
        return text.replace(map_row, f"{map_row}\n{body}\tbackdoor-token bob")

    def dropped_default(text: str) -> str:
        return text.replace(f"{body}\tdefault @invalid\n", "")

    def flattened_root(text: str) -> str:
        return text.replace(f"{body}{per_user_root}\n", f"{body}root * {paths.subscription_dir}\n")

    def root_after_file_server(text: str) -> str:
        lines = text.splitlines(keepends=True)
        root_at = next(index for index, line in enumerate(lines) if line.strip() == per_user_root)
        root_line = lines[root_at]
        rest = lines[:root_at] + lines[root_at + 1 :]
        file_at = next(
            index
            for index, line in enumerate(rest)
            if index >= root_at and line.strip() == "file_server"
        )
        return "".join([*rest[: file_at + 1], root_line, *rest[file_at + 1 :]])

    def map_after_root(text: str) -> str:
        lines = text.splitlines(keepends=True)
        start = next(
            index
            for index, line in enumerate(lines)
            if line.strip() == "map {query.token} {easy_x_sub_user} {"
        )
        end = next(index for index in range(start + 1, len(lines)) if lines[index].strip() == "}")
        map_block = lines[start : end + 1]
        rest = lines[:start] + lines[end + 1 :]
        root_at = next(index for index, line in enumerate(rest) if line.strip() == per_user_root)
        return "".join([*rest[: root_at + 1], *map_block, *rest[root_at + 1 :]])

    cases: list[tuple[str, Callable[[str], str], str]] = [
        ("map 把 Token 映射到别人目录", swapped_user, "订阅 map 的映射行必须逐字等于"),
        ("map 多一个后门 Token", extra_map_row, "订阅 map 的映射行必须逐字等于"),
        ("map 少了 default @invalid", dropped_default, "订阅 map 的映射行必须逐字等于"),
        ("root 换回平铺订阅目录", flattened_root, "订阅 per-user root 必须逐字指向"),
        ("root 挪到 file_server 之后", root_after_file_server, "必须排在 403 与 file_server 之前"),
        ("map 挪到 root 之后", map_after_root, "必须排在 403 与 file_server 之前"),
    ]
    for label, mutate, expected in cases:
        mutated = mutate(content)
        assert mutated != content, f"篡改 {label} 未生效"
        with pytest.raises(ConfigError, match=re.escape(expected)):
            validate(mutated)
    # 循环改的都是副本，基准产物仍逐字等于重新渲染的结果。
    assert content == render_caddyfile(state, paths)


def test_validate_caddyfile_rejects_a_map_and_root_in_the_unavailable_state() -> None:
    """`subscription_ok=False` 必须整块 503：带上 map/root 就能在 503 之外读到订阅产物。"""
    state = _state("reality-cloudflare")
    paths = _caddy_paths()
    content = render_caddyfile(state, paths, subscription_ok=False)
    validate_caddyfile(content, state=state, subscription_ok=False, paths=paths)
    assert "map {query.token}" not in content
    assert "/users/{easy_x_sub_user}" not in content
    lines = content.splitlines(keepends=True)
    insert_at = next(index for index, line in enumerate(lines) if line.strip() == "respond 503")
    body = "\t\t\t\t\t"
    rogue = [
        f"{body}map {{query.token}} {{easy_x_sub_user}} {{\n",
        f"{body}\t{_TOKEN_ALICE} alice\n",
        f"{body}\tdefault @invalid\n",
        f"{body}}}\n",
        f"{body}root * {paths.subscription_dir}/users/{{easy_x_sub_user}}\n",
    ]
    mutated = "".join([*lines[:insert_at], *rogue, *lines[insert_at:]])
    assert "respond 503" in mutated
    with pytest.raises(ConfigError, match="订阅不可用态"):
        validate_caddyfile(mutated, state=state, subscription_ok=False, paths=paths)


def test_validate_caddyfile_rejects_a_duplicate_origin_guard_handle() -> None:
    """在守卫块之前多塞一个同名空 handle，请求会先被它命中、跳过源站头校验。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    guard_start, _ = _handle_block_span(lines, "@easy_x_valid_origin")
    rogue_guard = ["\t\thandle @easy_x_valid_origin {\n", "\t\t}\n"]
    duplicated_guard = "".join([*lines[:guard_start], *rogue_guard, *lines[guard_start:]])
    assert duplicated_guard.count("handle @easy_x_valid_origin {") == 2
    assert duplicated_guard.count("{") == duplicated_guard.count("}")
    with pytest.raises(ConfigError, match="受保护站点的 route 下必须恰有一个"):
        validate_caddyfile(duplicated_guard, state=state)


def test_validate_caddyfile_rejects_a_duplicate_guard_handle() -> None:
    """在守卫块之前多塞一份同名 handle，请求会先被它命中。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    guard_start, _ = _handle_block_span(lines, "@easy_x_valid_origin")
    rogue_sub = ["\t\thandle @easy_x_sub {\n", "\t\t\tfile_server\n", "\t\t}\n"]
    duplicated_sub = "".join([*lines[:guard_start], *rogue_sub, *lines[guard_start:]])
    assert duplicated_sub.count("handle @easy_x_sub {") == 2
    assert duplicated_sub.count("{") == duplicated_sub.count("}")
    # handle 闭集是多重集合比较：守卫/订阅/代理三处同名块的计数都没变也要拦住。
    with pytest.raises(ConfigError, match="handle 块必须恰是本拓扑预期"):
        validate_caddyfile(duplicated_sub, state=state)
    rogue_vless = ["\t\thandle @easy_x_vless {\n", "\t\t\trespond 503\n", "\t\t}\n"]
    duplicated_vless = "".join([*lines[:guard_start], *rogue_vless, *lines[guard_start:]])
    assert duplicated_vless.count("handle @easy_x_vless {") == 2
    with pytest.raises(ConfigError, match="handle 块必须恰是本拓扑预期"):
        validate_caddyfile(duplicated_vless, state=state)


def test_validate_caddyfile_rejects_an_appended_site() -> None:
    """追加的站点：`:80 { file_server }` 一个关键字都不重复，只能靠顶层站点闭集拦住。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    for extra in (
        # P0-4：没有 reverse_proxy、没有同名 handle，旧的计数/子串断言全都看不见它。
        ":80 {\n\tfile_server\n}\n",
        "https://evil.example.com:443 {\n\treverse_proxy 127.0.0.1:10086\n}\n",
    ):
        appended = content + extra
        with pytest.raises(ConfigError, match="顶层站点"):
            validate_caddyfile(appended, state=state)


def test_validate_caddyfile_rejects_a_bind_hidden_in_a_comment() -> None:
    """回环绑定按站点校验：站点 2 的 bind 换成站点 1 的注释行，总数不变也要拒绝。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    bind = "\tbind 127.0.0.1\n"
    second_site = "https://node.example.com:9443 {"
    head, _, tail = content.partition(second_site)
    assert bind in head and bind in tail
    mutated = (
        head.replace(bind, f"\t# bind 127.0.0.1\n{bind}", 1)
        + second_site
        + tail.replace(bind, "", 1)
    )
    # `bind 127.0.0.1` 的出现次数与原来一样，只有归属变了。
    assert mutated.count("bind 127.0.0.1") == content.count("bind 127.0.0.1")
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError, match="回环绑定"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_accepts_a_download_name_that_reads_like_file_server() -> None:
    """`sub_download_name` 允许下划线：叫 `file_server` 时块里会出现 `filename=file_server`。"""
    state = replace(_state("reality-cloudflare"), sub_download_name="file_server")
    content = render_caddyfile(state, _caddy_paths())
    assert 'filename=file_server"' in content
    validate_caddyfile(content, state=state)


def _without_line(content: str, line: str) -> str:
    """``content`` minus the one line that equals ``line`` once indentation is dropped."""
    lines = content.splitlines(keepends=True)
    kept = [entry for entry in lines if entry.strip() != line]
    assert len(kept) == len(lines) - 1, f"期望恰好一行：{line}"
    return "".join(kept)


def test_validate_caddyfile_rejects_a_missing_token_denial_response() -> None:
    """matcher 定义本身不拦截任何请求：少了 403 响应，Token 白名单就只剩门牌号。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    assert content.count("respond @easy_x_sub_denied 403") == 1
    with pytest.raises(ConfigError, match="Token 校验"):
        validate_caddyfile(_without_line(content, "respond @easy_x_sub_denied 403"), state=state)
    # 改成放行状态码同样是拆掉守卫：整行不再逐字等于渲染期那一行。
    with pytest.raises(ConfigError, match="Token 校验"):
        validate_caddyfile(
            content.replace("respond @easy_x_sub_denied 403", "respond @easy_x_sub_denied 200"),
            state=state,
        )


def test_validate_caddyfile_rejects_a_missing_bad_method_response() -> None:
    """少了 405 响应，非 GET/HEAD 请求会越过方法限制直接落到订阅分发上。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    assert content.count("respond @easy_x_sub_bad_method 405") == 1
    with pytest.raises(ConfigError, match="GET/HEAD"):
        validate_caddyfile(
            _without_line(content, "respond @easy_x_sub_bad_method 405"), state=state
        )


def test_validate_caddyfile_rejects_a_token_denial_after_file_server() -> None:
    """`route` 保序：403 排到 file_server 之后永远不会执行，等于放行全部 Token。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    start, end = _handle_block_span(lines, "@easy_x_sub")
    denied = next(
        index
        for index in range(start, end)
        if lines[index].strip() == "respond @easy_x_sub_denied 403"
    )
    file_server = next(
        index for index in range(start, end) if lines[index].strip() == "file_server"
    )
    assert denied < file_server, "403 本应排在 file_server 之前"
    mutated = "".join(
        [
            *lines[:denied],
            *lines[denied + 1 : file_server + 1],
            lines[denied],
            *lines[file_server + 1 :],
        ]
    )
    assert mutated.count("respond @easy_x_sub_denied 403") == 1
    assert mutated.count("{") == content.count("{")
    with pytest.raises(ConfigError, match="file_server"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_wildcard_subscription_path() -> None:
    """`@easy_x_sub path /*` 把订阅路径放成通配：matcher 不再逐字等于渲染期那一行。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    mutated = content.replace("@easy_x_sub path /subscribe /sub", "@easy_x_sub path /*")
    assert mutated != content and "@easy_x_sub path /subscribe /sub" not in mutated
    with pytest.raises(ConfigError, match="订阅路径 matcher"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_structural_directive_with_extra_whitespace() -> None:
    """`handle  @easy_x_valid_origin {`（双空格）是多一个空格的同一份指令。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    guard_start, _ = _handle_block_span(lines, "@easy_x_valid_origin")
    rogue = ["\t\thandle  @easy_x_valid_origin {\n", "\t\t}\n"]
    mutated = "".join([*lines[:guard_start], *rogue, *lines[guard_start:]])
    # 单空格字面量的出现次数没变，只有按 token 比较才看得见这份副本。
    assert mutated.count("handle @easy_x_valid_origin {") == 1
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError, match="受保护站点的 route 下必须恰有一个"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_file_server_variant_in_the_unavailable_state() -> None:
    """`file_server browse` 还是 file_server：整行相等会漏掉带参数/块写法的变体。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths(), subscription_ok=False)
    validate_caddyfile(content, state=state, subscription_ok=False)
    lines = content.splitlines(keepends=True)
    start, end = _handle_block_span(lines, "@easy_x_sub")
    insert_at = next(index for index in range(start, end) if lines[index].strip() == "respond 503")
    mutated = "".join([*lines[:insert_at], "\t\t\t\t\tfile_server browse\n", *lines[insert_at:]])
    assert "file_server browse" in mutated
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError, match="file_server"):
        validate_caddyfile(mutated, state=state, subscription_ok=False)


def test_validate_caddyfile_accepts_a_download_name_that_reads_like_the_userinfo_header() -> None:
    """下载名渲染进 `filename=`：叫 `Subscription-Userinfo` 时按子串判会误杀合法模式。"""
    state = replace(_state("reality-cloudflare"), sub_download_name="Subscription-Userinfo")
    content = render_caddyfile(state, _caddy_paths())
    assert 'filename=Subscription-Userinfo"' in content
    validate_caddyfile(content, state=state)


def test_validate_caddyfile_rejects_a_missing_traffic_userinfo_header() -> None:
    """流量守卫开启时少了 `header Subscription-Userinfo …`，客户端就看不到当月用量。"""
    state = _state("reality-cloudfront")
    assert get_topology(state.protocol).traffic_guard
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    kept = "".join(
        line
        for line in content.splitlines(keepends=True)
        if not line.strip().startswith("header Subscription-Userinfo")
    )
    assert len(kept.splitlines()) == len(content.splitlines()) - 1
    with pytest.raises(ConfigError, match="Subscription-Userinfo"):
        validate_caddyfile(kept, state=state)


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("deploy_subscription", [True, False])
@pytest.mark.parametrize("subscription_ok", [True, False])
def test_caddyfile_parse_matrix(
    protocol: str, blocked: bool, deploy_subscription: bool, subscription_ok: bool
) -> None:
    """解析器与校验器必须吃得下本仓渲染出的每一个产物：24 份快照 + 阻断/订阅可用性变体。

    解析或校验失败说明解析器 / 闭集常量不够用，要改实现，不是改渲染器。
    """
    state = _state(protocol) if deploy_subscription else _no_sub_state(protocol)
    content = render_caddyfile(
        state, _caddy_paths(), blocked=blocked, subscription_ok=subscription_ok
    )
    nodes = _parse_caddyfile(content)
    validate_caddyfile(content, state=state, blocked=blocked, subscription_ok=subscription_ok)
    # 首节点是全局选项块（标签为空、行号 1），其余顶层节点都是站点头。
    assert nodes[0].label == "" and nodes[0].lineno == 1
    assert all(node.children for node in nodes)
    assert all(node.label.startswith("https://") for node in nodes[1:])
    if deploy_subscription and subscription_ok:
        _expect_user_map_parse_tree(nodes)


def _expect_user_map_parse_tree(nodes: tuple[_CaddyNode, ...]) -> None:
    """矩阵对 `map` 多参开块、`default @invalid` 子行与占位符 `root` 的解析能力断言。

    `{query.token}`、`{easy_x_sub_user}` 这类占位符留在 token 里，不是块分隔符：开块只由
    行尾那个独立的 `{` 认定，`map` 的两个参数因此落在同一条 `tokens` 上。
    """

    def walk(items: tuple[_CaddyNode, ...]) -> Iterator[_CaddyNode]:
        for node in items:
            yield node
            yield from walk(node.children)

    sub = next(node for node in walk(nodes) if node.tokens == ("handle", "@easy_x_sub"))
    sub_route = next(child for child in sub.children if child.tokens == ("route",))
    map_node = next(child for child in sub_route.children if child.tokens[:1] == ("map",))
    assert map_node.tokens == ("map", "{query.token}", "{easy_x_sub_user}")
    rows = [child.tokens for child in map_node.children]
    assert rows[-1] == ("default", "@invalid")
    assert sorted(rows[:-1]) == sorted([(_TOKEN_ALICE, "alice"), (_TOKEN_BOB, "bob")])
    root_node = next(child for child in sub_route.children if child.tokens[:1] == ("root",))
    assert root_node.tokens == (
        "root",
        "*",
        f"{_caddy_paths().subscription_dir}/users/{{easy_x_sub_user}}",
    )


def test_parse_caddyfile_reports_unbalanced_braces_with_line_numbers() -> None:
    """解析器是花括号平衡检查的替代品：括号问题必须按行号报出来。"""
    assert _parse_caddyfile("# 只有注释\n\n") == ()
    for content, pattern in (
        ("handle {\n}\n}\n", "第 3 行"),
        ("https://a.test {\n\thandle {\n", "第 2 行"),
        ("handle { respond 404 }\n", "第 1 行"),
    ):
        with pytest.raises(ConfigError, match=pattern):
            _parse_caddyfile(content)


def test_parse_caddyfile_strips_inline_comments_but_keeps_quoted_hashes() -> None:
    """`#` 起一个 token 时是注释；引号内的 `#` 是正文，`header X "a#b"` 保持完整。"""
    nodes = _parse_caddyfile('header X "a#b" # 尾巴\nrespond 200 # respond 503\n')
    assert [node.text for node in nodes] == ['header X "a#b"', "respond 200"]


def test_validate_caddyfile_rejects_a_handle_inserted_before_the_guard() -> None:
    """P0-1：守卫行前插一个自造 `handle /subscribe { … file_server }` 就绕过源站头与 Token。

    改前：三处同名 handle 各一份、reverse_proxy 一份，所有计数断言都过 → 接受。
    改后：`handle` 闭集的多重集合多一项 → 拒绝。
    """
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    guard_line = next(
        index for index, line in enumerate(lines) if line.strip() == _origin_guard_text()
    )
    rogue = [
        "\t\thandle /subscribe {\n",
        "\t\t\troot * /var/lib/easy_x/subscriptions\n",
        "\t\t\trewrite * /base64.txt\n",
        "\t\t\tfile_server\n",
        "\t\t}\n",
    ]
    mutated = "".join([*lines[:guard_line], *rogue, *lines[guard_line:]])
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError, match="handle 块必须恰是本拓扑预期"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_responses_moved_into_a_dead_nested_handle() -> None:
    """P0-2：两条 respond 挪进订阅块内嵌套的 `handle @never`，永不执行。

    行号依旧在 `file_server` 之前，挨行比较顺序的旧断言完全看不出层级变深了。
    """
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    lines = content.splitlines(keepends=True)
    start, end = _handle_block_span(lines, "@easy_x_sub")
    method_at = next(
        index
        for index in range(start, end)
        if lines[index].strip() == "respond @easy_x_sub_bad_method 405"
    )
    denied_at = next(
        index
        for index in range(start, end)
        if lines[index].strip() == "respond @easy_x_sub_denied 403"
    )
    dead = [
        "\t\t\t\t\t@never path /__never__\n",
        "\t\t\t\t\thandle @never {\n",
        *lines[method_at : denied_at + 1],
        "\t\t\t\t\t}\n",
    ]
    mutated = "".join([*lines[:method_at], *dead, *lines[denied_at + 1 :]])
    assert mutated.count("respond @easy_x_sub_denied 403") == 1
    assert mutated.count("{") == mutated.count("}")
    with pytest.raises(ConfigError, match="直接子节点"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_a_rewritten_bad_method_matcher() -> None:
    """P0-3：`@easy_x_sub_bad_method` 改成 `path /__never__`，405 永不触发。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    mutated = content.replace(
        "@easy_x_sub_bad_method not method GET HEAD",
        "@easy_x_sub_bad_method path /__never__",
    )
    assert mutated != content
    assert "respond @easy_x_sub_bad_method 405" in mutated
    with pytest.raises(ConfigError, match="订阅方法 matcher"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_rejects_an_inline_comment_disguising_a_response() -> None:
    """P0-5：`respond 200 # respond 503` 能骗过 `"…" in content` 这类子串断言。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths(), subscription_ok=False)
    validate_caddyfile(content, state=state, subscription_ok=False)
    assert content.count("respond 503") == 1
    mutated = content.replace("respond 503", "respond 200 # respond 503")
    assert "respond 200 # respond 503" in mutated
    with pytest.raises(ConfigError, match="503"):
        validate_caddyfile(mutated, state=state, subscription_ok=False)


def test_validate_caddyfile_rejects_a_public_bind_with_extra_whitespace() -> None:
    """P0-6：`bind  0.0.0.0`（双空格）不是 `bind 0.0.0.0` 的子串，却是同一份公网监听。"""
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    bind = "\tbind 127.0.0.1\n"
    assert content.count(bind) == 2
    mutated = content.replace(bind, f"{bind}\tbind  0.0.0.0\n")
    assert "bind  0.0.0.0" in mutated and "bind 0.0.0.0" not in mutated
    with pytest.raises(ConfigError, match="回环绑定"):
        validate_caddyfile(mutated, state=state)


def test_validate_caddyfile_requires_ipv4_only_bind_for_cloudflare_mode() -> None:
    """模式 2 必须显式 bind 0.0.0.0，缺少或改成 IPv6 会绕过 IPV6=no 的 UFW 白名单。"""
    state = _state("cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    with pytest.raises(ConfigError, match="bind 0.0.0.0"):
        validate_caddyfile(content.replace("\tbind 0.0.0.0\n", ""), state=state)
    with pytest.raises(ConfigError, match="0.0.0.0"):
        validate_caddyfile(content.replace("bind 0.0.0.0", "bind ::"), state=state)


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
@pytest.mark.parametrize("blocked", [False, True])
def test_caddyfile_without_subscription_hides_every_subscription_route(
    protocol: str, blocked: bool
) -> None:
    state = _no_sub_state(protocol)
    spec = get_topology(protocol)
    content = render_caddyfile(state, _caddy_paths(), blocked=blocked)
    validate_caddyfile(content, state=state, blocked=blocked)

    assert "@easy_x_sub" not in content
    assert "/subscribe" not in content
    assert "Subscription-Userinfo" not in content
    if spec.edge_guard == "origin_secret":
        assert "X-Easy-X-Origin-Key" in content
        assert ("reverse_proxy" in content) is (not blocked)
    else:
        assert "reverse_proxy" not in content
    if spec.protocol == ProtocolId.CLOUDFLARE:
        assert "https://node.example.com:443 {" in content
        assert content.count("bind 0.0.0.0") == 1
        assert "bind 127.0.0.1" not in content
    elif spec.cdn_provider == "cloudflare":
        assert "https://node.example.com:9443 {" in content
        assert content.count("bind 127.0.0.1") == 2
    else:
        # 模式 1/3 不部署订阅时只剩一个站点，模式 1 连第二张证书也不再出现。
        assert content.count("bind 127.0.0.1") == 1
        assert "https://sub.example.com:9443 {" not in content
        assert "easy_x-cdn" not in content


def test_caddyfile_cloudfront_merges_both_domains() -> None:
    state = _state("reality-cloudfront")
    assert state.direct_domain != state.cf_origin_domain
    content = render_caddyfile(state, _caddy_paths())
    assert "https://direct.example.com:9443, https://origin.example.com:9443 {" in content


def test_caddyfile_requires_split_cert_for_split_le_topology() -> None:
    paths = CaddyPaths(
        admin_socket="/run/easy_x-caddy/admin.sock",
        subscription_dir="/var/lib/easy_x/subscriptions",
        camouflage_dir="/var/www/easy_x/camouflage",
        userinfo_file="/etc/easy_x/caddy/subscription-userinfo",
        direct_cert_file="/etc/letsencrypt/live/easy_x/fullchain.pem",
        direct_key_file="/etc/letsencrypt/live/easy_x/privkey.pem",
    )
    with pytest.raises(ConfigError):
        render_caddyfile(_state("reality-cloudflare"), paths)


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
def test_subscription_bundle_has_four_products(protocol: str) -> None:
    bundle = _bundle(protocol)
    assert set(bundle.files) == {
        "base64.txt",
        "base64-all.txt",
        "mihomo.yaml",
        "mihomo-all.yaml",
    }
    assert not [name for name in bundle.files if name.startswith("singbox")]
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert "# EASY_X_PROXY_NODE" not in mihomo
    assert "proxy-groups:" in mihomo


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
def test_user_subscription_bundles_isolate_each_users_uuid(protocol: str) -> None:
    """按户渲染：每份产物只带自己的 UUID，串进别人的 UUID 就是把别人的凭据发出去。

    `base64*.txt` 的明文藏在编码串里，所以原文与解码后两面都要扫。
    """
    state = _state(protocol)
    bundles = render_user_subscription_bundles(state, mihomo_template=_template("mihomo.yaml"))
    uuids = _user_vless_uuids()
    assert set(bundles) == set(uuids)
    for username, bundle in bundles.items():
        assert set(bundle.files) == {
            "base64.txt",
            "base64-all.txt",
            "mihomo.yaml",
            "mihomo-all.yaml",
        }
        own = uuids[username].encode()
        others = [other.encode() for name, other in uuids.items() if name != username]
        for name, content in bundle.files.items():
            surfaces = [content]
            if name.startswith("base64"):
                surfaces.append(base64.b64decode(content.strip()))
            assert any(own in surface for surface in surfaces), f"{name} 缺少本用户的 UUID"
            assert not any(other in surface for other in others for surface in surfaces), (
                f"{name} 泄露了其他用户的 UUID"
            )
    # 每个用户的产物等于「用他自己的 uuid= 单独渲染一次」那一份。
    for username, uid in uuids.items():
        single = render_subscription_bundle(
            state, mihomo_template=_template("mihomo.yaml"), uuid=uid
        )
        assert dict(bundles[username].files) == dict(single.files)


def test_subscription_base64_order_and_external_contract() -> None:
    bundle = _bundle("reality-cloudfront")
    raw = bundle.files["base64.txt"]
    assert raw.endswith(b"\n")
    assert b"\n" not in raw.rstrip(b"\n")
    decoded = base64.b64decode(raw).decode("utf-8")
    assert not decoded.endswith("\n")
    assert len(decoded.splitlines()) == 11
    uris = decoded.splitlines()
    assert "#direct-node" in uris[0]
    assert "#edge" in uris[1]
    assert "@edge.example.com:443?" in uris[1]
    assert [uri.split("#", 1)[1] for uri in uris[2:8]] == [
        "edge-Static",
        "edge-Assets",
        "edge-Edge",
        "edge-Docs",
        "edge-CLI",
        "edge-IP-Ranges",
    ]
    assert "@d1.awsstatic.com:443?" in uris[2]
    assert "#reality-ext" in uris[8]
    assert "packetEncoding=xudp" in uris[8]
    assert "&mlkem=0" not in uris[8]
    assert "type=xhttp" in uris[9]
    assert "extra=" in uris[9]
    assert "#legacy-ext" in uris[10]
    assert "&mlkem=0" in uris[10]
    assert "packetEncoding=xudp" not in uris[10]

    all_uris = base64.b64decode(bundle.files["base64-all.txt"]).decode("utf-8").splitlines()
    assert len(all_uris) == 12
    assert "#opt-reality-ext" in all_uris[11]
    # 真正下发给客户端的 Mihomo 产物也得带上 ML-KEM 开关，否则直连节点仍只跑经典握手。
    assert "      support-x25519mlkem768: true" in bundle.files["mihomo.yaml"].decode("utf-8")


def test_fixed_edge_node_names_do_not_repeat_a_provider_token() -> None:
    # 前缀常被写成「🇺🇸AWS」这类带厂商标记的名字：标签不应再叠一次 AWS/CF。
    state = replace(_state("reality-cloudfront"), cf_node_prefix="🇺🇸AWS")
    bundle = render_subscription_bundle(
        state, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
    )
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    groups = mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    auto_group = groups.split('- name: "🇺🇸AWS-自动选优"', 1)[1]
    members = [
        line.strip()[2:].strip('"')
        for line in auto_group.splitlines()
        if line.strip().startswith("- ")
    ]
    assert members == [
        "🇺🇸AWS-Static",
        "🇺🇸AWS-Assets",
        "🇺🇸AWS-Edge",
        "🇺🇸AWS-Docs",
        "🇺🇸AWS-CLI",
        "🇺🇸AWS-IP-Ranges",
    ]


def test_subscription_mihomo_external_nodes() -> None:
    bundle = _bundle("reality-cloudflare")
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    proxies_section, proxy_groups = mihomo.split("proxy-groups:", 1)
    assert "# EASY_X_PROXY_NODE" not in mihomo
    assert "# EASY_X_PROXY_NAME" not in mihomo
    assert "# EASY_X_PROXY_GROUP" not in mihomo
    assert '  - name: "direct-node"' in proxies_section
    assert '  - name: "edge"' not in proxies_section
    assert '        - "direct-node"' in proxy_groups
    assert '        - "edge-自动选优"' in proxy_groups
    assert '    - name: "edge-自动选优"' in proxy_groups
    assert "load-balance" not in proxy_groups
    assert "负载均衡" not in mihomo
    assert "备用-CDN-固定" not in mihomo
    assert "备用-CDN-均衡" not in mihomo
    assert "备用-CDN-AUTO" not in mihomo
    assert '        - "reality-ext"' in proxy_groups
    assert '  - name: "edge-Shopify"' in proxies_section
    assert '    server: "shops.myshopify.com"' in proxies_section
    # 模式 4 的 CDN 链路已升级为 XHTTP：Mihomo 必须下发 h2 + reuse-settings。
    assert "    network: xhttp" in proxies_section
    assert "      reuse-settings:" in proxies_section
    assert "v2ray-http-upgrade" not in proxies_section
    assert '  - name: "opt-reality-ext"' not in mihomo
    # 外部 xhttp 节点必须整块走 _xhttp_product 的 Mihomo 分支：断言落在它自己的块范围内，
    # 免得被 6 个固定边缘域节点的同名字段顶替。
    proxy_blocks = {
        block.split("\n", 1)[0].strip('"'): block
        for block in proxies_section.split("\n  - name: ")[1:]
    }
    assert "xhttp-ext" in proxy_blocks
    xhttp_block = proxy_blocks["xhttp-ext"]
    for line in (
        "    type: vless",
        "    network: xhttp",
        # VlessXhttpNode.udp 默认 True，udp 为真时才会追加 packet-encoding: xudp。
        "    udp: true",
        "    packet-encoding: xudp",
        "    xhttp-opts:",
        '      host: "x.example.com"',
        '      path: "/xhttp"',
        '      mode: "stream-up"',
        '      uplink-http-method: "POST"',
    ):
        assert line in xhttp_block
    all_mihomo = bundle.files["mihomo-all.yaml"].decode("utf-8")
    assert '  - name: "opt-reality-ext"' in all_mihomo
    decoded = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8")
    assert "@shops.myshopify.com:443?" in decoded
    assert "#edge-Shopify" in decoded


@pytest.mark.parametrize(
    ("protocol", "endpoints", "custom_base"),
    [
        ("cloudflare", CLOUDFLARE_FIXED_EDGE_ENDPOINTS, "CF"),
        ("reality-cloudfront", CLOUDFRONT_FIXED_EDGE_ENDPOINTS, "AWS"),
        ("reality-cloudflare", CLOUDFLARE_FIXED_EDGE_ENDPOINTS, "🇺🇸VMISS"),
    ],
    ids=["cloudflare", "reality-cloudfront", "reality-cloudflare"],
)
def test_subscription_cdn_modes_render_the_fixed_edge_pool(
    protocol: str,
    endpoints: tuple[tuple[str, str], ...],
    custom_base: str,
) -> None:
    # 直连节点有无由拓扑决定；每个 CDN 模式均保留一个隐藏自动选优组，组名继承 <CDN 名称>。
    spec = get_topology(protocol)
    has_direct = spec.direct_reality
    auto_group = "edge-自动选优"
    bundle = _bundle(protocol)
    fixed_names = [f"edge-{suffix}" for suffix, _domain in endpoints]
    first_name, first_domain = fixed_names[0], endpoints[0][1]
    uris = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8").splitlines()
    uri_names = [uri.split("#", 1)[1] for uri in uris]
    # Base64 是纯链接列表，只能平铺：可选直连 + 单 CDN 节点 + 6 个固定边缘域。
    prefix_names = (["direct-node"] if has_direct else []) + ["edge", *fixed_names]
    assert uri_names[: len(prefix_names)] == prefix_names
    cdn_index = 1 if has_direct else 0
    assert "@edge.example.com:443?" in uris[cdn_index]
    assert f"@{first_domain}:443?" in uris[cdn_index + 1]
    all_uri_names = [
        uri.split("#", 1)[1]
        for uri in base64.b64decode(bundle.files["base64-all.txt"]).decode("utf-8").splitlines()
    ]
    assert "opt-reality-ext" in all_uri_names

    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    proxies = mihomo.split("proxies:", 1)[1].split("\nproxy-groups:", 1)[0]
    proxy_blocks = [
        line.strip().removeprefix("- name: ").strip('"')
        for line in proxies.splitlines()
        if line.strip().startswith("- name:")
    ]
    # 单 CDN 节点只输出给 Base64，Mihomo 仅暴露 6 个固定边缘域并收进自动选优组。
    assert "edge" not in proxy_blocks
    assert first_name in proxy_blocks
    assert f'    server: "{first_domain}"' in proxies
    proxy_groups = mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    proxy_group = proxy_groups.split("- name: PROXY", 1)[1].split("\n    - name:", 1)[0]
    proxy_members = [
        line.strip()[2:].strip('"')
        for line in proxy_group.splitlines()
        if line.strip().startswith("- ")
    ]
    expected_proxy_members = [
        *(["direct-node"] if has_direct else []),
        auto_group,
        "reality-ext",
        "xhttp-ext",
        "legacy-ext",
    ]
    assert proxy_members == expected_proxy_members
    assert "type: load-balance" not in proxy_groups
    assert "strategy: round-robin" not in proxy_groups

    auto_block = proxy_groups.split(f'- name: "{auto_group}"', 1)[1].split("\n    - name:", 1)[0]
    assert "type: url-test" in auto_block
    assert "hidden: true" in auto_block
    assert "interval: 300" in auto_block
    assert "lazy: true" in auto_block
    assert "tolerance: 30" in auto_block
    auto_members = [
        line.strip()[2:].strip('"')
        for line in auto_block.splitlines()
        if line.strip().startswith("- ")
    ]
    assert auto_members == fixed_names

    # cdnGroupName 只提供 <CDN 名称> 基名，组名按标准后缀拼出来。
    custom_auto = f"{custom_base}-自动选优"
    base_state = _state(protocol)
    custom_state = replace(
        base_state,
        subscription_config=replace(base_state.subscription_config, cdn_group_name=custom_base),
    )
    custom_bundle = render_subscription_bundle(
        custom_state, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
    )
    custom_mihomo = custom_bundle.files["mihomo.yaml"].decode("utf-8")
    custom_groups = custom_mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    assert f'    - name: "{custom_auto}"' in custom_groups
    assert f'        - "{custom_auto}"' in custom_groups
    assert '    - name: "edge-自动选优"' not in custom_groups
    for name in ("mihomo.yaml", "mihomo-all.yaml"):
        text = custom_bundle.files[name].decode("utf-8")
        assert f'    - name: "{custom_auto}"' in text


def test_subscription_normalizes_a_type_suffixed_cdn_group_name() -> None:
    base_state = _state("reality-cloudflare")
    state = replace(
        base_state,
        subscription_config=replace(base_state.subscription_config, cdn_group_name="🇺🇸AWS-Auto"),
    )
    bundle = render_subscription_bundle(
        state, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
    )
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert '    - name: "🇺🇸AWS-自动选优"' in mihomo
    assert "🇺🇸AWS-Auto" not in mihomo


def test_subscription_mihomo_template_is_unified_low_memory() -> None:
    bundle = _bundle("reality-cloudfront")
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert "sniffer:" not in mihomo
    assert "unified-delay: true" in mihomo
    assert "tcp-concurrent: false" in mihomo
    assert "store-fake-ip: false" in mihomo
    assert "GEOIP,LAN" not in mihomo
    assert "RULE-SET,private-ip,DIRECT,no-resolve" in mihomo
    assert "RULE-SET,proxy-services,PROXY" in mihomo
    assert "RULE-SET,geosite-ai,PROXY" in mihomo
    ads_rule = "    - 'RULE-SET,ads-antiad,REJECT'"
    gvt2_rule = "    - 'DOMAIN-SUFFIX,gvt2.com,PROXY'"
    assert mihomo.index("    - 'RULE-SET,captive-portal,DIRECT'") < mihomo.index(ads_rule)
    assert mihomo.index(gvt2_rule) < mihomo.index(ads_rule)
    assert mihomo.index(
        "    - 'AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy-services)),REJECT'"
    ) < mihomo.index(gvt2_rule)
    for downstream in (
        "    - 'RULE-SET,proxy-services,PROXY'",
        "    - 'RULE-SET,geosite-ai,PROXY'",
        "    - 'RULE-SET,geosite-google,PROXY'",
        "    - 'RULE-SET,wechat-services,DIRECT'",
        "    - 'RULE-SET,direct-services,DIRECT'",
        "    - 'RULE-SET,geosite-cn,DIRECT'",
    ):
        assert mihomo.index(ads_rule) < mihomo.index(downstream)
    assert "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,geosite-google)),REJECT" in mihomo
    assert mihomo.index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT") < mihomo.index(
        "RULE-SET,telegram-fallback,PROXY,no-resolve"
    )
    assert "proxies:" in mihomo
    assert "rules:" in mihomo


def test_mihomo_template_prunes_direct_entries_shadowed_by_ads() -> None:
    text = _template("mihomo.yaml")
    assert (
        "    ads-antiad:\n        type: http\n        behavior: domain\n        format: mrs\n"
    ) in text
    for domain in (
        "id6.me",
        "httpdns.pro",
        "ctobsnssdk.com",
        "pangolin-sdk-toutiao.com",
        "volceapplog.com",
        "ugdtimg.com",
        "getui.com",
        "getui.net",
        "gepush.com",
        "igetui.com",
        "igexin.com",
        "jpush.cn",
        "jpush.io",
        "jiguang.cn",
        "mob.com",
        "umeng.com",
        "umengcloud.com",
        "easytomessage.com",
        "wxs.qq.com",
    ):
        assert f"          - '+.{domain}'" not in text
    assert "      - '+.id6.me'" not in text


def test_mihomo_template_domain_patterns_reject_partial_wildcards() -> None:
    """Mirror mihomo ValidAndSplitDomain: '*' must occupy an entire DNS label."""
    lines = _template("mihomo.yaml").splitlines()
    section = ""
    collecting = ""
    invalid: list[str] = []
    scanned = {"fake-ip-filter": 0, "payload": 0}
    for line in lines:
        if line and not line[0].isspace():
            section = line.rstrip(":")
            collecting = ""
            continue
        indent = len(line) - len(line.lstrip())
        if section == "dns" and line.strip() == "fake-ip-filter:":
            collecting = "fake-ip-filter"
            continue
        if section == "rule-providers":
            stripped = line.strip()
            if stripped == "behavior: domain":
                collecting = "payload"
                continue
            if stripped.startswith("behavior:") or re.match(r"^    [a-z0-9-]+:$", line):
                collecting = ""
                continue
        if collecting and indent <= 4:
            collecting = ""
        if not collecting:
            continue
        match = re.match(r"^\s*-\s+'([^']+)'\s*$", line)
        if not match:
            continue
        pattern = match.group(1)
        if pattern.startswith("rule-set:"):
            continue
        scanned[collecting] += 1
        for label in pattern.lstrip("+.").split("."):
            if "*" in label and label != "*":
                invalid.append(pattern)
                break
    # 两个采集区都必须真采到内容，否则缩进一变本护栏就静默空转。
    assert scanned["fake-ip-filter"] > 0
    assert scanned["payload"] > 0
    assert invalid == []


def test_mihomo_template_rule_set_references_are_wired() -> None:
    """DNS 侧（fake-ip-filter / nameserver-policy）与 rules 必须引用同一批已定义规则集。

    只接一头是静默偏流：解析按集合走了直连 DoH，流量却落到 MATCH,PROXY（或反之），
    客户端照常启动不报错，只有抓包才看得出。
    """
    text = _template("mihomo.yaml")
    providers = dict(
        re.findall(
            r"^    ([a-z0-9-]+):\n        type: (?:inline|http)\n        behavior: (\w+)$",
            text,
            re.M,
        )
    )
    fake_ip_block = re.search(r"^    fake-ip-filter:\n((?:      - .*\n)+)", text, re.M)
    policy_block = re.search(r"^    nameserver-policy:\n((?:      .*\n)+)", text, re.M)
    assert fake_ip_block is not None and policy_block is not None
    fake_ip = re.findall(r"rule-set:([a-z0-9-]+)", fake_ip_block.group(1))
    policy = [
        name
        for key in re.findall(r"^      '([^']+)':", policy_block.group(1), re.M)
        if key.startswith("rule-set:")
        for name in key.removeprefix("rule-set:").split(",")
    ]
    routed = set(re.findall(r"^    - 'RULE-SET,([a-z0-9-]+)", text, re.M))
    # 两个采集区都必须真采到内容，否则缩进一变本护栏就静默空转。
    assert fake_ip and policy and routed
    dns_side = set(fake_ip) | set(policy)
    assert routed <= providers.keys() and dns_side <= providers.keys()
    assert dns_side <= routed
    assert {providers[name] for name in dns_side} == {"domain"}


def test_subscription_rejects_broken_templates() -> None:
    template = _template("mihomo.yaml")
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"),
            mihomo_template=template.replace("# EASY_X_PROXY_GROUP", ""),
            uuid=_UUID_ALICE,
        )
    duplicated = template.replace(
        "# EASY_X_PROXY_GROUP", "# EASY_X_PROXY_GROUP\n# EASY_X_PROXY_GROUP"
    )
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"), mihomo_template=duplicated, uuid=_UUID_ALICE
        )


def test_subscription_rejects_secret_leaks() -> None:
    polluted = _template("mihomo.yaml") + f"\n# {_ORIGIN_SECRET}\n"
    with pytest.raises(ConfigError) as error:
        render_subscription_bundle(
            _state("reality-cloudfront"), mihomo_template=polluted, uuid=_UUID_ALICE
        )
    assert _ORIGIN_SECRET not in str(error.value)
    leaked_reality = _template("mihomo.yaml") + f"\n# {_REALITY_PRIVATE_KEY}\n"
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudflare"), mihomo_template=leaked_reality, uuid=_UUID_ALICE
        )


@pytest.mark.parametrize(
    ("archetype", "template_name"),
    [
        ("login", "camouflage-login.html"),
        ("status", "camouflage-status.html"),
        ("docs", "camouflage-docs.html"),
        ("studio", "camouflage-studio.html"),
    ],
)
def test_camouflage_sites_are_deterministic(
    archetype: CamouflageArchetype, template_name: str
) -> None:
    template = _template(template_name)
    first = render_camouflage_site(
        domain="direct.example.com",
        archetype=archetype,
        html_template=template,
        seed=7,
    )
    second = render_camouflage_site(
        domain="direct.example.com",
        archetype=archetype,
        html_template=template,
        seed=7,
    )
    assert dict(first.files) == dict(second.files)
    page = first.files["index.html"].decode("utf-8")
    assert not re.search(r"__[A-Z0-9_]+__", page)
    assert "direct.example.com" in page
    assert "assets/site.css" in first.files
    assert "favicon.svg" in first.files
    manifest = json.loads(first.managed_manifest_json)
    assert manifest["schema_version"] == 1
    assert manifest["archetype"] == archetype
    hashes = {entry["path"]: entry["sha256"] for entry in manifest["files"]}
    assert set(hashes) == set(first.files)
    for path, digest in hashes.items():
        assert len(digest) == 64
        assert first.files[path]
    if archetype == "login":
        assert {"assets/auth.js", "login/index.html"} <= set(first.files)
        assert first.files["login/index.html"] == first.files["index.html"]
    else:
        assert "assets/auth.js" not in first.files


def test_camouflage_variants_differ_by_seed() -> None:
    template = _template("camouflage-status.html")
    first = render_camouflage_site(
        domain="direct.example.com", archetype="status", html_template=template, seed=1
    )
    second = render_camouflage_site(
        domain="direct.example.com", archetype="status", html_template=template, seed=2
    )
    assert first.files["index.html"] != second.files["index.html"]
    assert first.files["assets/site.css"] != second.files["assets/site.css"]


def test_camouflage_rejects_residual_placeholders() -> None:
    with pytest.raises(ConfigError):
        render_camouflage_site(
            domain="direct.example.com",
            archetype="docs",
            html_template=_template("camouflage-docs.html") + "\n__UNKNOWN__\n",
            seed=1,
        )


def test_camouflage_h1_matches_the_seeded_title_without_placeholders() -> None:
    template = _template("camouflage-status.html")
    titles = set()
    for seed in (1, 2, 3):
        page = (
            render_camouflage_site(
                domain="direct.example.com", archetype="status", html_template=template, seed=seed
            )
            .files["index.html"]
            .decode("utf-8")
        )
        assert "__TITLE__" not in page
        heading = re.search(r"<h1>(.*?)</h1>", page)
        assert heading is not None
        titles.add(heading.group(1))
    assert titles <= {"All Systems Operational", "Service Health Overview"}
    assert len(titles) >= 1


def test_camouflage_escapes_the_domain_and_rejects_a_bad_one() -> None:
    template = _template("camouflage-status.html")
    bundle = render_camouflage_site(
        domain="direct.example.com", archetype="status", html_template=template, seed=1
    )
    assert b"direct.example.com" in bundle.files["index.html"]
    with pytest.raises(ValidationError):
        render_camouflage_site(
            domain="<script>alert(1)</script>", archetype="status", html_template=template, seed=1
        )


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
def test_local_mihomo_nodes_carry_the_full_shared_schema(protocol: str) -> None:
    state = _state(protocol)
    spec = get_topology(protocol)
    blocks: list[str] = []
    if spec.direct_reality:
        blocks.append(build_mihomo_xray_reality_yaml(state, uuid=_UUID_ALICE))
    if spec.cdn_provider != "none":
        blocks.append(build_mihomo_xray_cdn_yaml(state, uuid=_UUID_ALICE))
    assert blocks
    for block in blocks:
        assert f'    uuid: "{_UUID_ALICE}"' in block
        assert "    network: " in block
        assert "    skip-cert-verify: false" in block
        assert "    ip-version: ipv4" in block


def test_no_cdn_topology_has_no_cdn_products() -> None:
    state = _state("reality")
    with pytest.raises(ConfigError):
        build_xray_cdn_uri(state, uuid=_UUID_ALICE)
    with pytest.raises(ConfigError):
        build_mihomo_xray_cdn_yaml(state, uuid=_UUID_ALICE)
    bundle = _bundle("reality")
    decoded = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8").splitlines()
    assert [uri.split("#", 1)[1] for uri in decoded][:2] == ["direct-node", "reality-ext"]
    # 本机直连节点带 alice 的专属 UUID，外部聚合节点仍用各自的 node.uuid。
    assert decoded[0].startswith(f"vless://{_UUID_ALICE}@direct.example.com:443?")
    assert decoded[1].startswith(f"vless://{_UUID}@r.example.com:443?")
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert '  - name: "edge"' not in mihomo
    config = render_xray_server_config(state)
    inbounds = config["inbounds"]
    assert isinstance(inbounds, list)
    assert [inbound["tag"] for inbound in inbounds] == ["vless-reality-in"]


def test_subscription_rejects_a_secret_hidden_in_the_base64_product() -> None:
    state = _state("reality-cloudflare")
    secret = state.reality_private_key
    assert secret is not None
    polluted = replace(
        state,
        subscription_config=SubscriptionConfig(
            allowed_tokens=state.subscription_config.allowed_tokens,
            nodes=(
                VlessRealityNode(
                    name="leaky",
                    host="leak.example.com",
                    uuid=_UUID,
                    sni="leak.example.com",
                    pbk="A" * 43,
                    sid="ab",
                    fp=secret.reveal(),
                ),
            ),
        ),
    )
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            polluted, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
        )


def test_reality_cloudflare_xray_server_uris_subscription_and_caddy() -> None:
    kp = parse_xray_x25519_output(
        f"PrivateKey: {_SAMPLE_PRIVATE_KEY}\nPassword: {_SAMPLE_PUBLIC_KEY}\n"
    )
    assert kp.public_key == _SAMPLE_PUBLIC_KEY
    state = _state("reality-cloudflare")
    spec = get_topology(state.protocol)
    assert spec.mode_number == 4
    assert spec.proxy_core == "xray"
    assert spec.cdn_transport == "xhttp"
    server_cfg = render_xray_server_config(state)
    validate_xray_server_config(server_cfg, state=state, spec=spec)
    validate_xray_server_config(
        render_xray_server_config(state, blocked=True), state=state, spec=spec, blocked=True
    )
    assert "security=reality" in build_xray_reality_uri(state, uuid=_UUID_ALICE)
    cdn_uri = build_xray_cdn_uri(state, uuid=_UUID_ALICE)
    assert "type=xhttp" in cdn_uri and "alpn=h2" in cdn_uri
    assert "      support-x25519mlkem768: true" in build_mihomo_xray_reality_yaml(
        state, uuid=_UUID_ALICE
    )
    cdn_yaml = build_mihomo_xray_cdn_yaml(state, uuid=_UUID_ALICE)
    assert "    network: xhttp" in cdn_yaml and "      - h2" in cdn_yaml
    bundle = render_subscription_bundle(
        state, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
    )
    assert set(bundle.files) == {
        "base64.txt",
        "base64-all.txt",
        "mihomo.yaml",
        "mihomo-all.yaml",
    }
    caddy = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(caddy, state=state)
    assert "/singbox.json" not in caddy
    assert "/singbox-all.json" not in caddy
    assert "sing-box" not in caddy
    assert "h2c://127.0.0.1:10086" in caddy
    assert "flush_interval -1" in caddy
    assert "/mihomo.yaml" in caddy and "/base64.txt" in caddy


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("subscription_ok", [True, False])
def test_reality_cloudflare_caddyfile_matrix_and_without_subscription(
    blocked: bool, subscription_ok: bool
) -> None:
    state = _state("reality-cloudflare")
    content = render_caddyfile(
        state, _caddy_paths(), blocked=blocked, subscription_ok=subscription_ok
    )
    validate_caddyfile(content, state=state, blocked=blocked, subscription_ok=subscription_ok)
    assert ("reverse_proxy" in content) is (not blocked)
    assert ("h2c://" in content) is (not blocked)
    assert ("flush_interval -1" in content) is (not blocked)
    assert "/singbox.json" not in content
    if subscription_ok:
        assert "/mihomo.yaml" in content
        assert "/base64.txt" in content
    else:
        assert "/mihomo.yaml" not in content

    no_sub = _no_sub_state("reality-cloudflare")
    no_sub_caddy = render_caddyfile(no_sub, _caddy_paths(), blocked=blocked)
    validate_caddyfile(no_sub_caddy, state=no_sub, blocked=blocked)
    assert "@easy_x_sub" not in no_sub_caddy
    assert "/singbox.json" not in no_sub_caddy
    assert no_sub_caddy.count("bind 127.0.0.1") == 2


def test_validate_xray_server_config_rejects_tampering() -> None:
    spec = get_topology("reality-cloudflare")
    state = _state("reality-cloudflare")
    # 服务端上游必须钉死在海外单源：客户端用阿里 DoH，两端不得统一。
    pinned = render_xray_server_config(state)
    assert pinned["dns"] == {"servers": ["8.8.8.8"], "queryStrategy": "UseIPv4"}
    domestic_dns = render_xray_server_config(state)
    domestic_dns["dns"] = {"servers": ["223.5.5.5"], "queryStrategy": "UseIPv4"}
    with pytest.raises(ConfigError):
        validate_xray_server_config(domestic_dns, state=state, spec=spec)
    ipv6_dns = render_xray_server_config(state)
    ipv6_dns["dns"] = {"servers": ["8.8.8.8"], "queryStrategy": "UseIPv6"}
    with pytest.raises(ConfigError):
        validate_xray_server_config(ipv6_dns, state=state, spec=spec)

    no_ssrf = render_xray_server_config(state)
    routing = no_ssrf["routing"]
    assert isinstance(routing, dict)
    routing["rules"] = []
    with pytest.raises(ConfigError):
        validate_xray_server_config(no_ssrf, state=state, spec=spec)
    # 只留 IPv4 私网段时，IPv6 里内嵌 IPv4 的映射字面量会绕过黑洞规则。
    ipv4_only = render_xray_server_config(state)
    routing = ipv4_only["routing"]
    assert isinstance(routing, dict)
    routing["rules"] = [
        {"type": "field", "ip": list(PRIVATE_IPV4_CIDRS), "outboundTag": "easy_x-block"}
    ]
    with pytest.raises(ConfigError) as ipv6_missing:
        validate_xray_server_config(ipv4_only, state=state, spec=spec)
    assert "IPv6" in str(ipv6_missing.value)

    # Use* 系列解析失败会回落到系统解析器，把 SSRF 黑洞打开一个口子。
    weak_strategy = render_xray_server_config(state)
    outbounds = weak_strategy["outbounds"]
    assert isinstance(outbounds, list)
    outbounds[0]["streamSettings"]["sockopt"]["domainStrategy"] = "UseIPv4"
    with pytest.raises(ConfigError) as fallback:
        validate_xray_server_config(weak_strategy, state=state, spec=spec)
    assert "ForceIPv4" in str(fallback.value)

    flow_on_cdn = render_xray_server_config(state)
    cdn = _inbound(flow_on_cdn, "vless-cdn-in")
    cdn_clients = _mapping(cdn["settings"])["clients"]
    assert isinstance(cdn_clients, list)
    _mapping(cdn_clients[0])["flow"] = "xtls-rprx-vision"
    with pytest.raises(ConfigError):
        validate_xray_server_config(flow_on_cdn, state=state, spec=spec)

    wide_time_window = render_xray_server_config(state)
    reality = _inbound(wide_time_window, "vless-reality-in")
    _mapping(_mapping(reality["streamSettings"])["realitySettings"])["maxTimeDiff"] = 600000
    with pytest.raises(ConfigError):
        validate_xray_server_config(wide_time_window, state=state, spec=spec)

    # 多出 port 就把「所有私网目标」的黑洞收窄成 443，SSRF 防护漏一大半。
    narrowed_blackhole = render_xray_server_config(state)
    routing = narrowed_blackhole["routing"]
    assert isinstance(routing, dict)
    rules = routing["rules"]
    assert isinstance(rules, list)
    rules[0]["port"] = "443"
    with pytest.raises(ConfigError, match="outboundTag"):
        validate_xray_server_config(narrowed_blackhole, state=state, spec=spec)

    # IPIfNonMatch 下第一遍只匹配非 IP 条件：附一条 network=tcp 规则在域名解析之前就命中
    # 直连出口，私网黑洞根本没机会生效。
    extra_rule = render_xray_server_config(state)
    routing = extra_rule["routing"]
    assert isinstance(routing, dict)
    appended = routing["rules"]
    assert isinstance(appended, list)
    appended.append({"type": "field", "network": "tcp", "outboundTag": "easy_x-direct"})
    with pytest.raises(ConfigError, match="routing.rules 必须恰好一条"):
        validate_xray_server_config(extra_rule, state=state, spec=spec)


def test_validate_xray_server_config_rejects_outbound_and_routing_extras() -> None:
    """出站多一个字段、黑洞网段多一段就够绕开 SSRF 黑洞或改掉拨号目标。"""
    state = _state("reality-cloudflare")
    spec = get_topology("reality-cloudflare")
    pristine = render_xray_server_config(state)
    validate_xray_server_config(pristine, state=state, spec=spec)

    def mapping_list(value: object) -> list[dict[str, object]]:
        assert isinstance(value, list)
        return [_mapping(item) for item in value]

    def first_rule(config: dict[str, object]) -> dict[str, object]:
        return _mapping(mapping_list(_mapping(config["routing"])["rules"])[0])

    def redirecting_freedom(config: dict[str, object]) -> None:
        mapping_list(config["outbounds"])[0]["settings"] = {"redirect": "127.0.0.1:22"}

    def extra_freedom_outbound(config: dict[str, object]) -> None:
        outbounds = config["outbounds"]
        assert isinstance(outbounds, list)
        outbounds.append({"protocol": "freedom", "tag": "bypass"})

    def dialer_proxy(config: dict[str, object]) -> None:
        stream = _mapping(mapping_list(config["outbounds"])[0]["streamSettings"])
        _mapping(stream["sockopt"])["dialerProxy"] = "easy_x-block"

    def blackhole_with_settings(config: dict[str, object]) -> None:
        mapping_list(config["outbounds"])[1]["settings"] = {}

    def wide_blackhole(config: dict[str, object]) -> None:
        ip_list = first_rule(config)["ip"]
        assert isinstance(ip_list, list)
        ip_list.append("0.0.0.0/0")

    def duplicated_blackhole(config: dict[str, object]) -> None:
        ip_list = first_rule(config)["ip"]
        assert isinstance(ip_list, list)
        ip_list.append(PRIVATE_IPV4_CIDRS[0])

    def non_string_cidr(config: dict[str, object]) -> None:
        ip_list = first_rule(config)["ip"]
        assert isinstance(ip_list, list)
        ip_list[0] = 167772160

    def reality_settings_fallbacks(config: dict[str, object]) -> None:
        _mapping(_inbound(config, "vless-reality-in")["settings"])["fallbacks"] = []

    def reality_xver(config: dict[str, object]) -> None:
        stream = _mapping(_inbound(config, "vless-reality-in")["streamSettings"])
        _mapping(stream["realitySettings"])["xver"] = 2

    def reality_port_float(config: dict[str, object]) -> None:
        _inbound(config, "vless-reality-in")["port"] = 443.0

    def reality_max_time_diff_float(config: dict[str, object]) -> None:
        stream = _mapping(_inbound(config, "vless-reality-in")["streamSettings"])
        _mapping(stream["realitySettings"])["maxTimeDiff"] = 120000.0

    cases: list[tuple[str, Callable[[dict[str, object]], None], str]] = [
        ("settings.redirect", redirecting_freedom, "settings.redirect"),
        ("多一条出站", extra_freedom_outbound, "恰好两条"),
        ("sockopt.dialerProxy", dialer_proxy, "dialerProxy"),
        ("blackhole 挂 settings", blackhole_with_settings, "protocol=blackhole"),
        ("0.0.0.0/0", wide_blackhole, "0.0.0.0/0"),
        ("重复网段", duplicated_blackhole, "重复"),
        ("非字符串网段", non_string_cidr, "字符串网段"),
        ("settings.fallbacks", reality_settings_fallbacks, "只能有 clients/decryption"),
        ("realitySettings.xver", reality_xver, "realitySettings"),
        ("port=443.0", reality_port_float, "整型"),
        ("maxTimeDiff=120000.0", reality_max_time_diff_float, "maxTimeDiff"),
    ]
    for label, mutate, expected in cases:
        # 每例独立深拷，前一例的篡改不会渗到下一例。
        config = copy.deepcopy(pristine)
        mutate(config)
        # 443.0 与 443 在 Python 里 ==，所以「改动生效」用序列化结果判，不用 ==。
        assert json.dumps(config, sort_keys=True) != json.dumps(pristine, sort_keys=True), (
            f"篡改 {label} 未生效"
        )
        with pytest.raises(ConfigError, match=re.escape(expected)):
            validate_xray_server_config(config, state=state, spec=spec)
    assert pristine == render_xray_server_config(state)


def test_validate_xray_server_config_rejects_top_level_and_inbound_extras() -> None:
    """`reverse`/`api`/`sniffing` 都能改变流量走向：未封口的键集合就是一条后门。"""
    state = _state("reality-cloudflare")
    spec = get_topology("reality-cloudflare")
    pristine = render_xray_server_config(state)
    validate_xray_server_config(pristine, state=state, spec=spec)

    def top_level_reverse(config: dict[str, object]) -> None:
        config["reverse"] = {"bridges": []}

    def inbound_sniffing(config: dict[str, object]) -> None:
        _inbound(config, "vless-cdn-in")["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls"],
        }

    def foreign_client_email(config: dict[str, object]) -> None:
        # clients[].email 就是 `user>>><email>` 统计器的键：换成外部邮箱，计数器不再记到用户上。
        clients = _mapping(_inbound(config, "vless-reality-in")["settings"])["clients"]
        assert isinstance(clients, list)
        clients[0]["email"] = "ops@example.com"

    cases: list[tuple[str, Callable[[dict[str, object]], None], str]] = [
        ("顶层 reverse", top_level_reverse, "reverse"),
        ("入站 sniffing", inbound_sniffing, "sniffing"),
        ("clients[0].email 换成外部邮箱", foreign_client_email, "每用户客户端清单"),
    ]
    for label, mutate, expected in cases:
        config = copy.deepcopy(pristine)
        mutate(config)
        assert json.dumps(config, sort_keys=True) != json.dumps(pristine, sort_keys=True), (
            f"篡改 {label} 未生效"
        )
        with pytest.raises(ConfigError, match=re.escape(expected)):
            validate_xray_server_config(config, state=state, spec=spec)
    assert pristine == render_xray_server_config(state)


def test_validate_xray_server_config_rejects_stats_policy_api_and_client_tampering() -> None:
    """统计面三块与每用户 clients[] 都是闭集：错一个开关就少记一半流量或换来本机写权限。"""
    state = _state("reality-cloudflare")
    spec = get_topology(state.protocol)
    pristine = render_xray_server_config(state)
    validate_xray_server_config(pristine, state=state, spec=spec)

    def stats_not_empty(config: dict[str, object]) -> None:
        config["stats"] = {"enabled": True}

    def uplink_switch_off(config: dict[str, object]) -> None:
        levels = _mapping(_mapping(config["policy"])["levels"])
        _mapping(levels["0"])["statsUserUplink"] = False

    def policy_extra_block(config: dict[str, object]) -> None:
        _mapping(config["policy"])["system"] = {"statsInboundUplink": True}

    def policy_extra_level(config: dict[str, object]) -> None:
        levels = _mapping(_mapping(config["policy"])["levels"])
        levels["1"] = {"statsUserUplink": True, "statsUserDownlink": True}

    def api_listen_outside_loopback(config: dict[str, object]) -> None:
        _mapping(config["api"])["listen"] = "0.0.0.0:10085"

    def api_adds_handler_service(config: dict[str, object]) -> None:
        _mapping(config["api"])["services"] = ["StatsService", "HandlerService"]

    def reality_client_level(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-reality-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients[0]["level"] = 0

    def reality_duplicate_email(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-reality-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients[1]["email"] = "alice"

    def reality_duplicate_uuid(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-reality-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients[1]["id"] = _UUID_ALICE

    def reality_missing_user(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-reality-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients.pop()

    def cdn_missing_user(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-cdn-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients.pop()

    def cdn_client_level(config: dict[str, object]) -> None:
        settings = _mapping(_inbound(config, "vless-cdn-in")["settings"])
        clients = settings["clients"]
        assert isinstance(clients, list)
        clients[0]["level"] = 0

    cases: list[tuple[str, Callable[[dict[str, object]], None], str]] = [
        ("stats 非空", stats_not_empty, "stats 必须是空对象"),
        ("policy.levels.0 关掉上行计数", uplink_switch_off, "policy.levels.0"),
        ("policy 多一个顶层块", policy_extra_block, "policy 只能有 levels"),
        ("policy.levels 多一个档位", policy_extra_level, "policy.levels 只能有 level 0"),
        ("api.listen 挪出回环", api_listen_outside_loopback, "Xray api 必须逐字是"),
        ("api.services 加 HandlerService", api_adds_handler_service, "Xray api 必须逐字是"),
        ("Reality clients[0] 加 level", reality_client_level, "每用户客户端清单"),
        ("Reality clients 重复 email", reality_duplicate_email, "每用户客户端清单"),
        ("Reality clients 重复 UUID", reality_duplicate_uuid, "每用户客户端清单"),
        ("Reality clients 少一个用户", reality_missing_user, "每用户客户端清单"),
        ("CDN clients 少一个用户", cdn_missing_user, "每用户客户端清单"),
        ("CDN clients[0] 加 level", cdn_client_level, "每用户客户端清单"),
    ]
    for label, mutate, expected in cases:
        config = copy.deepcopy(pristine)
        mutate(config)
        assert json.dumps(config, sort_keys=True) != json.dumps(pristine, sort_keys=True), (
            f"篡改 {label} 未生效"
        )
        with pytest.raises(ConfigError, match=re.escape(expected)):
            validate_xray_server_config(config, state=state, spec=spec)
    assert pristine == render_xray_server_config(state)


def test_mihomo_rule_set_urls_point_at_the_subscription_host_mirror() -> None:
    for protocol in ("reality", "cloudflare", "reality-cloudfront", "reality-cloudflare"):
        state = _state(protocol)
        host = (
            state.cf_node_domain
            if get_topology(protocol).cdn_provider == "cloudflare"
            else state.subscription_domain
        )
        assert host is not None
        segment = ruleset_mirror_segment(state.owner_token.reveal())
        bundle = _bundle(protocol)
        for filename in ("mihomo.yaml", "mihomo-all.yaml"):
            text = bundle.files[filename].decode("utf-8")
            assert "https://testingcf.jsdelivr.net" not in text
            for ruleset in REMOTE_RULESETS:
                assert f"url: 'https://{host}/ruleset/{segment}/{ruleset.name}.mrs'" in text


def test_mihomo_template_has_inline_cn_fallback_and_no_resolve_geoip() -> None:
    text = _template("mihomo.yaml")
    assert "- 'RULE-SET,geoip-cn,DIRECT,no-resolve'" in text
    assert "- 'IP-CIDR,116.213.64.0/18,DIRECT,no-resolve'" in text
    assert "'testingcf.jsdelivr.net':" not in text
    geoip_block = text.split("    geosite-cn:\n", 1)[1].split("\n    geosite-ai:", 1)[0]
    assert "        payload:" not in geoip_block
    block = text.split("    direct-services:\n", 1)[1].split("\n    telegram-fallback:", 1)[0]
    for domain in (
        "123ths.com",
        "oceancloudapi.com",
        "wwstat.com",
        "touzime.com",
        "touzime.net",
        "hxkba.com",
        "bdurl.net",
        "ttwebview.com",
        "tongyindigitalqpay.com",
    ):
        assert f"          - '+.{domain}'" in block


def test_validate_caddyfile_rejects_a_wildcarded_ruleset_mirror_matcher() -> None:
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(content, state=state)
    matcher = next(line for line in content.splitlines() if "@easy_x_ruleset path " in line)
    mutated = content.replace(matcher, matcher.split(" path ")[0] + " path /*")
    assert mutated != content
    with pytest.raises(ConfigError, match="规则集镜像 matcher"):
        validate_caddyfile(mutated, state=state)


def test_ruleset_mirror_segment_is_derived_from_the_owner_token() -> None:
    assert ruleset_mirror_segment("owner-a") == ruleset_mirror_segment("owner-a")
    assert ruleset_mirror_segment("owner-a") != ruleset_mirror_segment("owner-b")
    state = _state("reality")
    changed = replace(
        state,
        subscription_config=replace(
            state.subscription_config,
            allowed_tokens={"carol": SecretStr("new-token-123456")},
        ),
    )
    segment = ruleset_mirror_segment(state.owner_token.reveal())
    for candidate in (state, changed):
        text = (
            render_subscription_bundle(
                candidate, mihomo_template=_template("mihomo.yaml"), uuid=_UUID_ALICE
            )
            .files["mihomo.yaml"]
            .decode("utf-8")
        )
        assert f"/ruleset/{segment}/geosite-cn.mrs" in text


def test_validate_caddyfile_requires_rule_set_strip_prefix_and_scoped_root() -> None:
    state = _state("reality-cloudflare")
    content = render_caddyfile(state, _caddy_paths())
    strip_line = next(line for line in content.splitlines() if "uri strip_prefix " in line)
    without_strip = content.replace(strip_line + "\n", "")
    with pytest.raises(ConfigError, match="uri strip_prefix"):
        validate_caddyfile(without_strip, state=state)
    widened_root = content.replace(
        "root * /var/lib/easy_x/subscriptions/ruleset",
        "root * /var/lib/easy_x/subscriptions",
    )
    assert widened_root != content
    with pytest.raises(ConfigError, match="规则集镜像 root"):
        validate_caddyfile(widened_root, state=state)
