"""End-to-end tests for the pure renderers (server configs, subscriptions, camouflage)."""

import ast
import base64
import ipaddress
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFRONT_FIXED_EDGE_ENDPOINTS,
    PRIVATE_IPV4_CIDRS,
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
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.renderers import (
    CaddyPaths,
    CamouflageArchetype,
    SubscriptionBundle,
    build_mihomo_singbox_cdn_yaml,
    build_mihomo_singbox_reality_yaml,
    build_singbox_cdn_uri,
    build_singbox_reality_uri,
    parse_singbox_reality_keypair_output,
    render_caddyfile,
    render_camouflage_site,
    render_singbox_server_config,
    render_subscription_bundle,
    validate_caddyfile,
    validate_singbox_client_config,
    validate_singbox_server_config,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE_DIR = _REPO_ROOT / "src" / "easy_x" / "templates"
_RENDERERS_DIR = _REPO_ROOT / "src" / "easy_x" / "renderers"

_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"
_OWNER_TOKEN = "owner-token-1234"
_TOKEN_ALICE = "token-alice-1"
_TOKEN_BOB = "zbiqp-wmzrt-6"
_ORIGIN_SECRET = "origin-secret-1234"
_REALITY_PRIVATE_KEY = "reality-private-key-1"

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


def _bundle(protocol: str) -> SubscriptionBundle:
    return render_subscription_bundle(
        _state(protocol),
        mihomo_template=_template("mihomo.yaml"),
        singbox_template=_template("singbox.json"),
    )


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
def test_singbox_server_config_modes(protocol: str, blocked: bool) -> None:
    spec = get_topology(protocol)
    config = render_singbox_server_config(_state(protocol), blocked=blocked)
    validate_singbox_server_config(config, spec=spec, blocked=blocked)
    assert config["log"] == {"level": "warning", "timestamp": True}
    dns = config["dns"]
    assert isinstance(dns, dict)
    assert dns == {
        "servers": [{"type": "udp", "tag": "easy_x-ipv4-primary", "server": "8.8.8.8"}],
        "strategy": "ipv4_only",
    }
    route = config["route"]
    assert isinstance(route, dict)
    rules = route["rules"]
    assert isinstance(rules, list)
    assert rules[0] == {"action": "resolve"}
    assert {"ip_is_private": True, "action": "reject"} in rules
    assert {"ip_cidr": list(PRIVATE_IPV4_CIDRS), "action": "reject"} in rules
    inbounds = config["inbounds"]
    assert isinstance(inbounds, list)
    by_tag = {inbound["tag"]: inbound for inbound in inbounds}
    reality = by_tag.get("vless-reality-in")
    cdn = by_tag.get("vless-cdn-in")
    assert (reality is not None) is spec.direct_reality
    assert (cdn is not None) is (spec.cdn_provider != "none" and not blocked)
    if reality is not None:
        assert reality["listen"] == "0.0.0.0"
        assert reality["listen_port"] == 443
        assert reality["users"][0]["flow"] == "xtls-rprx-vision"
        tls = reality["tls"]
        assert tls["server_name"] == "direct.example.com"
        reality_cfg = tls["reality"]
        assert reality_cfg["handshake"] == {"server": "127.0.0.1", "server_port": 9443}
        assert reality_cfg["private_key"] == _REALITY_PRIVATE_KEY
        assert reality_cfg["short_id"] == ["ab12cd34"]
        assert reality_cfg["max_time_difference"] == "2m"
    if cdn is not None:
        assert cdn["listen"] == "127.0.0.1"
        assert cdn["listen_port"] == 10086
        assert cdn["transport"] == {"type": spec.cdn_transport, "path": "/edge"}


def test_singbox_cdn_uris_and_mihomo_follow_transport() -> None:
    cloudfront = _state("reality-cloudfront")
    ws_uri = build_singbox_cdn_uri(cloudfront)
    assert "type=ws" in ws_uri
    assert "alpn=http%2F1.1" in ws_uri
    assert "@edge.example.com:443" in ws_uri
    assert "sni=sub.example.com" in ws_uri
    assert "host=sub.example.com" in ws_uri
    assert "path=%2Fedge" in ws_uri
    cloudfront_default = replace(
        cloudfront,
        subscription_config=SubscriptionConfig(
            allowed_tokens=cloudfront.subscription_config.allowed_tokens, nodes=()
        ),
    )
    assert "@sub.example.com:443" in build_singbox_cdn_uri(cloudfront_default)

    cloudflare = _state("reality-cloudflare")
    hu_uri = build_singbox_cdn_uri(cloudflare)
    assert "type=httpupgrade" in hu_uri
    assert "alpn=http%2F1.1" in hu_uri
    assert "sni=node.example.com" in hu_uri
    assert "host=node.example.com" in hu_uri

    assert "#direct-node" in build_singbox_reality_uri(cloudfront)

    ws_yaml = build_mihomo_singbox_cdn_yaml(cloudfront)
    assert "    network: ws" in ws_yaml
    assert "    ws-opts:" in ws_yaml
    assert "v2ray-http-upgrade: true" not in ws_yaml
    assert '    server: "edge.example.com"' in ws_yaml
    hu_yaml = build_mihomo_singbox_cdn_yaml(cloudflare)
    assert "    network: ws" in hu_yaml
    assert "    ws-opts:" in hu_yaml
    assert "      v2ray-http-upgrade: true" in hu_yaml
    assert "      - http/1.1" in hu_yaml
    assert "support-x25519mlkem768" not in build_mihomo_singbox_reality_yaml(cloudflare)


def test_parse_singbox_reality_keypair_output_and_errors() -> None:
    private = "P" * 43
    public = "Q" * 43
    keypair = parse_singbox_reality_keypair_output(
        f"PrivateKey: {private}\nPublicKey: {public}\n"
    )
    assert keypair.public_key == public
    assert keypair.private_key.reveal() == private
    assert str(keypair.private_key) == "***"
    with pytest.raises(ValidationError) as missing_public:
        parse_singbox_reality_keypair_output(f"PrivateKey: {'P' * 43}\nSeed: {'s' * 43}\n")
    assert "PrivateKey" in str(missing_public.value)
    with pytest.raises(ValidationError) as silent:
        parse_singbox_reality_keypair_output("")
    assert "无输出" in str(silent.value)


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("subscription_ok", [True, False])
def test_caddyfile_full_matrix(
    protocol: str, blocked: bool, subscription_ok: bool
) -> None:
    state = _state(protocol)
    spec = get_topology(protocol)
    content = render_caddyfile(
        state, _caddy_paths(), blocked=blocked, subscription_ok=subscription_ok
    )
    validate_caddyfile(
        content, state=state, blocked=blocked, subscription_ok=subscription_ok
    )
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
    if subscription_ok:
        # 客户端显示的订阅名取自下载名，不带 .yaml 后缀；产物文件名不受影响
        assert f'attachment; filename={state.sub_download_name}"' in content
        assert f"filename={state.sub_download_name}.yaml" not in content
    if spec.edge_guard == "origin_secret":
        assert "@easy_x_vless path /edge /edge/*" in content
        assert ("reverse_proxy 127.0.0.1:10086" in content) is (not blocked)
        assert "X-Easy-X-Origin-Key" in content
        assert "handle @easy_x_valid_origin" in content
        assert "h2c://" not in content
    else:
        assert "reverse_proxy" not in content
        assert "X-Easy-X-Origin-Key" not in content
        assert "handle @easy_x_valid_origin" not in content
    assert ("Subscription-Userinfo" in content) is spec.traffic_guard
    assert "/easy_x-health" not in content
    assert "bind 0.0.0.0" not in content
    if spec.protocol == ProtocolId.REALITY_CLOUDFRONT:
        assert ":8443" not in content
        assert "h2c://" not in content
        assert "abort" not in content
    if spec.protocol == ProtocolId.CLOUDFLARE:
        assert "https://node.example.com:443 {" in content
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


def test_caddyfile_validation_rejects_missing_guards() -> None:
    state = _state("reality-cloudfront")
    content = render_caddyfile(state, _caddy_paths())
    without_auth = content.replace("respond @easy_x_sub_denied 403", "respond 418")
    with pytest.raises(ConfigError):
        validate_caddyfile(without_auth, state=state)
    without_method = content.replace("respond @easy_x_sub_bad_method 405", "respond 418")
    with pytest.raises(ConfigError):
        validate_caddyfile(without_method, state=state)
    without_token = content.replace(f",'{_TOKEN_BOB}'", "")
    with pytest.raises(ConfigError):
        validate_caddyfile(without_token, state=state)


@pytest.mark.parametrize("protocol", _TOPOLOGIES)
def test_subscription_bundle_has_six_products(protocol: str) -> None:
    bundle = _bundle(protocol)
    assert set(bundle.files) == {
        "base64.txt",
        "base64-all.txt",
        "mihomo.yaml",
        "mihomo-all.yaml",
        "singbox.json",
        "singbox-all.json",
    }
    default_sb = json.loads(bundle.files["singbox.json"].decode("utf-8"))
    validate_singbox_client_config(default_sb)
    proxy_group = next(o for o in default_sb["outbounds"] if o["tag"] == "PROXY")
    if protocol == "reality-cloudfront":
        assert "edge-自动选优" in proxy_group["outbounds"]
        urltest = next(o for o in default_sb["outbounds"] if o["tag"] == "edge-自动选优")
        assert urltest["type"] == "urltest"
        assert urltest["outbounds"] == [
            "edge-Static",
            "edge-Assets",
            "edge-Edge",
            "edge-Docs",
            "edge-CLI",
            "edge-IP-Ranges",
        ]
        cdn_out = next(o for o in default_sb["outbounds"] if o["tag"] == "edge-Static")
        assert cdn_out["server"] == "d1.awsstatic.com"
        assert cdn_out["transport"] == {
            "type": "ws",
            "path": "/edge",
            "headers": {"Host": "sub.example.com"},
        }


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


def test_fixed_edge_node_names_do_not_repeat_a_provider_token() -> None:
    # 前缀常被写成「🇺🇸AWS」这类带厂商标记的名字：标签不应再叠一次 AWS/CF。
    state = replace(_state("reality-cloudfront"), cf_node_prefix="🇺🇸AWS")
    bundle = render_subscription_bundle(
        state,
        mihomo_template=_template("mihomo.yaml"),
        singbox_template=_template("singbox.json"),
    )
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    groups = mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    lb_group = groups.split('- name: "🇺🇸AWS-负载均衡"', 1)[1]
    members = [
        line.strip()[2:].strip('"')
        for line in lb_group.splitlines()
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
    assert '        - "edge-负载均衡"' in proxy_groups
    assert '        - "edge-自动选优"' in proxy_groups
    assert '    - name: "edge-负载均衡"' in proxy_groups
    assert '    - name: "edge-自动选优"' in proxy_groups
    assert "备用-CDN-固定" not in mihomo
    assert "备用-CDN-均衡" not in mihomo
    assert "备用-CDN-AUTO" not in mihomo
    assert '        - "reality-ext"' in proxy_groups
    assert '  - name: "edge-Shopify"' in proxies_section
    assert '    server: "shops.myshopify.com"' in proxies_section
    assert "      v2ray-http-upgrade: true" in proxies_section
    assert '  - name: "opt-reality-ext"' not in mihomo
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
    # 直连节点有无由拓扑决定；两个 CDN 组每个 CDN 模式都有，组名都继承 <CDN 名称>。
    spec = get_topology(protocol)
    has_direct = spec.direct_reality
    lb_group_name = "edge-负载均衡"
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
    # 单 CDN 节点在 Mihomo 里是均载组的组名，不再是一份可直连的 proxy 块。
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
        lb_group_name,
        auto_group,
        "reality-ext",
        "xhttp-ext",
        "legacy-ext",
    ]
    assert proxy_members == expected_proxy_members
    lb_group = proxy_groups.split(f'- name: "{lb_group_name}"', 1)[1].split("\n    - name:", 1)[0]
    assert "type: load-balance" in lb_group
    assert "strategy: round-robin" in lb_group
    assert "hidden: true" in lb_group
    # 隐藏组懒加载：只在被选中时探测，避免与可见的自动选优组重复打满请求额度。
    assert "lazy: true" in lb_group
    lb_members = [
        line.strip()[2:].strip('"')
        for line in lb_group.splitlines()
        if line.strip().startswith("- ")
    ]
    assert lb_members == fixed_names

    auto_block = proxy_groups.split(f'- name: "{auto_group}"', 1)[1].split(
        "\n    - name:", 1
    )[0]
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

    # cdnGroupName 只提供 <CDN 名称> 基名，两个组名都按标准后缀拼出来。
    custom_lb = f"{custom_base}-负载均衡"
    custom_auto = f"{custom_base}-自动选优"
    base_state = _state(protocol)
    custom_state = replace(
        base_state,
        subscription_config=replace(
            base_state.subscription_config, cdn_group_name=custom_base
        ),
    )
    custom_bundle = render_subscription_bundle(
        custom_state,
        mihomo_template=_template("mihomo.yaml"),
        singbox_template=_template("singbox.json"),
    )
    custom_mihomo = custom_bundle.files["mihomo.yaml"].decode("utf-8")
    custom_groups = custom_mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    assert f'    - name: "{custom_lb}"' in custom_groups
    assert f'    - name: "{custom_auto}"' in custom_groups
    assert f'        - "{custom_lb}"' in custom_groups
    assert f'        - "{custom_auto}"' in custom_groups
    assert '    - name: "edge-负载均衡"' not in custom_groups
    assert '    - name: "edge-自动选优"' not in custom_groups
    custom_sb = json.loads(custom_bundle.files["singbox.json"].decode("utf-8"))
    validate_singbox_client_config(custom_sb)
    custom_proxy = next(o for o in custom_sb["outbounds"] if o["tag"] == "PROXY")
    custom_urltest = next(o for o in custom_sb["outbounds"] if o["type"] == "urltest")
    # sing-box 侧只有一个 urltest 组，组名同样继承 <CDN 名称>-自动选优。
    assert custom_proxy["outbounds"] == [
        *(["direct-node"] if has_direct else []),
        custom_auto,
        "reality-ext",
    ]
    assert custom_urltest["tag"] == custom_auto
    assert custom_urltest["outbounds"] == fixed_names
    for name in ("mihomo.yaml", "mihomo-all.yaml"):
        text = custom_bundle.files[name].decode("utf-8")
        assert f'    - name: "{custom_lb}"' in text
        assert f'    - name: "{custom_auto}"' in text
    for name in ("singbox.json", "singbox-all.json"):
        doc = json.loads(custom_bundle.files[name].decode("utf-8"))
        assert [o.get("tag") for o in doc["outbounds"] if o.get("type") == "urltest"] == [
            custom_auto
        ]


def test_subscription_normalizes_a_type_suffixed_cdn_group_name() -> None:
    base_state = _state("reality-cloudflare")
    state = replace(
        base_state,
        subscription_config=replace(
            base_state.subscription_config, cdn_group_name="🇺🇸AWS-均载"
        ),
    )
    bundle = render_subscription_bundle(
        state,
        mihomo_template=_template("mihomo.yaml"),
        singbox_template=_template("singbox.json"),
    )
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert '    - name: "🇺🇸AWS-负载均衡"' in mihomo
    assert '    - name: "🇺🇸AWS-自动选优"' in mihomo
    assert "🇺🇸AWS-均载" not in mihomo
    singbox = json.loads(bundle.files["singbox.json"].decode("utf-8"))
    urltest = next(o for o in singbox["outbounds"] if o["type"] == "urltest")
    assert urltest["tag"] == "🇺🇸AWS-自动选优"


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
    assert "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,geosite-google)),REJECT" in mihomo
    assert mihomo.index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT") < mihomo.index(
        "RULE-SET,telegram-fallback,PROXY,no-resolve"
    )
    assert "proxies:" in mihomo
    assert "rules:" in mihomo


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


def test_subscription_rejects_broken_templates() -> None:
    template = _template("mihomo.yaml")
    sb_template = _template("singbox.json")
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"),
            mihomo_template=template.replace("# EASY_X_PROXY_GROUP", ""),
            singbox_template=sb_template,
        )
    duplicated = template.replace(
        "# EASY_X_PROXY_GROUP", "# EASY_X_PROXY_GROUP\n# EASY_X_PROXY_GROUP"
    )
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"),
            mihomo_template=duplicated,
            singbox_template=sb_template,
        )


def test_subscription_rejects_secret_leaks() -> None:
    sb_template = _template("singbox.json")
    polluted = _template("mihomo.yaml") + f"\n# {_ORIGIN_SECRET}\n"
    with pytest.raises(ConfigError) as error:
        render_subscription_bundle(
            _state("reality-cloudfront"),
            mihomo_template=polluted,
            singbox_template=sb_template,
        )
    assert _ORIGIN_SECRET not in str(error.value)
    leaked_reality = _template("mihomo.yaml") + f"\n# {_REALITY_PRIVATE_KEY}\n"
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudflare"),
            mihomo_template=leaked_reality,
            singbox_template=sb_template,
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


def _normalized(content: str) -> str:
    return " ".join(line.strip() for line in content.splitlines() if line.strip())


def test_caddyfile_subscription_dispatch_structure() -> None:
    state = _state("reality-cloudfront")
    content = render_caddyfile(state, _caddy_paths())
    normalized = _normalized(content)
    assert "handle @easy_x_sub_all { handle @easy_x_sub_all" not in normalized
    assert (
        "handle @easy_x_sub_all { rewrite * /mihomo-all.yaml } "
        "handle { rewrite * /mihomo.yaml }"
    ) in normalized
    assert (
        "handle @easy_x_sub_all { rewrite * /base64-all.txt } "
        "handle { rewrite * /base64.txt } file_server"
    ) in normalized
    assert "@easy_x_sub_base64_flag { handle @easy_x_sub_all" in normalized


def test_caddyfile_validation_rejects_broken_dispatch() -> None:
    state = _state("reality-cloudfront")
    content = render_caddyfile(state, _caddy_paths())
    without_mihomo_fallback = content.replace("rewrite * /mihomo.yaml", "respond 404")
    with pytest.raises(ConfigError):
        validate_caddyfile(without_mihomo_fallback, state=state)
    nested_all = content.replace(
        "rewrite * /base64-all.txt",
        "handle @easy_x_sub_all { rewrite * /base64-all.txt }",
    )
    with pytest.raises(ConfigError):
        validate_caddyfile(nested_all, state=state)
    swapped_camo = content.replace(
        "\t\t\thandle @easy_x_camo_bad_method {\n\t\t\t\trespond 405\n\t\t\t}\n"
        "\t\t\thandle {\n\t\t\t\trespond 404\n\t\t\t}",
        "\t\t\thandle {\n\t\t\t\trespond 404\n\t\t\t}\n"
        "\t\t\thandle @easy_x_camo_bad_method {\n\t\t\t\trespond 405\n\t\t\t}",
    )
    with pytest.raises(ConfigError, match="伪装站兜底 404"):
        validate_caddyfile(swapped_camo, state=state)


def test_camouflage_h1_matches_the_seeded_title_without_placeholders() -> None:
    template = _template("camouflage-status.html")
    titles = set()
    for seed in (1, 2, 3):
        page = render_camouflage_site(
            domain="direct.example.com", archetype="status", html_template=template, seed=seed
        ).files["index.html"].decode("utf-8")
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
        blocks.append(build_mihomo_singbox_reality_yaml(state))
    if spec.cdn_provider != "none":
        blocks.append(build_mihomo_singbox_cdn_yaml(state))
    assert blocks
    for block in blocks:
        assert "    network: " in block
        assert "    skip-cert-verify: false" in block
        assert "    ip-version: ipv4" in block


def test_no_cdn_topology_has_no_cdn_products() -> None:
    state = _state("reality")
    with pytest.raises(ConfigError):
        build_singbox_cdn_uri(state)
    with pytest.raises(ConfigError):
        build_mihomo_singbox_cdn_yaml(state)
    bundle = _bundle("reality")
    decoded = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8").splitlines()
    assert [uri.split("#", 1)[1] for uri in decoded][:2] == ["direct-node", "reality-ext"]
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert '  - name: "edge"' not in mihomo
    config = render_singbox_server_config(state)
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
            polluted,
            mihomo_template=_template("mihomo.yaml"),
            singbox_template=_template("singbox.json"),
        )


def test_reality_cloudflare_singbox_server_uris_subscription_and_caddy() -> None:
    kp = parse_singbox_reality_keypair_output(
        f"PrivateKey: {'a' * 43}\nPublicKey: {_PBK}\n"
    )
    assert kp.public_key == _PBK
    state = _state("reality-cloudflare")
    spec = get_topology(state.protocol)
    assert spec.mode_number == 4
    assert spec.proxy_core == "sing-box"
    assert spec.cdn_transport == "httpupgrade"
    server_cfg = render_singbox_server_config(state)
    validate_singbox_server_config(server_cfg, spec=spec)
    validate_singbox_server_config(
        render_singbox_server_config(state, blocked=True), spec=spec, blocked=True
    )
    assert "security=reality" in build_singbox_reality_uri(state)
    cdn_uri = build_singbox_cdn_uri(state)
    assert "type=httpupgrade" in cdn_uri and "alpn=http%2F1.1" in cdn_uri
    assert "support-x25519mlkem768" not in build_mihomo_singbox_reality_yaml(state)
    cdn_yaml = build_mihomo_singbox_cdn_yaml(state)
    assert "v2ray-http-upgrade: true" in cdn_yaml and "- http/1.1" in cdn_yaml
    mihomo_tpl = _template("mihomo.yaml")
    singbox_tpl = _template("singbox.json")
    bundle = render_subscription_bundle(
        state, mihomo_template=mihomo_tpl, singbox_template=singbox_tpl
    )
    assert set(bundle.files) == {
        "base64.txt",
        "base64-all.txt",
        "mihomo.yaml",
        "mihomo-all.yaml",
        "singbox.json",
        "singbox-all.json",
    }
    assert ("xhttp-ext", "xhttp 传输") in bundle.excluded_singbox_nodes
    assert ("legacy-ext", "客户端指纹不受支持") in bundle.excluded_singbox_nodes
    default_sb = json.loads(bundle.files["singbox.json"].decode("utf-8"))
    all_sb = json.loads(bundle.files["singbox-all.json"].decode("utf-8"))
    validate_singbox_client_config(default_sb)
    validate_singbox_client_config(all_sb)
    urltest = next(o for o in default_sb["outbounds"] if o["type"] == "urltest")
    assert (
        urltest["interval"] == "5m"
        and urltest["tolerance"] == 30
        and urltest["idle_timeout"] == "14m"
    )
    assert default_sb["route"]["default_domain_resolver"] == "dns-cn"
    assert all(s["tag"] != "dns-dnspod" for s in default_sb["dns"]["servers"])
    assert len(urltest["outbounds"]) == 6
    assert "opt-reality-ext" not in [o["tag"] for o in default_sb["outbounds"]]
    assert "opt-reality-ext" in [o["tag"] for o in all_sb["outbounds"]]
    fakeip_cidr = next(
        s["inet4_range"] for s in default_sb["dns"]["servers"] if s["type"] == "fakeip"
    )
    tun_cidrs = next(i["address"] for i in default_sb["inbounds"] if i["tag"] == "tun-in")
    fakeip_net = ipaddress.ip_network(fakeip_cidr, strict=False)
    for addr in tun_cidrs:
        assert not fakeip_net.overlaps(ipaddress.ip_network(addr, strict=False))
    mihomo_range = re.search(r"^\s*fake-ip-range:\s*([^\s#]+)", mihomo_tpl, re.M)
    assert mihomo_range is not None
    assert not fakeip_net.overlaps(ipaddress.ip_network(mihomo_range.group(1), strict=False))
    caddy = render_caddyfile(state, _caddy_paths())
    validate_caddyfile(caddy, state=state)
    assert "/singbox.json" in caddy and "/singbox-all.json" in caddy
    assert "startsWith('sfa (sing-box ')" in caddy
    assert "h2c://" not in caddy and "reverse_proxy 127.0.0.1:10086" in caddy


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("subscription_ok", [True, False])
def test_reality_cloudflare_caddyfile_matrix_and_without_subscription(
    blocked: bool, subscription_ok: bool
) -> None:
    state = _state("reality-cloudflare")
    content = render_caddyfile(
        state, _caddy_paths(), blocked=blocked, subscription_ok=subscription_ok
    )
    validate_caddyfile(
        content, state=state, blocked=blocked, subscription_ok=subscription_ok
    )
    assert ("reverse_proxy 127.0.0.1:10086" in content) is (not blocked)
    assert "h2c://" not in content
    if subscription_ok:
        assert "/singbox.json" in content
        assert "/singbox-all.json" in content
    else:
        assert "/singbox.json" not in content

    no_sub = _no_sub_state("reality-cloudflare")
    no_sub_caddy = render_caddyfile(no_sub, _caddy_paths(), blocked=blocked)
    validate_caddyfile(no_sub_caddy, state=no_sub, blocked=blocked)
    assert "@easy_x_sub" not in no_sub_caddy
    assert "/singbox.json" not in no_sub_caddy
    assert no_sub_caddy.count("bind 127.0.0.1") == 2


def test_singbox_server_validation_rejects_tampering() -> None:
    spec = get_topology("reality-cloudflare")
    state = _state("reality-cloudflare")
    # 服务端上游必须钉死在海外单源：客户端用阿里 DoH，两端不得统一。
    pinned = render_singbox_server_config(state)
    assert pinned["dns"] == {
        "servers": [{"type": "udp", "tag": "easy_x-ipv4-primary", "server": "8.8.8.8"}],
        "strategy": "ipv4_only",
    }
    pinned_route = pinned["route"]
    assert isinstance(pinned_route, dict)
    assert pinned_route["default_domain_resolver"] == "easy_x-ipv4-primary"
    bad_dns = render_singbox_server_config(state)
    bad_dns["dns"] = {"servers": [{"type": "udp", "server": "8.8.8.8"}], "strategy": "prefer_ipv4"}
    with pytest.raises(ConfigError):
        validate_singbox_server_config(bad_dns, spec=spec)
    bad_route = render_singbox_server_config(state)
    route = bad_route["route"]
    assert isinstance(route, dict)
    route["rules"] = [{"ip_is_private": True, "action": "reject"}]
    with pytest.raises(ConfigError):
        validate_singbox_server_config(bad_route, spec=spec)
    # 服务端上游不得换成国内 DoH：客户端用 223.5.5.5，服务端必须留在海外出口（ECS 就近调度）。
    domestic_dns = render_singbox_server_config(state)
    dns_section = domestic_dns["dns"]
    assert isinstance(dns_section, dict)
    upstream_servers = dns_section["servers"]
    assert isinstance(upstream_servers, list)
    upstream_servers[0]["type"] = "https"
    upstream_servers[0]["server"] = "223.5.5.5"
    with pytest.raises(ConfigError):
        validate_singbox_server_config(domestic_dns, spec=spec)
