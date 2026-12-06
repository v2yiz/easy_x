"""End-to-end tests for the pure renderers (server configs, subscriptions, camouflage)."""

import ast
import base64
import ipaddress
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import PRIVATE_IPV4_CIDRS, STATE_SCHEMA_VERSION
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
    build_mihomo_xray_cdn_yaml,
    build_mihomo_xray_reality_yaml,
    build_singbox_cdn_uri,
    build_singbox_reality_uri,
    build_xray_cdn_uri,
    build_xray_reality_uri,
    parse_singbox_reality_keypair_output,
    parse_xray_x25519_output,
    render_caddyfile,
    render_camouflage_site,
    render_singbox_server_config,
    render_subscription_bundle,
    render_xray_server_config,
    validate_caddyfile,
    validate_singbox_client_config,
    validate_singbox_server_config,
    validate_xray_server_config,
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

_TOPOLOGIES = ("reality", "reality-cloudfront", "reality-cloudflare")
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
def test_xray_server_config_modes(protocol: str, blocked: bool) -> None:
    spec = get_topology(protocol)
    config = render_xray_server_config(_state(protocol), blocked=blocked)
    validate_xray_server_config(config, spec=spec, blocked=blocked)
    assert config["log"] == {"loglevel": "warning"}
    dns = config["dns"]
    assert isinstance(dns, dict)
    assert dns == {"servers": ["8.8.8.8"], "queryStrategy": "UseIPv4"}
    routing = config["routing"]
    assert isinstance(routing, dict)
    assert routing["domainStrategy"] == "IPIfNonMatch"
    rules = routing["rules"]
    assert isinstance(rules, list)
    block_rule = rules[0]
    assert isinstance(block_rule, dict)
    assert block_rule["outboundTag"] == "block"
    cidrs = block_rule["ip"]
    assert isinstance(cidrs, list)
    assert tuple(cidrs[:-1]) == PRIVATE_IPV4_CIDRS
    assert cidrs[-1] == "::/0"
    outbounds = config["outbounds"]
    assert isinstance(outbounds, list)
    assert {outbound["tag"]: outbound["protocol"] for outbound in outbounds} == {
        "direct": "freedom",
        "block": "blackhole",
    }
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
        stream = reality["streamSettings"]
        assert stream["network"] == "raw"
        assert stream["security"] == "reality"
        reality_settings = stream["realitySettings"]
        assert reality_settings["target"] == "127.0.0.1:9443"
        assert reality_settings["xver"] == 0
        assert reality_settings["serverNames"] == ["direct.example.com"]
        assert reality_settings["privateKey"] == _REALITY_PRIVATE_KEY
        assert reality_settings["shortIds"] == ["ab12cd34"]
        assert reality_settings["maxTimeDiff"] == 120000
        assert reality["settings"]["clients"][0]["flow"] == "xtls-rprx-vision"
    if cdn is not None:
        assert cdn["listen"] == "127.0.0.1"
        assert cdn["port"] == 10086
        stream = cdn["streamSettings"]
        assert stream["network"] == spec.cdn_transport
        if spec.cdn_transport == "ws":
            assert stream["wsSettings"] == {"path": "/edge"}
        else:
            settings = stream["xhttpSettings"]
            assert settings["mode"] == "auto"
            assert settings["path"] == "/edge"
            assert settings["host"] == "node.example.com"
            assert settings["extra"] == {
                "xPaddingBytes": "100-1000",
                "scStreamUpServerSecs": "20-80",
            }


def test_xray_server_validation_rejects_tampering() -> None:
    spec = get_topology("reality-cloudflare")
    config = render_xray_server_config(_state("reality-cloudflare"))
    config["dns"] = {"servers": ["1.1.1.1"], "queryStrategy": "UseIP"}
    with pytest.raises(ConfigError):
        validate_xray_server_config(config, spec=spec)
    relaxed = render_xray_server_config(_state("reality-cloudflare"))
    routing = relaxed["routing"]
    assert isinstance(routing, dict)
    routing["rules"] = [
        {"type": "field", "outboundTag": "block", "ip": list(PRIVATE_IPV4_CIDRS)}
    ]
    with pytest.raises(ConfigError):
        validate_xray_server_config(relaxed, spec=spec)
    open_cdn = render_xray_server_config(_state("reality-cloudflare"))
    inbounds = open_cdn["inbounds"]
    assert isinstance(inbounds, list)
    inbounds[1]["listen"] = "0.0.0.0"
    with pytest.raises(ConfigError):
        validate_xray_server_config(open_cdn, spec=spec)


def test_xray_cdn_uris_follow_transport() -> None:
    cloudfront = _state("reality-cloudfront")
    ws_uri = build_xray_cdn_uri(cloudfront)
    assert "type=ws" in ws_uri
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
    assert "@sub.example.com:443" in build_xray_cdn_uri(cloudfront_default)

    assert "extra=" not in ws_uri

    cloudflare = _state("reality-cloudflare")
    xhttp_uri = build_xray_cdn_uri(cloudflare)
    assert "type=xhttp" in xhttp_uri
    assert "mode=auto" not in xhttp_uri
    assert "mode=stream-up" in xhttp_uri
    assert "alpn=h2" in xhttp_uri
    assert "extra=" not in xhttp_uri

    assert "#direct-node" in build_xray_reality_uri(cloudfront)

    ws_yaml = build_mihomo_xray_cdn_yaml(cloudfront)
    assert "    network: ws" in ws_yaml
    assert "    ws-opts:" in ws_yaml
    assert "reuse-settings:" not in ws_yaml
    assert '      mode: "stream-up"' not in ws_yaml
    xhttp_yaml = build_mihomo_xray_cdn_yaml(cloudflare)
    assert "    network: xhttp" in xhttp_yaml
    assert "    xhttp-opts:" in xhttp_yaml
    assert "      - h2" in xhttp_yaml
    assert '      mode: "stream-up"' in xhttp_yaml
    assert "reuse-settings:" not in xhttp_yaml
    assert "max-connections:" not in xhttp_yaml
    assert "      support-x25519mlkem768: true" in build_mihomo_xray_reality_yaml(cloudflare)


def test_parse_xray_x25519_output() -> None:
    private = "P" * 43
    public = "Q" * 43
    keypair = parse_xray_x25519_output(
        f"PrivateKey: {private}\nPassword: {public}\nHash32: {'h' * 8}\n"
    )
    assert keypair.public_key == public
    assert keypair.private_key.reveal() == private
    assert str(keypair.private_key) == "***"
    labelled = parse_xray_x25519_output(
        f"PrivateKey: {private}\nPassword (PublicKey): {public}\nHash32: {'h' * 8}\n"
    )
    assert labelled.private_key.reveal() == private
    assert labelled.public_key == public
    legacy = parse_xray_x25519_output(
        f"Private key: {private}\nPublic key: {public}\n"
    )
    assert legacy.private_key.reveal() == private
    assert legacy.public_key == public


@pytest.mark.parametrize(
    "output",
    [
        f"PrivateKey: {'A' * 43}\n",
        f"Password: {'B' * 43}\n",
        f"PrivateKey: short\nPassword: {'B' * 43}\n",
        "PrivateKey: \nPassword: \n",
    ],
)
def test_parse_xray_x25519_rejects_incomplete_output(output: str) -> None:
    with pytest.raises(ValidationError):
        parse_xray_x25519_output(output)


def test_parse_xray_x25519_reports_observed_labels() -> None:
    with pytest.raises(ValidationError) as missing_public:
        parse_xray_x25519_output(f"PrivateKey: {'P' * 43}\nSeed: {'s' * 43}\n")
    assert "PrivateKey" in str(missing_public.value)
    assert "Seed" in str(missing_public.value)
    with pytest.raises(ValidationError) as silent:
        parse_xray_x25519_output("")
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
    assert "!({query.token} in [" in content
    if subscription_ok:
        # 客户端显示的订阅名取自下载名，不带 .yaml 后缀；产物文件名不受影响
        assert f'attachment; filename={state.sub_download_name}"' in content
        assert f"filename={state.sub_download_name}.yaml" not in content
    if spec.edge_guard == "origin_secret":
        upstream = (
            "h2c://127.0.0.1:10086" if spec.cdn_transport == "xhttp" else "127.0.0.1:10086"
        )
        assert "@easy_x_vless path /edge /edge/*" in content
        assert (f"reverse_proxy {upstream}" in content) is (not blocked)
        assert "X-Easy-X-Origin-Key" in content
        assert "handle @easy_x_valid_origin" in content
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
    if spec.cdn_provider == "cloudflare":
        assert "https://node.example.com:9443 {" in content
        assert content.count("bind 127.0.0.1") == 2
    else:
        # 模式 1/2 不部署订阅时只剩一个站点，模式 1 连第二张证书也不再出现。
        assert content.count("bind 127.0.0.1") == 1
        assert "https://sub.example.com:9443 {" not in content
        assert "easy_x-cdn" not in content


def test_caddyfile_mode1_merges_both_domains() -> None:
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
def test_subscription_bundle_has_four_products(protocol: str) -> None:
    bundle = _bundle(protocol)
    assert set(bundle.files) == {
        "base64.txt",
        "base64-all.txt",
        "mihomo.yaml",
        "mihomo-all.yaml",
    }


def test_subscription_base64_order_and_external_contract() -> None:
    bundle = _bundle("reality-cloudfront")
    raw = bundle.files["base64.txt"]
    assert raw.endswith(b"\n")
    assert b"\n" not in raw.rstrip(b"\n")
    decoded = base64.b64decode(raw).decode("utf-8")
    assert not decoded.endswith("\n")
    assert len(decoded.splitlines()) == 5
    uris = decoded.splitlines()
    assert "#direct-node" in uris[0]
    assert "#edge" in uris[1]
    assert "#reality-ext" in uris[2]
    assert "packetEncoding=xudp" in uris[2]
    assert "&mlkem=0" not in uris[2]
    assert "type=xhttp" in uris[3]
    assert "extra=" in uris[3]
    assert "#legacy-ext" in uris[4]
    assert "&mlkem=0" in uris[4]
    assert "packetEncoding=xudp" not in uris[4]

    all_uris = base64.b64decode(bundle.files["base64-all.txt"]).decode("utf-8").splitlines()
    assert len(all_uris) == 6
    assert "#opt-reality-ext" in all_uris[5]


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
    assert '        - "edge"' in proxy_groups
    assert '    - name: "edge"' in proxy_groups
    assert "备用-CDN-固定" not in mihomo
    assert "备用-CDN-均衡" not in mihomo
    assert "备用-CDN-AUTO" not in mihomo
    assert '        - "reality-ext"' in proxy_groups
    assert '  - name: "edge-Shopify"' in proxies_section
    assert '    server: "shops.myshopify.com"' in proxies_section
    assert "      support-x25519mlkem768: true" in proxies_section
    assert "    network: xhttp" in proxies_section
    assert '  - name: "opt-reality-ext"' not in mihomo
    all_mihomo = bundle.files["mihomo-all.yaml"].decode("utf-8")
    assert '  - name: "opt-reality-ext"' in all_mihomo
    decoded = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8")
    assert "@shops.myshopify.com:443?" in decoded
    assert "#edge-Shopify" in decoded


def test_subscription_mode3_flattens_the_fixed_edge_pool_for_base64() -> None:
    bundle = render_subscription_bundle(
        _state("reality-cloudflare"), mihomo_template=_template("mihomo.yaml")
    )
    uris = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8").splitlines()
    uri_names = [uri.split("#", 1)[1] for uri in uris]
    # Base64 是纯链接列表，只能平铺：直连 + 单 CDN 节点 + 6 个固定大厂域。
    assert uri_names[:8] == [
        "direct-node",
        "edge",
        "edge-Shopify",
        "edge-Notion",
        "edge-Visa-SG",
        "edge-Canva",
        "edge-DigitalOcean",
        "edge-TimeIS",
    ]
    assert "@edge.example.com:443?" in uris[1]
    assert "@shops.myshopify.com:443?" in uris[2]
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
    assert "edge-Shopify" in proxy_blocks
    proxy_groups = mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    proxy_group = proxy_groups.split("- name: PROXY", 1)[1].split("\n    - name:", 1)[0]
    proxy_members = [
        line.strip()[2:].strip('"')
        for line in proxy_group.splitlines()
        if line.strip().startswith("- ")
    ]
    assert proxy_members == [
        "direct-node",
        "edge",
        "reality-ext",
        "xhttp-ext",
        "legacy-ext",
    ]
    lb_group = proxy_groups.split('- name: "edge"', 1)[1].split("\n    - name:", 1)[0]
    assert "type: load-balance" in lb_group
    assert "strategy: round-robin" in lb_group
    assert "hidden: true" in lb_group
    lb_members = [
        line.strip()[2:].strip('"')
        for line in lb_group.splitlines()
        if line.strip().startswith("- ")
    ]
    assert lb_members == [
        "edge-Shopify",
        "edge-Notion",
        "edge-Visa-SG",
        "edge-Canva",
        "edge-DigitalOcean",
        "edge-TimeIS",
    ]

    # 自定义 cdnGroupName（含 emoji 与中文）覆盖默认 cf_node_prefix。
    base_state = _state("reality-cloudflare")
    custom_state = replace(
        base_state,
        subscription_config=replace(
            base_state.subscription_config, cdn_group_name="🇺🇸VMISS-均载"
        ),
    )
    custom_mihomo = render_subscription_bundle(
        custom_state,
        mihomo_template=_template("mihomo.yaml"),
    ).files["mihomo.yaml"].decode("utf-8")
    custom_groups = custom_mihomo.split("proxy-groups:", 1)[1].split("\nrule-providers:", 1)[0]
    assert '    - name: "🇺🇸VMISS-均载"' in custom_groups
    assert '        - "🇺🇸VMISS-均载"' in custom_groups
    assert '    - name: "edge"' not in custom_groups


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
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"),
            mihomo_template=template.replace("# EASY_X_PROXY_GROUP", ""),
        )
    duplicated = template.replace(
        "# EASY_X_PROXY_GROUP", "# EASY_X_PROXY_GROUP\n# EASY_X_PROXY_GROUP"
    )
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudfront"), mihomo_template=duplicated
        )


def test_subscription_rejects_secret_leaks() -> None:
    polluted = _template("mihomo.yaml") + f"\n# {_ORIGIN_SECRET}\n"
    with pytest.raises(ConfigError) as error:
        render_subscription_bundle(_state("reality-cloudfront"), mihomo_template=polluted)
    assert _ORIGIN_SECRET not in str(error.value)
    leaked_reality = _template("mihomo.yaml") + f"\n# {_REALITY_PRIVATE_KEY}\n"
    with pytest.raises(ConfigError):
        render_subscription_bundle(
            _state("reality-cloudflare"),
            mihomo_template=leaked_reality,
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
    assert "@easy_x_sub_ios" not in normalized
    assert "mihomo-ios" not in normalized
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
    legacy_ios = content.replace(
        "@easy_x_sub_all expression {query.node}.lowerAscii() == 'all'",
        "@easy_x_sub_all expression {query.node}.lowerAscii() == 'all'\n"
        "\t\thandle @easy_x_sub_ios {\n"
        "\t\t\trewrite * /mihomo-ios.yaml\n"
        "\t\t}",
        1,
    )
    with pytest.raises(ConfigError):
        validate_caddyfile(legacy_ios, state=state)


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
    blocks = [build_mihomo_xray_reality_yaml(state)]
    if spec.cdn_provider != "none":
        blocks.append(build_mihomo_xray_cdn_yaml(state))
    for block in blocks:
        assert "    network: " in block
        assert "    skip-cert-verify: false" in block
        assert "    ip-version: ipv4" in block


def test_no_cdn_topology_has_no_cdn_products() -> None:
    state = _state("reality")
    with pytest.raises(ConfigError):
        build_xray_cdn_uri(state)
    with pytest.raises(ConfigError):
        build_mihomo_xray_cdn_yaml(state)
    bundle = _bundle("reality")
    decoded = base64.b64decode(bundle.files["base64.txt"]).decode("utf-8").splitlines()
    assert [uri.split("#", 1)[1] for uri in decoded][:2] == ["direct-node", "reality-ext"]
    mihomo = bundle.files["mihomo.yaml"].decode("utf-8")
    assert '  - name: "edge"' not in mihomo
    config = render_xray_server_config(state)
    inbounds = config["inbounds"]
    assert isinstance(inbounds, list)
    assert [inbound["tag"] for inbound in inbounds] == ["vless-reality-in"]


def test_xray_server_config_requires_direct_as_the_first_outbound() -> None:
    spec = get_topology("reality-cloudflare")
    config = render_xray_server_config(_state("reality-cloudflare"))
    outbounds = config["outbounds"]
    assert isinstance(outbounds, list)
    outbounds.reverse()
    with pytest.raises(ConfigError):
        validate_xray_server_config(config, spec=spec)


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
        render_subscription_bundle(polluted, mihomo_template=_template("mihomo.yaml"))


def test_mode4_singbox_server_uris_subscription_and_caddy() -> None:
    kp = parse_singbox_reality_keypair_output(
        f"PrivateKey: {'a' * 43}\nPublicKey: {_PBK}\n"
    )
    assert kp.public_key == _PBK
    state = _state("reality-cloudflare-singbox")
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
        urltest["interval"] == "3m"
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
def test_mode4_caddyfile_matrix_and_without_subscription(
    blocked: bool, subscription_ok: bool
) -> None:
    state = _state("reality-cloudflare-singbox")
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

    no_sub = _no_sub_state("reality-cloudflare-singbox")
    no_sub_caddy = render_caddyfile(no_sub, _caddy_paths(), blocked=blocked)
    validate_caddyfile(no_sub_caddy, state=no_sub, blocked=blocked)
    assert "@easy_x_sub" not in no_sub_caddy
    assert "/singbox.json" not in no_sub_caddy
    assert no_sub_caddy.count("bind 127.0.0.1") == 2


def test_singbox_server_validation_rejects_tampering() -> None:
    spec = get_topology("reality-cloudflare-singbox")
    state = _state("reality-cloudflare-singbox")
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
