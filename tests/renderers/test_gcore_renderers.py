"""Renderer tests for mode 4 (``reality-gcore``) plus the mode 1/2/3 byte baselines.

The baselines are sha256 digests captured from the renderers before mode 4 existed; a
digest mismatch means the gcore work changed a mode 1/2/3 product.
"""

import base64
import hashlib
import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import STATE_SCHEMA_VERSION
from easy_x.domain.models import (
    SecretStr,
    State,
    SubscriptionConfig,
    VlessRealityNode,
    VlessXhttpNode,
)
from easy_x.domain.topology import get_topology
from easy_x.renderers import (
    CaddyPaths,
    build_mihomo_xray_cdn_yaml,
    build_xray_cdn_uri,
    render_caddyfile,
    render_subscription_bundle,
    validate_caddyfile,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TEMPLATE_DIR = _REPO_ROOT / "src" / "easy_x" / "templates"

_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"
_OWNER_TOKEN = "owner-token-1234"
_TOKEN_ALICE = "token-alice-1"
_TOKEN_BOB = "zbiqp-wmzrt-6"
_ORIGIN_SECRET = "origin-secret-1234"
_REALITY_PRIVATE_KEY = "reality-private-key-1"
_ACCOUNT_CNAME = "cl-abc123.gcdn.co"

_EDGE_BASE = 0xCB007100
_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("edge-CT-1", str(ipaddress.IPv4Address(_EDGE_BASE + 11))),
    ("edge-CT-2", str(ipaddress.IPv4Address(_EDGE_BASE + 12))),
    ("edge-CU-1", str(ipaddress.IPv4Address(_EDGE_BASE + 21))),
    ("edge-CU-2", str(ipaddress.IPv4Address(_EDGE_BASE + 22))),
    ("edge-CM-1", str(ipaddress.IPv4Address(_EDGE_BASE + 31))),
    ("edge-CM-2", str(ipaddress.IPv4Address(_EDGE_BASE + 32))),
)
_CDN_NAMES = tuple(name for name, _server in _ENDPOINTS)
_EXTERNAL_NAMES = ("reality-ext", "xhttp-ext")

_BASELINES: Mapping[tuple[str, str], str] = {
    ("reality", "caddyfile"): (
        "c0df35864a641027f4704e46d7932593f026cb398e5532064d214e1819a77e32"
    ),
    ("reality", "base64.txt"): (
        "22ce5ef2be546bda7a6e96d6e19309d9bea12568d9b83a92dd687d0e195e83f8"
    ),
    ("reality", "base64-all.txt"): (
        "f4b8f15309b46711d42d74cfe3075af57126ec87886766699deffcdedbb74381"
    ),
    ("reality", "mihomo.yaml"): (
        "ddc51cf82c691676b7eec6ee3b95bcfadb010b9811d79dc43b28284d45a9cde3"
    ),
    ("reality", "mihomo-all.yaml"): (
        "65d26a76fc8051793d1fd94a10665860c8ad6e9afe6a676398d65b4e5c2c5dbe"
    ),
    ("reality-cloudfront", "caddyfile"): (
        "c6f2bb8de984b7e835a33bbac7d2035827e740295bb8ddb1a7749d42285e3f69"
    ),
    ("reality-cloudfront", "base64.txt"): (
        "e6fd74ec9ec627bb203a68168fe9281d3cdf1e01ba6fd2cbdf6c43911799f322"
    ),
    ("reality-cloudfront", "base64-all.txt"): (
        "e73594cf42d6cbf31972f5df41acef0b03c97ef132a1ce6f23f922e78fa9d061"
    ),
    ("reality-cloudfront", "mihomo.yaml"): (
        "bcc59d5b1d46f4d01ded4b95d022bdac39452afaa8215403c92255e8fa76b25f"
    ),
    ("reality-cloudfront", "mihomo-all.yaml"): (
        "d3cdcb86f68235bb8a328f815897db3821fb63130bba7a17cde1ce08d1fa018f"
    ),
    ("reality-cloudflare", "caddyfile"): (
        "077a4757c6b1b8e9ccb255bd25ddb49a62bbe78ad777d336f77c32708b9544c0"
    ),
    ("reality-cloudflare", "base64.txt"): (
        "461592fb9f80722fa5e017fa38395e5e237053e131b938ec12769eb00edb359b"
    ),
    ("reality-cloudflare", "base64-all.txt"): (
        "aaf6af72a3dda1f30592764990cbfcb120c273ab1daee7e49d7f7b4c9d1112e3"
    ),
    ("reality-cloudflare", "mihomo.yaml"): (
        "bed6e33cb545f45a7250ccdd9a0bdd8f345ad026a4541a7515bf020e0d1caa79"
    ),
    ("reality-cloudflare", "mihomo-all.yaml"): (
        "3557537a8c6e6994d728506370b4c14a6e4015fbe191966a0236c0a66261fffc"
    ),
}


def _template() -> str:
    return (_TEMPLATE_DIR / "mihomo.yaml").read_text(encoding="utf-8")


def _subscription(cdn_edge_address: str | None = "edge.example.com") -> SubscriptionConfig:
    # 模式 4 没有 CDN 优选地址提问，订阅里不带 cdnEdgeAddress。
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
            ),
            VlessXhttpNode(
                name="xhttp-ext",
                host="x.example.com",
                uuid=_UUID,
                sni="x.example.com",
                path="/xhttp",
            ),
            VlessRealityNode(
                name="opt-ext",
                host="o.example.com",
                uuid=_UUID,
                sni="o.example.com",
                pbk=_PBK,
                sid="ab12cd34",
                optional=True,
            ),
        ),
        cdn_edge_address=cdn_edge_address,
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
        "subscription_config": _subscription(
            None if spec.cdn_provider == "gcore" else "edge.example.com"
        ).to_json_dict(),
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
    if spec.cdn_provider == "gcore":
        payload.update(
            {
                "subscription_domain": "node.example.com",
                "cf_origin_domain": "origin.example.com",
                "gcore_origin_group_id": 42,
                "gcore_cdn_resource_id": 4242,
                "gcore_cdn_cname": _ACCOUNT_CNAME,
                "gcore_edge_cert_id": 9001,
                "cdn_traffic_protection_gb": 911,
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


def _gcore_caddy_paths() -> CaddyPaths:
    """Mode 4 signs one lineage, so the CDN cert paths stay empty like mode 2."""
    return CaddyPaths(
        admin_socket="/run/easy_x-caddy/admin.sock",
        subscription_dir="/var/lib/easy_x/subscriptions",
        camouflage_dir="/var/www/easy_x/camouflage",
        userinfo_file="/etc/easy_x/caddy/subscription-userinfo",
        direct_cert_file="/etc/letsencrypt/live/easy_x/fullchain.pem",
        direct_key_file="/etc/letsencrypt/live/easy_x/privkey.pem",
    )


def _artifacts(protocol: str) -> dict[str, bytes]:
    state = _state(protocol)
    files = {"caddyfile": render_caddyfile(state, _caddy_paths()).encode("utf-8")}
    files.update(render_subscription_bundle(state, mihomo_template=_template()).files)
    return files


def _bundle_text(
    state: State, endpoints: Sequence[tuple[str, str]] = ()
) -> dict[str, str]:
    bundle = render_subscription_bundle(
        state, mihomo_template=_template(), cdn_endpoints=endpoints
    )
    return {name: content.decode("utf-8") for name, content in bundle.files.items()}


def _group(name: str, group_type: str, members: Sequence[str]) -> str:
    """The exact Mihomo proxy-group block the renderer must emit."""
    lines = [f"    - name: {name}", f"      type: {group_type}"]
    if group_type == "url-test":
        lines += [
            "      url: 'https://www.gstatic.com/generate_204'",
            "      interval: 300",
            "      tolerance: 50",
            "      lazy: true",
        ]
    lines.append("      proxies:")
    lines += [f'        - "{member}"' for member in members]
    return "\n".join(lines)


@pytest.mark.parametrize(("protocol", "artifact"), sorted(_BASELINES))
def test_modes_one_to_three_stay_byte_identical(protocol: str, artifact: str) -> None:
    payload = _artifacts(protocol)[artifact]
    assert hashlib.sha256(payload).hexdigest() == _BASELINES[(protocol, artifact)]


@pytest.mark.parametrize("blocked", [False, True])
def test_gcore_caddyfile_renders_exactly_one_loopback_site(blocked: bool) -> None:
    state = _state("reality-gcore")
    content = render_caddyfile(state, _gcore_caddy_paths(), blocked=blocked)
    validate_caddyfile(content, state=state, blocked=blocked)
    assert content.count("bind 127.0.0.1") == 1
    assert "https://direct.example.com:9443, https://origin.example.com:9443 {" in content
    assert "handle @easy_x_valid_origin" in content
    assert "http.request.header.X-Easy-X-Origin-Key" in content
    assert (f"reverse_proxy 127.0.0.1:{10086}" in content) is (not blocked)
    assert "h2c://" not in content
    assert "Subscription-Userinfo" in content
    assert "@easy_x_sub path /subscribe /sub" in content
    assert "/etc/letsencrypt/live/easy_x/fullchain.pem" in content
    assert "easy_x-cdn" not in content


def test_gcore_caddyfile_merges_the_domains_when_the_origin_equals_the_direct_one() -> None:
    base = _state("reality-gcore")
    state = replace(base, cf_origin_domain=base.direct_domain)
    content = render_caddyfile(state, _gcore_caddy_paths())
    validate_caddyfile(content, state=state)
    assert "https://direct.example.com:9443 {" in content
    assert "origin.example.com" not in content
    assert content.count("bind 127.0.0.1") == 1


def test_gcore_caddyfile_without_subscription_keeps_the_guarded_site() -> None:
    state = replace(_state("reality-gcore"), deploy_subscription=False)
    content = render_caddyfile(state, _gcore_caddy_paths())
    validate_caddyfile(content, state=state)
    assert content.count("bind 127.0.0.1") == 1
    assert "@easy_x_sub" not in content
    assert "handle @easy_x_valid_origin" in content


def test_gcore_proxy_group_is_direct_then_cdn_auto_then_every_node() -> None:
    files = _bundle_text(_state("reality-gcore"), _ENDPOINTS)
    content = files["mihomo.yaml"]
    proxy = _group(
        "PROXY", "select", ("direct-node", "CDN-AUTO", *_CDN_NAMES, *_EXTERNAL_NAMES)
    )
    auto = _group("CDN-AUTO", "url-test", _CDN_NAMES)
    assert proxy in content
    assert auto in content
    assert content.index(proxy) < content.index(auto)
    assert "# EASY_X_PROXY_GROUP" not in content


def test_gcore_ws_nodes_pin_http11_and_drop_the_xhttp_mode_param() -> None:
    files = _bundle_text(_state("reality-gcore"), _ENDPOINTS)
    mihomo = files["mihomo.yaml"]
    assert mihomo.count("    alpn:\n      - http/1.1") == len(_ENDPOINTS)
    uris = base64.b64decode(files["base64.txt"]).decode("utf-8").splitlines()
    ws_uris = [u for u in uris if u.startswith("vless://") and "type=ws" in u]
    assert len(ws_uris) == len(_ENDPOINTS)
    assert all("alpn=http%2F1.1" in u for u in ws_uris)
    assert all("mode=auto" not in u for u in ws_uris)


def test_gcore_cold_start_keeps_cdn_auto_non_empty() -> None:
    files = _bundle_text(_state("reality-gcore"))
    content = files["mihomo.yaml"]
    assert _group(
        "PROXY", "select", ("direct-node", "CDN-AUTO", "edge", *_EXTERNAL_NAMES)
    ) in content
    assert _group("CDN-AUTO", "url-test", ("edge",)) in content
    decoded = base64.b64decode(files["base64.txt"]).decode("utf-8").splitlines()
    assert len(decoded) == 4
    assert decoded[1].endswith("#edge")


def test_gcore_nodes_keep_the_public_sni_and_host_behind_the_optimised_ip() -> None:
    files = _bundle_text(_state("reality-gcore"), _ENDPOINTS)
    decoded = base64.b64decode(files["base64.txt"]).decode("utf-8").splitlines()
    assert len(decoded) == 9
    for (name, server), uri in zip(_ENDPOINTS, decoded[1:7], strict=True):
        assert f"@{server}:443?" in uri
        assert "sni=node.example.com" in uri
        assert "host=node.example.com" in uri
        assert "type=ws" in uri
        assert uri.endswith(f"#{name}")
    for _name, server in _ENDPOINTS:
        assert f'server: "{server}"' in files["mihomo.yaml"]
    assert base64.b64decode(files["base64-all.txt"]).decode("utf-8").splitlines()[-1].endswith(
        "#opt-ext"
    )


def test_gcore_bundle_never_leaks_server_side_secrets() -> None:
    files = _bundle_text(_state("reality-gcore"), _ENDPOINTS)
    for name, content in files.items():
        scanned = content
        if name.startswith("base64"):
            scanned = base64.b64decode(content).decode("utf-8")
        assert _ORIGIN_SECRET not in scanned
        assert _REALITY_PRIVATE_KEY not in scanned


def test_gcore_cdn_overrides_only_the_connection_target() -> None:
    state = _state("reality-gcore")
    server = _ENDPOINTS[0][1]
    uri = build_xray_cdn_uri(state, server_override=server, name_override="edge-CT-1")
    assert f"@{server}:443?" in uri
    assert "sni=node.example.com" in uri
    assert "host=node.example.com" in uri
    assert uri.endswith("#edge-CT-1")

    block = build_mihomo_xray_cdn_yaml(state, server_override=server, name_override="edge-CT-1")
    assert f'server: "{server}"' in block
    assert 'servername: "node.example.com"' in block
    assert '        Host: "node.example.com"' in block
    assert '  - name: "edge-CT-1"' in block

    default_block = build_mihomo_xray_cdn_yaml(state)
    assert '  - name: "edge"' in default_block
    assert 'server: "node.example.com"' in default_block
