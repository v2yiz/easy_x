"""Contract tests for the Phase 1 domain models, validators, topology helpers and paths."""

from easy_x.domain.constants import STATE_SCHEMA_VERSION

_UUID_REALITY = "0f0e0d0c-0b0a-4909-8807-060504030201"

_UUID_XHTTP = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"

# alice 的专属 UUID：与旧共享 `_UUID_REALITY` 逐字不同，便于断言按户映射没串到共享 UUID。
_UUID_ALICE = "3f6c3b82-be4d-4c9c-8a5f-7d8e9f0a1b23"

_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"

_OWNER_TOKEN = "owner-token-1234"

_TOKEN_ALICE = "token-alice-1"

_ORIGIN_SECRET = "origin-secret-1234"

_REALITY_PRIVATE_KEY = "reality-private-key-1"

_SECRET_PLAINTEXTS = (
    _OWNER_TOKEN,
    _TOKEN_ALICE,
    _ORIGIN_SECRET,
    _REALITY_PRIVATE_KEY,
)

_PROTOCOLS = [
    "reality",
    "cloudflare",
    "reality-cloudfront",
    "reality-cloudflare",
]

"""Contract tests for the Phase 1 domain models, validators, topology helpers and paths."""


def _subscription_payload() -> dict[str, object]:
    reality_node: dict[str, object] = {
        "type": "vless",
        "name": "reality-node",
        "host": "reality.example.com",
        "port": 443,
        "security": "reality",
        "network": "tcp",
        "uuid": _UUID_REALITY,
        "sni": "sni.example.com",
        "pbk": _PBK,
        "sid": "ab12cd34",
        "fp": "chrome",
        "supportX25519Mlkem768": True,
        "udp": True,
        "optional": False,
    }
    xhttp_node: dict[str, object] = {
        "type": "vless",
        "name": "xhttp-node",
        "host": "xhttp.example.com",
        "port": 443,
        "security": "tls",
        "network": "xhttp",
        "uuid": _UUID_XHTTP,
        "sni": "sni-x.example.com",
        "path": "/xhttp",
        "mode": "stream-up",
        "fp": "chrome",
        "xhttpUplinkHttpMethod": "POST",
        "xhttpNoGrpcHeader": False,
        "udp": True,
        "optional": False,
    }
    return {
        "allowedTokens": {"alice": _TOKEN_ALICE},
        "cdnEdgeAddress": "edge.example.com",
        "nodes": [reality_node, xhttp_node],
    }


def _subscription_with_node(index: int) -> tuple[dict[str, object], dict[str, object]]:
    config = _subscription_payload()
    nodes = config["nodes"]
    assert isinstance(nodes, list)
    node = nodes[index]
    assert isinstance(node, dict)
    return config, node


def _reality_fields() -> dict[str, object]:
    return {
        "direct_domain": "direct.example.com",
        "direct_node_name": "direct-node",
        "reality_private_key": _REALITY_PRIVATE_KEY,
        "reality_public_key": "pubkey-material-1",
        "reality_short_id": "ab12cd34",
    }


def _cloudfront_fields() -> dict[str, object]:
    return {
        "subscription_domain": "sub.example.com",
        "cf_origin_domain": "origin.example.com",
        "aws_cloudfront_distribution_id": "E1ABCDEF234567",
        "aws_cloudfront_domain": "d111111abcdef8.cloudfront.net",
        "aws_acm_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/abc-123",
        "cdn_traffic_protection_gb": 985,
    }


def _base_payload() -> dict[str, object]:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "protocol": "reality-cloudflare",
        "tcp_acceleration": "bbr",
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cloudflare_zone_id": "023e105f4ecef8ad9ca31a8372d0c353",
        "sub_download_name": "main",
        "owner_token": _OWNER_TOKEN,
        "subscription_config": _subscription_payload(),
        "mihomo_template_snapshot": "mihomo-template-v1",
        "scheduled_reboot_enabled": False,
        "scheduled_reboot_hour": None,
        "cf_node_domain": "node.example.com",
        "cf_node_prefix": "edge",
        "vless_uuid": _UUID_REALITY,
        "user_vless_uuids": {"alice": _UUID_ALICE},
        "vless_path": "/edge",
        "deploy_subscription": True,
    }


def _topology_payload(protocol: str) -> dict[str, object]:
    payload = _base_payload()
    payload["protocol"] = protocol
    if protocol == "reality":
        payload.pop("cf_node_domain")
        payload.pop("cf_node_prefix")
        payload.update(_reality_fields())
        payload["subscription_domain"] = "sub.example.com"
    elif protocol == "cloudflare":
        payload["origin_header_secret"] = _ORIGIN_SECRET
        payload["cloudflare_transform_ruleset_id"] = "ruleset-transform-1"
        payload["cloudflare_transform_rule_id"] = "rule-transform-1"
    elif protocol == "reality-cloudfront":
        payload.update(_cloudfront_fields())
        payload.update(_reality_fields())
        payload["origin_header_secret"] = _ORIGIN_SECRET
    elif protocol == "reality-cloudflare":
        payload.update(_reality_fields())
        payload["origin_header_secret"] = _ORIGIN_SECRET
        payload["cloudflare_transform_ruleset_id"] = "ruleset-transform-1"
        payload["cloudflare_transform_rule_id"] = "rule-transform-1"
    else:
        raise AssertionError(f"unexpected protocol in test data: {protocol}")
    return payload


def _v2_payload(protocol: str = "reality-cloudflare") -> dict[str, object]:
    """升级前的 v2 文档：缺 `user_vless_uuids`，按 pending 迁移态加载。"""
    payload = _topology_payload(protocol)
    payload["schema_version"] = 2
    payload.pop("user_vless_uuids")
    return payload


def _identity_payload() -> dict[str, object]:
    return {
        "protocol": "reality-cloudflare",
        "cf_zone": "example.com",
        "cf_node_domain": "node.example.com",
        "vless_uuid": _UUID_REALITY,
        "vless_path": "/edge",
        "direct_domain": "direct.example.com",
        "reality_public_key": "pubkey-material-1",
        "reality_short_id": "ab12cd34",
    }


def _progress_payload() -> dict[str, object]:
    return {
        "schema_version": 1,
        "protocol": "reality-cloudflare",
        "stage": "install-core",
        "completed_local_steps": ["ssh", "ufw"],
        "retained_cloud_inventory": ["dns:node.example.com"],
    }
