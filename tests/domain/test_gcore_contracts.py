"""Contract tests for the mode-4 (``reality-gcore``) domain layer."""

from pathlib import Path

import pytest

from easy_x.domain.errors import StateError, ValidationError
from easy_x.domain.models import InstallIdentity, SecretStr, State
from easy_x.domain.topology import (
    ProtocolId,
    get_topology,
    required_listen_ports,
    required_state_fields,
)
from easy_x.domain.validators import validate_gcore_token, validate_globalping_token
from easy_x.paths import PathLayout
from tests.domain.support import _topology_payload

_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"
_OWNER_TOKEN = "owner-token-1234"
_ORIGIN_SECRET = "origin-secret-1234"
_REALITY_PRIVATE_KEY = "reality-private-key-1"
_ACCOUNT_CNAME = "cl-abc123.gcdn.co"
_GCORE_FIELDS = (
    "gcore_origin_group_id",
    "gcore_cdn_resource_id",
    "gcore_cdn_cname",
    "gcore_edge_cert_id",
)
_OTHER_MODES = ("reality", "reality-cloudfront", "reality-cloudflare")


def _gcore_payload() -> dict[str, object]:
    return {
        "schema_version": 2,
        "protocol": "reality-gcore",
        "tcp_acceleration": "bbr",
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cloudflare_zone_id": "023e105f4ecef8ad9ca31a8372d0c353",
        "sub_download_name": "main",
        "owner_token": _OWNER_TOKEN,
        "subscription_config": {
            "allowedTokens": {"alice": "token-alice-1"},
            "nodes": [],
        },
        "mihomo_template_snapshot": "mihomo-template-v1",
        "scheduled_reboot_enabled": False,
        "scheduled_reboot_hour": None,
        "cf_node_domain": "node.example.com",
        "cf_node_prefix": "edge",
        "vless_uuid": _UUID,
        "vless_path": "/edge",
        "deploy_subscription": True,
        "direct_domain": "direct.example.com",
        "direct_node_name": "direct-node",
        "reality_private_key": _REALITY_PRIVATE_KEY,
        "reality_public_key": _PBK,
        "reality_short_id": "ab12cd34",
        "subscription_domain": "node.example.com",
        "cf_origin_domain": "origin.example.com",
        "origin_header_secret": _ORIGIN_SECRET,
        "gcore_origin_group_id": 42,
        "gcore_cdn_resource_id": 4242,
        "gcore_cdn_cname": _ACCOUNT_CNAME,
        "gcore_edge_cert_id": 9001,
        "cdn_traffic_protection_gb": 911,
    }


def test_gcore_topology_matches_the_capability_matrix() -> None:
    spec = get_topology("reality-gcore")
    assert spec.protocol is ProtocolId.REALITY_GCORE
    assert spec.mode_number == 4
    assert spec.proxy_core == "xray"
    assert spec.cdn_provider == "gcore"
    assert spec.direct_reality is True
    assert spec.cdn_transport == "ws"
    assert spec.edge_guard == "origin_secret"
    assert spec.cf_rule_kind == "none"
    assert spec.cert_topology == "single_le"
    assert spec.traffic_guard is True
    assert spec.probe_log is True


def test_gcore_listen_ports_keep_the_public_and_loopback_listeners() -> None:
    assert required_listen_ports(ProtocolId.REALITY_GCORE) == (443, 9443, 10086)


def test_gcore_required_state_fields_follow_its_capabilities() -> None:
    required = required_state_fields(ProtocolId.REALITY_GCORE)
    assert set(_GCORE_FIELDS) <= required
    assert {
        "subscription_domain",
        "cf_origin_domain",
        "origin_header_secret",
        "cf_node_domain",
        "cf_node_prefix",
        "direct_domain",
        "direct_node_name",
        "cdn_traffic_protection_gb",
    } <= required
    assert {
        "aws_cloudfront_distribution_id",
        "aws_cloudfront_domain",
        "aws_acm_certificate_arn",
        "cloudflare_transform_ruleset_id",
        "cloudflare_transform_rule_id",
    }.isdisjoint(required)


def test_gcore_state_round_trips_every_new_field() -> None:
    payload = _gcore_payload()
    state = State.from_json_dict(payload)
    assert state.gcore_origin_group_id == 42
    assert state.gcore_cdn_resource_id == 4242
    assert state.gcore_cdn_cname == _ACCOUNT_CNAME
    assert state.gcore_edge_cert_id == 9001
    assert state.to_json_dict(include_secrets=True) == payload
    assert State.from_json_dict(state.to_json_dict(include_secrets=True)) == state


def test_gcore_masked_view_hides_secrets_and_keeps_resource_ids() -> None:
    masked = State.from_json_dict(_gcore_payload()).to_json_dict(include_secrets=False)
    assert masked["origin_header_secret"] == "***"
    assert masked["reality_private_key"] == "***"
    assert masked["owner_token"] == "***"
    assert masked["vless_uuid"] == "***"
    assert masked["vless_path"] == "***"
    assert masked["gcore_cdn_cname"] == _ACCOUNT_CNAME
    assert masked["gcore_cdn_resource_id"] == 4242
    assert masked["gcore_edge_cert_id"] == 9001


@pytest.mark.parametrize("name", ["edge电信1", "edge联通2", "edge移动1"])
def test_gcore_state_rejects_an_external_node_named_like_a_preferred_node(name: str) -> None:
    payload = _gcore_payload()
    payload["subscription_config"] = {
        "allowedTokens": {"alice": "token-alice-1"},
        "nodes": [
            {
                "type": "vless",
                "name": name,
                "host": "extra.example.com",
                "port": 443,
                "security": "reality",
                "network": "tcp",
                "uuid": _UUID,
                "sni": "www.example.org",
                "pbk": _PBK,
                "sid": "ab12cd34",
            }
        ],
    }

    # 手改 state.json 也要报错：优选节点由缓存动态渲染，加载期不拦就会渲染出重名 proxy。
    with pytest.raises(StateError) as excinfo:
        State.from_json_dict(payload)

    assert "nodes[0]" in str(excinfo.value)


@pytest.mark.parametrize("field", _GCORE_FIELDS)
def test_gcore_state_requires_every_gcore_field(field: str) -> None:
    payload = _gcore_payload()
    payload.pop(field)
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_gcore_state_requires_the_origin_domain() -> None:
    payload = _gcore_payload()
    payload.pop("cf_origin_domain")
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("field", ("subscription_domain", "cf_node_domain"))
def test_gcore_state_rejects_an_account_cname_that_points_back_at_the_user(field: str) -> None:
    payload = _gcore_payload()
    payload["gcore_cdn_cname"] = payload[field]
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_gcore_state_rejects_an_account_cname_that_is_not_a_domain() -> None:
    payload = _gcore_payload()
    payload["gcore_cdn_cname"] = "cl-abc123"
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize(
    "field", ("gcore_origin_group_id", "gcore_cdn_resource_id", "gcore_edge_cert_id")
)
@pytest.mark.parametrize("bad", (0, -1, True))
def test_gcore_state_rejects_a_non_positive_resource_id(field: str, bad: int) -> None:
    payload = _gcore_payload()
    payload[field] = bad
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("field", _GCORE_FIELDS)
@pytest.mark.parametrize("protocol", _OTHER_MODES)
def test_other_modes_reject_any_gcore_field(protocol: str, field: str) -> None:
    payload = _topology_payload(protocol)
    payload[field] = _ACCOUNT_CNAME if field == "gcore_cdn_cname" else 7
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_install_identity_accepts_the_gcore_origin_domain() -> None:
    payload: dict[str, object] = {
        "protocol": "reality-gcore",
        "cf_zone": "example.com",
        "cf_node_domain": "node.example.com",
        "vless_uuid": _UUID,
        "vless_path": "/edge",
        "direct_domain": "direct.example.com",
        "reality_public_key": _PBK,
        "reality_short_id": "ab12cd34",
        "subscription_domain": "node.example.com",
        "cf_origin_domain": "origin.example.com",
    }
    identity = InstallIdentity.from_json_dict(payload)
    assert identity.protocol is ProtocolId.REALITY_GCORE
    assert identity.cf_origin_domain == "origin.example.com"
    assert identity.to_json_dict() == payload


@pytest.mark.parametrize("protocol", ("reality", "reality-cloudflare"))
def test_install_identity_rejects_an_origin_domain_outside_the_cdn_modes(protocol: str) -> None:
    with pytest.raises(StateError):
        InstallIdentity(
            protocol=ProtocolId(protocol),
            cf_zone="example.com",
            cf_node_domain=None if protocol == "reality" else "node.example.com",
            vless_uuid=_UUID,
            vless_path="/edge",
            direct_domain="direct.example.com",
            reality_public_key=_PBK,
            reality_short_id="ab12cd34",
            cf_origin_domain="origin.example.com",
        )


@pytest.mark.parametrize("token", ("A" * 16, "1234$" + "abcdefghijkl", "x" * 512))
def test_gcore_token_accepts_printable_ascii(token: str) -> None:
    assert validate_gcore_token(SecretStr(token)) == token


@pytest.mark.parametrize("token", ("A" * 15, "x" * 513, "has a space inside it", ""))
def test_gcore_token_rejects_short_blank_or_whitespace(token: str) -> None:
    with pytest.raises(ValidationError):
        validate_gcore_token(SecretStr(token))


@pytest.mark.parametrize("token", ("B" * 16, "globalping-token-2026"))
def test_globalping_token_accepts_printable_ascii(token: str) -> None:
    assert validate_globalping_token(SecretStr(token)) == token


@pytest.mark.parametrize("token", ("short", "with\ttab-and-length-here", "x" * 513))
def test_globalping_token_rejects_short_or_blank(token: str) -> None:
    with pytest.raises(ValidationError):
        validate_globalping_token(SecretStr(token))


def test_token_validation_errors_never_echo_the_value() -> None:
    with pytest.raises(ValidationError) as raised:
        validate_gcore_token(SecretStr("  leading-space-token-value"))
    assert "leading-space-token-value" not in str(raised.value)


def test_gcore_paths_live_under_the_injected_roots(tmp_path: Path) -> None:
    layout = PathLayout.for_root(tmp_path)
    assert layout.globalping_token_file == tmp_path / "etc" / "easy_x" / "globalping.token"
    assert layout.gcore_cdn_ips_file == tmp_path / "var" / "lib" / "easy_x" / "gcore-cdn-ips.json"
