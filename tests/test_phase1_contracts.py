"""Contract tests for the Phase 1 domain models, validators, topology helpers and paths."""

import dataclasses
import json
import re
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    MIERU_PASSWORD_RE,
    MIERU_USERNAME_RE,
    PRIVATE_IPV4_CIDRS,
)
from easy_x.domain.errors import StateError, ValidationError
from easy_x.domain.models import (
    InstallIdentity,
    InstallProgress,
    MieruNode,
    SecretStr,
    State,
    VlessRealityNode,
    VlessXhttpNode,
)
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_allowed_tokens,
    validate_fqdn,
    validate_ipv4,
    validate_short_id,
    validate_sub_download_name,
    validate_subscription_config,
    validate_subscription_domain_conflict,
    validate_token_value,
    validate_uuid,
    validate_vless_path,
)
from easy_x.paths import PathLayout

_UUID_REALITY = "0f0e0d0c-0b0a-4909-8807-060504030201"
_UUID_XHTTP = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
_PBK = "Uu2h2Xy0p8rZ1sK9z4mQ3nB7vC6xL5kA4jH3gF2dS1q"

_OWNER_TOKEN = "owner-token-1234"
_TOKEN_ALICE = "token-alice-1"
_MIERU_PASSWORD = "mieru-pass-123"
_ORIGIN_SECRET = "origin-secret-1234"
_REALITY_PRIVATE_KEY = "reality-private-key-1"

_SECRET_PLAINTEXTS = (
    _OWNER_TOKEN,
    _TOKEN_ALICE,
    _MIERU_PASSWORD,
    _ORIGIN_SECRET,
    _REALITY_PRIVATE_KEY,
)

_PROTOCOLS = [
    "reality-cloudfront",
    "reality-cloudflare",
]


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
    mieru_node: dict[str, object] = {
        "type": "mieru",
        "name": "mieru-node",
        "host": "mieru.example.com",
        "port": 8964,
        "username": "mieru-user",
        "password": _MIERU_PASSWORD,
        "transport": "TCP",
        "multiplexing": "MULTIPLEXING_LOW",
        "mtu": 1400,
        "udp": True,
        "optional": False,
    }
    return {
        "allowedTokens": {"alice": _TOKEN_ALICE},
        "cdnEdgeAddress": "edge.example.com",
        "nodes": [reality_node, xhttp_node, mieru_node],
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
        "schema_version": 2,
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
        "vless_path": "/edge",
    }


def _topology_payload(protocol: str) -> dict[str, object]:
    payload = _base_payload()
    payload["protocol"] = protocol
    if protocol == "reality-cloudfront":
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


@pytest.mark.parametrize("protocol", _PROTOCOLS)
def test_state_json_round_trip(protocol: str) -> None:
    payload = _topology_payload(protocol)
    state = State.from_json_dict(payload)
    dumped = state.to_json_dict(include_secrets=True)
    assert json.loads(json.dumps(dumped)) == dumped
    assert dumped == payload
    assert State.from_json_dict(dumped) == state


def test_state_rejects_missing_required_field() -> None:
    payload = _topology_payload("reality-cloudflare")
    del payload["vps_public_ipv4"]
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_rejects_unknown_key() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["bogus"] = 1
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_rejects_cross_mode_field() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["subscription_domain"] = "sub.example.com"
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_rejects_mode_field_for_wrong_cdn_provider() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["aws_acm_certificate_arn"] = "arn:aws:acm:us-east-1:123456789012:certificate/x"
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("schema_version", [1, 0, True, "2"])
def test_state_rejects_bad_schema_version(schema_version: object) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["schema_version"] = schema_version
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("owner_token", ["short", "bad token value"])
def test_state_rejects_bad_owner_token(owner_token: str) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["owner_token"] = owner_token
    with pytest.raises(StateError) as excinfo:
        State.from_json_dict(payload)
    assert owner_token not in str(excinfo.value)


def test_state_rejects_empty_owner_token() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["owner_token"] = ""
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("protocol", ["wireguard", "", "Cloudflare"])
def test_state_rejects_bad_protocol(protocol: str) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["protocol"] = protocol
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_accepts_disabled_reboot_without_hour() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    assert state.scheduled_reboot_enabled is False
    assert state.scheduled_reboot_hour is None


def test_state_accepts_enabled_reboot_with_hour() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["scheduled_reboot_enabled"] = True
    payload["scheduled_reboot_hour"] = 4
    state = State.from_json_dict(payload)
    assert state.scheduled_reboot_enabled is True
    assert state.scheduled_reboot_hour == 4


@pytest.mark.parametrize(
    ("enabled", "hour"),
    [(True, None), (True, 24), (True, -1), (True, True), (False, 3)],
)
def test_state_rejects_inconsistent_reboot_fields(enabled: bool, hour: object) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["scheduled_reboot_enabled"] = enabled
    payload["scheduled_reboot_hour"] = hour
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_direct_construction_enforces_invariants() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    with pytest.raises(StateError):
        dataclasses.replace(state, owner_token=SecretStr("short"))
    with pytest.raises(StateError):
        dataclasses.replace(state, subscription_domain="sub.example.com")
    with pytest.raises(StateError):
        dataclasses.replace(state, scheduled_reboot_enabled=True)
    with pytest.raises(StateError):
        dataclasses.replace(state, schema_version=1)


def test_state_masks_every_secret() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudfront"))
    masked = state.to_json_dict(include_secrets=False)
    masked_json = json.dumps(masked)
    for plaintext in _SECRET_PLAINTEXTS:
        assert plaintext not in masked_json
    assert masked["owner_token"] == "***"
    assert masked["reality_private_key"] == "***"
    assert masked["origin_header_secret"] == "***"
    config = masked["subscription_config"]
    assert isinstance(config, dict)
    assert config["allowedTokens"] == {"alice": "***"}
    nodes = config["nodes"]
    assert isinstance(nodes, list)
    mieru_node = nodes[2]
    assert isinstance(mieru_node, dict)
    assert mieru_node["password"] == "***"


def test_state_unmasked_round_trip_keeps_secret_values() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudfront"))
    unmasked_json = json.dumps(state.to_json_dict(include_secrets=True))
    for plaintext in _SECRET_PLAINTEXTS:
        assert plaintext in unmasked_json


def test_secret_str_never_reveals_in_text_forms() -> None:
    secret = SecretStr("super-secret-value")
    assert str(secret) == "***"
    assert repr(secret) == "***"
    assert f"{secret}" == "***"
    assert format(secret, ">10") == "***"
    assert secret.reveal() == "super-secret-value"


def test_secret_str_compares_only_against_secret_str() -> None:
    assert SecretStr("super-secret-value") != "super-secret-value"
    assert SecretStr("super-secret-value") == SecretStr("super-secret-value")
    assert SecretStr("aé") == SecretStr("aé")
    assert SecretStr("aé") != SecretStr("aè")
    assert len({SecretStr("aé"), SecretStr("aé")}) == 1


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


def test_install_identity_json_round_trip() -> None:
    payload = _identity_payload()
    identity = InstallIdentity.from_json_dict(payload)
    dumped = identity.to_json_dict()
    assert dumped == payload
    assert json.loads(json.dumps(dumped)) == dumped
    assert InstallIdentity.from_json_dict(dumped) == identity


def test_install_identity_rejects_unknown_key() -> None:
    payload = _identity_payload()
    payload["bogus"] = "x"
    with pytest.raises(StateError):
        InstallIdentity.from_json_dict(payload)


@pytest.mark.parametrize("protocol", ["wireguard", ""])
def test_install_identity_rejects_bad_protocol(protocol: str) -> None:
    payload = _identity_payload()
    payload["protocol"] = protocol
    with pytest.raises(StateError):
        InstallIdentity.from_json_dict(payload)


def test_install_identity_declares_no_secret_fields() -> None:
    for field in dataclasses.fields(InstallIdentity):
        assert "SecretStr" not in str(field.type)
        assert not any(
            word in field.name for word in ("secret", "private", "password", "token")
        )


def _progress_payload() -> dict[str, object]:
    return {
        "schema_version": 1,
        "protocol": "reality-cloudflare",
        "stage": "install-core",
        "completed_local_steps": ["ssh", "ufw"],
        "retained_cloud_inventory": ["dns:node.example.com"],
    }


def test_install_progress_json_round_trip() -> None:
    payload = _progress_payload()
    progress = InstallProgress.from_json_dict(payload)
    dumped = progress.to_json_dict()
    assert dumped["schema_version"] == 1
    assert dumped["completed_local_steps"] == ["ssh", "ufw"]
    assert json.loads(json.dumps(dumped))["completed_local_steps"] == ["ssh", "ufw"]
    assert InstallProgress.from_json_dict(dumped) == progress


@pytest.mark.parametrize("schema_version", [2, True])
def test_install_progress_rejects_bad_schema_version(schema_version: object) -> None:
    payload = _progress_payload()
    payload["schema_version"] = schema_version
    with pytest.raises(StateError):
        InstallProgress.from_json_dict(payload)


def test_install_progress_rejects_unknown_key() -> None:
    payload = _progress_payload()
    payload["bogus"] = 1
    with pytest.raises(StateError):
        InstallProgress.from_json_dict(payload)


def test_install_progress_rejects_bad_protocol() -> None:
    payload = _progress_payload()
    payload["protocol"] = "wireguard"
    with pytest.raises(StateError, match="wireguard"):
        InstallProgress.from_json_dict(payload)


def test_validate_subscription_config_accepts_all_node_kinds() -> None:
    config = validate_subscription_config(_subscription_payload())
    assert list(config.allowed_tokens) == ["alice"]
    assert config.allowed_tokens["alice"].reveal() == _TOKEN_ALICE
    assert config.cdn_edge_address == "edge.example.com"
    assert [type(node) for node in config.nodes] == [VlessRealityNode, VlessXhttpNode, MieruNode]


def test_validate_subscription_config_allows_absent_cdn_edge_address() -> None:
    payload = _subscription_payload()
    del payload["cdnEdgeAddress"]
    assert validate_subscription_config(payload).cdn_edge_address is None


def test_validate_subscription_config_rejects_unknown_config_key() -> None:
    payload = _subscription_payload()
    payload["bogus"] = 1
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


def test_validate_subscription_config_rejects_missing_tokens() -> None:
    payload = _subscription_payload()
    del payload["allowedTokens"]
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


@pytest.mark.parametrize("bad_tokens", [{}, {"alice": ""}, {"alice": "short"}])
def test_validate_allowed_tokens_rejects_bad_tables(bad_tokens: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        validate_allowed_tokens(bad_tokens)


def test_validate_allowed_tokens_trims_inputs() -> None:
    tokens = validate_allowed_tokens({" alice ": f" {_TOKEN_ALICE} "})
    assert list(tokens) == ["alice"]
    assert tokens["alice"].reveal() == _TOKEN_ALICE


def test_validate_allowed_tokens_rejects_case_insensitive_duplicates() -> None:
    with pytest.raises(ValidationError):
        validate_allowed_tokens({"alice": _TOKEN_ALICE, "Alice": "token-bob-99"})
    with pytest.raises(ValidationError):
        validate_allowed_tokens({"alice": _TOKEN_ALICE, "bob": _TOKEN_ALICE.upper()})


def test_validate_allowed_tokens_error_hides_token_value() -> None:
    with pytest.raises(ValidationError) as excinfo:
        validate_allowed_tokens({"alice": "bad token!"})
    assert "bad token!" not in str(excinfo.value)


def test_validate_subscription_config_rejects_reserved_node_name() -> None:
    config, node = _subscription_with_node(0)
    node["name"] = "proxy"
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_rejects_local_node_name_collision() -> None:
    with pytest.raises(ValidationError):
        validate_subscription_config(_subscription_payload(), local_node_names=("mieru-node",))


def test_validate_subscription_config_rejects_duplicate_node_names() -> None:
    config, node = _subscription_with_node(1)
    node["name"] = "reality-node"
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_rejects_bad_cdn_edge_address() -> None:
    payload = _subscription_payload()
    payload["cdnEdgeAddress"] = "not a host"
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


@pytest.mark.parametrize(
    ("node_index", "key", "value"),
    [
        (0, "uuid", "not-a-uuid"),
        (0, "sid", "zz"),
        (0, "security", "tls"),
        (0, "bogus", 1),
        (1, "mode", "packet-down"),
        (1, "xhttpUplinkHttpMethod", "PUT"),
        (1, "path", "edge"),
        (2, "transport", "UDP"),
        (2, "multiplexing", "MULTIPLEXING_EXTREME"),
        (2, "mtu", 1200),
        (2, "username", ""),
        (2, "password", "short"),
        (2, "portRange", "9000-9100"),
        (2, "bogus", 1),
    ],
)
def test_validate_subscription_config_rejects_bad_nodes(
    node_index: int, key: str, value: object
) -> None:
    config, node = _subscription_with_node(node_index)
    node[key] = value
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_requires_mieru_port_choice() -> None:
    config, node = _subscription_with_node(2)
    del node["port"]
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_error_hides_mieru_password() -> None:
    config, node = _subscription_with_node(2)
    node["password"] = "bad pass!"
    with pytest.raises(ValidationError) as excinfo:
        validate_subscription_config(config)
    assert "bad pass!" not in str(excinfo.value)


def test_validate_subscription_config_accepts_mieru_port_range() -> None:
    config, node = _subscription_with_node(2)
    del node["port"]
    node["portRange"] = "9000-9100"
    mieru = validate_subscription_config(config).nodes[2]
    assert isinstance(mieru, MieruNode)
    assert mieru.port is None
    assert mieru.port_range == "9000-9100"


def test_validate_subscription_config_ignores_explicit_null_port() -> None:
    config, node = _subscription_with_node(2)
    node["port"] = None
    node["portRange"] = "9000-9100"
    mieru = validate_subscription_config(config).nodes[2]
    assert isinstance(mieru, MieruNode)
    assert mieru.port is None
    assert mieru.port_range == "9000-9100"


@pytest.mark.parametrize(
    "port_range",
    ["9000", "9000-", "-9100", "9000~9100", "9100-9000", "0-100", "9000-70000"],
)
def test_validate_subscription_config_rejects_bad_port_range(port_range: str) -> None:
    config, node = _subscription_with_node(2)
    del node["port"]
    node["portRange"] = port_range
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_rejects_null_port_pair() -> None:
    config, node = _subscription_with_node(2)
    node["port"] = None
    node["portRange"] = None
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_accepts_base64_traffic_pattern() -> None:
    config, node = _subscription_with_node(2)
    node["trafficPattern"] = "dHJhZmZpYy1wYXR0ZXJu"
    mieru = validate_subscription_config(config).nodes[2]
    assert isinstance(mieru, MieruNode)
    assert mieru.traffic_pattern == "dHJhZmZpYy1wYXR0ZXJu"


@pytest.mark.parametrize("pattern", ["not base64!", "traffic pattern", "***"])
def test_validate_subscription_config_rejects_bad_traffic_pattern(pattern: str) -> None:
    config, node = _subscription_with_node(2)
    node["trafficPattern"] = pattern
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


@pytest.mark.parametrize("missing", ["absent", "null"])
def test_validate_subscription_config_defaults_mieru_transport(missing: str) -> None:
    config, node = _subscription_with_node(2)
    for key in ("transport", "multiplexing"):
        if missing == "absent":
            del node[key]
        else:
            node[key] = None
    mieru = validate_subscription_config(config).nodes[2]
    assert isinstance(mieru, MieruNode)
    assert mieru.transport == "TCP"
    assert mieru.multiplexing == "MULTIPLEXING_LOW"


@pytest.mark.parametrize("host", ["2001:db8::1", "::1"])
def test_validate_subscription_config_rejects_ipv6_node_host(host: str) -> None:
    for index in (0, 2):
        config, node = _subscription_with_node(index)
        node["host"] = host
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


@pytest.mark.parametrize(
    "host",
    ["bad_host.example.com", "bad host.example.com", "999.1.1.1", "-bad.example.com", ""],
)
def test_validate_subscription_config_rejects_bad_node_host(host: str) -> None:
    for index in (0, 2):
        config, node = _subscription_with_node(index)
        node["host"] = host
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


def test_validate_subscription_config_rejects_ssrf_node_hosts() -> None:
    bad_hosts = (
        "127.0.0.1",
        "10.0.0.1",
        "localhost",
        "2130706433",
        "127.1",
        "0x7f.0.0.1",
        "0177.0.0.1",
    )
    for bad in bad_hosts:
        config, node = _subscription_with_node(0)
        node["host"] = bad
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


@pytest.mark.parametrize("host", ["203.0.113.10", "node.example.com"])
def test_validate_subscription_config_accepts_node_host_forms(host: str) -> None:
    config, node = _subscription_with_node(0)
    node["host"] = host
    reality = validate_subscription_config(config).nodes[0]
    assert isinstance(reality, VlessRealityNode)
    assert reality.host == host


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Example.COM", "example.com"), (" node.example.com ", "node.example.com")],
)
def test_validate_fqdn_normalises(value: str, expected: str) -> None:
    assert validate_fqdn(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "1.2.3.4",
        "*.example.com",
        "http://example.com",
        "exa mple.com",
        ".example.com",
        "-bad.example.com",
        "example..com",
    ],
)
def test_validate_fqdn_rejects(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_fqdn(value)


def test_validate_ipv4_normalises_and_rejects() -> None:
    assert validate_ipv4("203.0.113.10") == "203.0.113.10"
    for value in ("256.0.0.1", "1.2.3", "::1", ""):
        with pytest.raises(ValidationError):
            validate_ipv4(value)


def test_validate_uuid_lowercases_and_rejects() -> None:
    assert validate_uuid(_UUID_REALITY.upper()) == _UUID_REALITY
    with pytest.raises(ValidationError):
        validate_uuid("not-a-uuid")


def test_validate_vless_path_accepts_and_rejects() -> None:
    assert validate_vless_path("/edge") == "/edge"
    with pytest.raises(ValidationError):
        validate_vless_path("edge")


def test_validate_short_id_lowercases_and_rejects() -> None:
    assert validate_short_id("AB") == "ab"
    for value in ("abc", "zz", ""):
        with pytest.raises(ValidationError):
            validate_short_id(value)


def test_validate_sub_download_name_accepts_and_rejects() -> None:
    assert validate_sub_download_name("main") == "main"
    for value in (".", "..", "bad name", ""):
        with pytest.raises(ValidationError):
            validate_sub_download_name(value)


def test_validate_token_value_trims_and_rejects() -> None:
    assert validate_token_value(f" {_TOKEN_ALICE} ").reveal() == _TOKEN_ALICE
    for value in ("short", "bad token"):
        with pytest.raises(ValidationError):
            validate_token_value(value)


def test_validate_token_value_error_hides_value() -> None:
    with pytest.raises(ValidationError) as excinfo:
        validate_token_value("bad token!")
    assert "bad token!" not in str(excinfo.value)


def test_get_topology_accepts_members_and_raw_values() -> None:
    assert get_topology(ProtocolId.REALITY_CLOUDFRONT) is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]
    assert get_topology("reality-cloudfront") is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]


@pytest.mark.parametrize("bad", ["", "wireguard", "Cloudflare", "reality"])
def test_get_topology_rejects_unknown(bad: str) -> None:
    with pytest.raises(ValidationError):
        get_topology(bad)


@pytest.mark.parametrize(
    "ip",
    [
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.5.4",
        "192.0.0.5",
        "192.168.1.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
    ],
)
def test_is_ssrf_private_ipv4_blocks_every_reserved_range(ip: str) -> None:
    assert is_ssrf_private_ipv4(ip) is True


@pytest.mark.parametrize("ip", ["203.0.113.10", "8.8.8.8", "1.1.1.1"])
def test_is_ssrf_private_ipv4_allows_public_addresses(ip: str) -> None:
    assert is_ssrf_private_ipv4(ip) is False


def test_private_ipv4_cidrs_cover_every_blocked_address() -> None:
    assert len(PRIVATE_IPV4_CIDRS) == 12
    assert is_ssrf_private_ipv4("192.88.99.1") is True
    with pytest.raises(ValidationError):
        is_ssrf_private_ipv4("not-an-ip")


def test_path_layout_default() -> None:
    layout = PathLayout.default()
    assert layout.etc_dir == Path("/etc/easy_x")
    assert layout.var_lib_dir == Path("/var/lib/easy_x")
    assert layout.www_dir == Path("/var/www/easy_x")
    assert layout.install_dir == Path("/usr/local/lib/easy_x")
    assert layout.command_path == Path("/usr/local/bin/easy_x")
    assert layout.systemd_dir == Path("/etc/systemd/system")
    assert layout.state_file == Path("/etc/easy_x/state.json")
    assert layout.install_identity_file == Path("/var/lib/easy_x/install-identity.json")
    assert layout.install_progress_file == Path("/var/lib/easy_x/install-progress.json")
    assert layout.runtime_write_lock == Path("/var/lib/easy_x/runtime-write.lock")
    assert layout.ufw_snapshot_file == Path("/var/lib/easy_x/ufw-preinstall.snapshot.json")
    assert layout.traffic_state_file == Path("/var/lib/easy_x/cdn-traffic.json")
    assert layout.xray_bin == Path("/etc/easy_x/xray/xray")
    assert layout.xray_config == Path("/etc/easy_x/xray/config.json")
    assert layout.caddy_bin == Path("/etc/easy_x/caddy/caddy")
    assert layout.caddy_config == Path("/etc/easy_x/caddy/Caddyfile")
    assert layout.subscription_dir == Path("/var/lib/easy_x/subscriptions")
    assert layout.camouflage_dir == Path("/var/www/easy_x/camouflage")
    assert layout.camouflage_manifest == Path("/var/lib/easy_x/camouflage-managed.json")


def test_path_layout_for_root_is_fully_anchored(tmp_path: Path) -> None:
    layout = PathLayout.for_root(tmp_path)
    anchored = (
        layout.etc_dir,
        layout.var_lib_dir,
        layout.www_dir,
        layout.install_dir,
        layout.command_path,
        layout.systemd_dir,
        layout.state_file,
        layout.caddy_config,
        layout.camouflage_manifest,
    )
    for candidate in anchored:
        assert candidate.is_relative_to(tmp_path)
    assert layout.state_file == tmp_path / "etc" / "easy_x" / "state.json"
    assert layout.camouflage_manifest == tmp_path / "var" / "lib" / "easy_x" / (
        "camouflage-managed.json"
    )


@pytest.mark.parametrize("mode", ["turbo", "skylinee", ""])
def test_state_rejects_unknown_tcp_acceleration(mode: str) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["tcp_acceleration"] = mode
    with pytest.raises(StateError):
        State.from_json_dict(payload)


@pytest.mark.parametrize("secret", ["a'b", "line\nbreak", "", "x" * 257])
def test_state_rejects_unsafe_origin_header_secret(secret: str) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["origin_header_secret"] = secret
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_install_identity_round_trips_cloudfront_domains() -> None:
    identity = InstallIdentity(
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        cf_zone="example.com",
        cf_node_domain="node.example.com",
        vless_uuid=_UUID_REALITY,
        vless_path="/edge",
        direct_domain="direct.example.com",
        reality_short_id="abcd1234",
        subscription_domain="sub.example.com",
        cf_origin_domain="origin.example.com",
    )
    assert InstallIdentity.from_json_dict(identity.to_json_dict()) == identity


def test_install_identity_reads_a_legacy_document_without_cloudfront_fields() -> None:
    legacy = {
        "protocol": "reality-cloudfront",
        "cf_zone": "example.com",
        "cf_node_domain": "node.example.com",
        "vless_uuid": _UUID_REALITY,
        "vless_path": "/edge",
        "direct_domain": "direct.example.com",
        "reality_short_id": "abcd1234",
    }
    identity = InstallIdentity.from_json_dict(legacy)
    assert identity.subscription_domain is None
    assert identity.cf_origin_domain is None


def test_install_identity_rejects_cloudfront_fields_for_mode_two() -> None:
    with pytest.raises(StateError):
        InstallIdentity(
            protocol=ProtocolId.REALITY_CLOUDFLARE,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_UUID_REALITY,
            vless_path="/edge",
            direct_domain="direct.example.com",
            subscription_domain="sub.example.com",
        )


def test_subscription_domain_conflict_rejects_cname_collisions_only() -> None:
    with pytest.raises(ValidationError):
        validate_subscription_domain_conflict(
            subscription_domain="same.example.com",
            cf_origin_domain="same.example.com",
            direct_domain=None,
        )
    with pytest.raises(ValidationError):
        validate_subscription_domain_conflict(
            subscription_domain="same.example.com",
            cf_origin_domain="origin.example.com",
            direct_domain="same.example.com",
        )
    # direct == origin shares the single origin A record and stays legal.
    validate_subscription_domain_conflict(
        subscription_domain="sub.example.com",
        cf_origin_domain="edge.example.com",
        direct_domain="edge.example.com",
    )


@pytest.mark.parametrize(
    "value",
    ["/edge\n", "/edge/", "/edge extra", '/edge"x', "/edge\\x", "/edge#x", "/edge?x", "/", ""],
)
def test_validate_vless_path_rejects_trailing_slash_specials_and_newlines(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_vless_path(value)


def test_validate_vless_path_enforces_the_length_window() -> None:
    assert validate_vless_path("/" + "a" * 127) == "/" + "a" * 127
    with pytest.raises(ValidationError):
        validate_vless_path("/" + "a" * 128)


@pytest.mark.parametrize(
    "value",
    ["/edge\n", "127.0.0.1\n", "main\n", "ab\n"],
)
def test_anchored_messages_reject_a_trailing_newline(value: str) -> None:
    validators = (
        validate_vless_path,
        validate_ipv4,
        validate_sub_download_name,
        validate_short_id,
    )
    for validator in validators:
        with pytest.raises(ValidationError):
            validator(value)


@pytest.mark.parametrize(
    ("mutate", "field"),
    [
        (lambda p: p["subscription_config"]["nodes"][1].__setitem__("path", "/xhttp/"), "path"),
        (lambda p: p["subscription_config"]["nodes"][0].__setitem__("pbk", "short"), "pbk"),
        (lambda p: p.__setitem__("cdn_traffic_protection_gb", 0), "cdn_traffic_protection_gb"),
        (
            lambda p: p["subscription_config"]["nodes"][0].__setitem__("name", "edge"),
            "nodes[0]",
        ),
    ],
    ids=["path-trailing-slash", "pbk-format", "quota-zero", "local-name-collision"],
)
def test_state_rejects_legacy_documents_with_a_locatable_error(
    mutate: object, field: str
) -> None:
    payload = _topology_payload("reality-cloudfront")
    assert callable(mutate)
    mutate(payload)
    with pytest.raises(StateError) as excinfo:
        State.from_json_dict(payload)
    assert field in str(excinfo.value)


@pytest.mark.parametrize(
    "username",
    ["user 1", "user\t1", "usér", "用户", "user/1", "user+1"],
)
def test_mieru_username_rejects_inner_space_and_non_ascii(username: str) -> None:
    config, node = _subscription_with_node(2)
    node["username"] = username
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


@pytest.mark.parametrize(
    "password",
    [f"{_MIERU_PASSWORD} x", f"{_MIERU_PASSWORD}\tx", "pässwörd-1234567", "密码密码密码密码"],
)
def test_mieru_password_rejects_inner_space_and_non_ascii(password: str) -> None:
    config, node = _subscription_with_node(2)
    node["password"] = password
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


@pytest.mark.parametrize("pattern", [MIERU_USERNAME_RE, MIERU_PASSWORD_RE])
def test_mieru_patterns_anchor_the_end_and_reject_a_trailing_newline(
    pattern: re.Pattern[str],
) -> None:
    for candidate in ("user1\n", f"{_MIERU_PASSWORD}\n", "ab\n"):
        assert pattern.match(candidate) is None
    assert MIERU_USERNAME_RE.match("user1") is not None
    assert MIERU_PASSWORD_RE.match(_MIERU_PASSWORD) is not None


def test_mieru_fields_strip_surrounding_whitespace_before_the_charset_check() -> None:
    config, node = _subscription_with_node(2)
    node["username"] = "  user1\n"
    node["password"] = f"\t{_MIERU_PASSWORD} "
    mieru = validate_subscription_config(config).nodes[2]
    assert isinstance(mieru, MieruNode)
    assert mieru.username == "user1"
    assert mieru.password.reveal() == _MIERU_PASSWORD
