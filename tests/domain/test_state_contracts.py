"""Tests split from test_phase1_contracts.py."""

import dataclasses
import json

import pytest

from easy_x.domain.constants import STATE_SCHEMA_VERSION
from easy_x.domain.errors import StateError
from easy_x.domain.models import (
    SecretStr,
    State,
)
from easy_x.domain.validators import validate_subscription_config
from tests.domain.support import (
    _PROTOCOLS,
    _SECRET_PLAINTEXTS,
    _TOKEN_ALICE,
    _UUID_ALICE,
    _subscription_with_node,
    _topology_payload,
    _v2_payload,
)

# bob 的专属 UUID 与 token：只用于「两用户映射」的重复/失配用例。
_UUID_BOB = "2b7d4c93-af5e-4d0d-9b6f-8e7d6c5b4a39"

_TOKEN_BOB = "hoqwn-rivjm-5"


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


def test_state_rejects_missing_deploy_subscription() -> None:
    payload = _topology_payload("reality")
    del payload["deploy_subscription"]
    with pytest.raises(StateError):
        State.from_json_dict(payload)


def test_state_drops_the_subscription_domain_only_when_nothing_serves_it() -> None:
    payload = _topology_payload("reality")
    payload["deploy_subscription"] = False
    with pytest.raises(StateError):
        State.from_json_dict(payload)
    payload.pop("subscription_domain")
    state = State.from_json_dict(payload)
    assert state.subscription_domain is None
    assert state.deploy_subscription is False


def test_state_keeps_the_subscription_domain_cloudfront_still_needs() -> None:
    payload = _topology_payload("reality-cloudfront")
    payload["deploy_subscription"] = False
    assert State.from_json_dict(payload).subscription_domain == "sub.example.com"
    payload.pop("subscription_domain")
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
    with pytest.raises(StateError, match="CDN proxy group name"):
        dataclasses.replace(state, direct_node_name="edge-自动选优")


def test_state_direct_construction_strips_local_node_names() -> None:
    """直接构造与 `from_json_dict` 必须归一化成同一个 State，否则比较与渲染会漂。"""
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    assert (state.cf_node_prefix, state.direct_node_name) == ("edge", "direct-node")
    padded = dataclasses.replace(state, cf_node_prefix="\tedge ", direct_node_name=" direct-node\n")
    assert (padded.cf_node_prefix, padded.direct_node_name) == ("edge", "direct-node")
    assert padded == state
    # 重名校验必须按归一化后的名字判定：`" edge "` 与 `"edge"` 是同一份配置。
    with pytest.raises(StateError, match="must differ"):
        dataclasses.replace(state, direct_node_name=" edge ")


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
    assert len(nodes) == 2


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


@pytest.mark.parametrize("value", ["A" * 32, "A" * 42, "A" * 44, "A" * 43 + "=="])
def test_state_rejects_a_reality_public_key_that_is_not_43_characters(value: str) -> None:
    payload = _topology_payload("reality-cloudfront")
    config, node = _subscription_with_node(0)
    node["pbk"] = value
    payload["subscription_config"] = config
    with pytest.raises(StateError):
        State.from_json_dict(payload)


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
        (
            lambda p: p["subscription_config"]["nodes"][0].__setitem__("name", "edge-static"),
            "collides with a local node",
        ),
        (
            lambda p: p["subscription_config"]["nodes"][0].__setitem__("name", "edge-自动选优"),
            "nodes[0] name collides with a local node",
        ),
        (
            lambda p: p.__setitem__("direct_node_name", "edge-自动选优"),
            "CDN proxy group name collides with a local node",
        ),
    ],
    ids=[
        "path-trailing-slash",
        "pbk-format",
        "quota-zero",
        "local-name-collision",
        "edge-pool-node-collision",
        "external-node-vs-cdn-group",
        "direct-node-vs-cdn-group",
    ],
)
def test_state_rejects_legacy_documents_with_a_locatable_error(mutate: object, field: str) -> None:
    payload = _topology_payload("reality-cloudfront")
    assert callable(mutate)
    mutate(payload)
    with pytest.raises(StateError) as excinfo:
        State.from_json_dict(payload)
    assert field in str(excinfo.value)


@pytest.mark.parametrize(
    ("cf_node_prefix", "direct_node_name", "match"),
    [
        ("Edge", "edge", "direct_node_name must differ from cf_node_prefix"),
        ("edge", "Edge", "direct_node_name must differ from cf_node_prefix"),
        ("edge", "Edge-Static", "direct_node_name must not reuse a fixed edge node name"),
    ],
    ids=["prefix-side-uppercase", "direct-side-uppercase", "edge-pool-uppercase"],
)
def test_state_rejects_case_insensitive_local_node_conflicts(
    cf_node_prefix: str, direct_node_name: str, match: str
) -> None:
    payload = _topology_payload("reality-cloudfront")
    payload["cf_node_prefix"] = cf_node_prefix
    payload["direct_node_name"] = direct_node_name
    with pytest.raises(StateError, match=match):
        State.from_json_dict(payload)


def test_state_strips_local_node_names_before_the_load_time_conflict_check() -> None:
    """`" edge "` 手写前缀也必须拦住真名 `edge-Shopify` 的外部节点。"""
    payload = _topology_payload("reality-cloudflare")
    config, node = _subscription_with_node(0)
    node["name"] = "edge-Shopify"
    payload["subscription_config"] = config
    payload["cf_node_prefix"] = " edge "
    with pytest.raises(StateError, match=r"nodes\[0\] name collides with a local node"):
        State.from_json_dict(payload)


def test_state_loads_again_after_the_conflicting_node_name_is_edited() -> None:
    payload = _topology_payload("reality-cloudfront")
    baseline = State.from_json_dict(payload)
    payload["direct_node_name"] = "Edge-Static"
    with pytest.raises(StateError):
        State.from_json_dict(payload)
    # 手工改开 direct_node_name 后，除该字段外整份状态应原样恢复。
    payload["direct_node_name"] = "direct-fixed"
    recovered = State.from_json_dict(payload)
    assert recovered.to_json_dict(include_secrets=True) == {
        **baseline.to_json_dict(include_secrets=True),
        "direct_node_name": "direct-fixed",
    }


@pytest.mark.parametrize("protocol", _PROTOCOLS)
def test_state_loads_a_v2_document_as_a_pending_v3_state(protocol: str) -> None:
    state = State.from_json_dict(_v2_payload(protocol))
    assert STATE_SCHEMA_VERSION == 3
    assert state.schema_version == STATE_SCHEMA_VERSION
    # v2 缺 user_vless_uuids：按 pending（空映射）加载，绝不在这里生成 UUID。
    assert dict(state.user_vless_uuids) == {}
    dumped = state.to_json_dict(include_secrets=True)
    assert dumped["schema_version"] == STATE_SCHEMA_VERSION
    assert dumped["user_vless_uuids"] == {}
    assert json.loads(json.dumps(dumped)) == dumped
    assert State.from_json_dict(dumped) == state


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda p: p.pop("user_vless_uuids"), "missing document key: user_vless_uuids"),
        (lambda p: p.__setitem__("user_vless_uuids", ["alice"]), "user_vless_uuids"),
        (lambda p: p.__setitem__("user_vless_uuids", "alice"), "user_vless_uuids"),
        (lambda p: p.__setitem__("user_vless_uuids", {"bob": _UUID_BOB}), "allowedTokens"),
        (
            lambda p: p.__setitem__("user_vless_uuids", {"alice": _UUID_ALICE, "bob": _UUID_BOB}),
            "allowedTokens",
        ),
        (lambda p: p.__setitem__("user_vless_uuids", {"alice": "not-a-uuid"}), "uuid is invalid"),
        (lambda p: p.__setitem__("user_vless_uuids", {"alice": 7}), "must be strings"),
        (
            lambda p: p.__setitem__("user_vless_uuids", {"..": _UUID_ALICE}),
            "invalid username",
        ),
    ],
    ids=[
        "v3-missing-key",
        "list-value",
        "string-value",
        "unknown-username",
        "extra-username",
        "malformed-uuid",
        "non-string-uuid",
        "dotdot-username",
    ],
)
def test_state_rejects_bad_user_vless_uuids_documents(mutate: object, match: str) -> None:
    payload = _topology_payload("reality-cloudflare")
    assert callable(mutate)
    mutate(payload)
    with pytest.raises(StateError, match=match):
        State.from_json_dict(payload)


@pytest.mark.parametrize(
    ("uuids", "match"),
    [
        ({"alice": _UUID_ALICE, "bob": _UUID_ALICE}, "duplicate uuid values"),
        (
            {"alice": _UUID_ALICE.upper(), "bob": _UUID_ALICE},
            "duplicate uuid values",
        ),
        ({"alice": _UUID_ALICE, "Alice": _UUID_BOB}, "duplicate usernames"),
    ],
    ids=["duplicate-uuid", "duplicate-uuid-after-lowercasing", "duplicate-username"],
)
def test_state_rejects_a_two_user_uuid_map_with_duplicates(
    uuids: dict[str, str], match: str
) -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["subscription_config"]["allowedTokens"] = {
        "alice": _TOKEN_ALICE,
        "bob": _TOKEN_BOB,
    }
    payload["user_vless_uuids"] = uuids
    with pytest.raises(StateError, match=match):
        State.from_json_dict(payload)


def test_state_accepts_a_migrated_two_user_uuid_map() -> None:
    payload = _topology_payload("reality-cloudflare")
    payload["subscription_config"]["allowedTokens"] = {
        "alice": _TOKEN_ALICE,
        "bob": _TOKEN_BOB,
    }
    payload["user_vless_uuids"] = {"alice": _UUID_ALICE, "bob": _UUID_BOB.upper()}
    state = State.from_json_dict(payload)
    assert dict(state.user_vless_uuids) == {"alice": _UUID_ALICE, "bob": _UUID_BOB}


def test_state_masks_the_per_user_uuid_map_and_stays_json_serialisable() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    masked = state.to_json_dict(include_secrets=False)
    assert masked["user_vless_uuids"] == {"alice": "***"}
    masked_json = json.dumps(masked)
    assert _UUID_ALICE not in masked_json
    assert _UUID_BOB not in masked_json
    assert json.loads(masked_json) == masked
    unmasked = state.to_json_dict(include_secrets=True)
    # MappingProxyType 不能直接进 json.dumps：对外一律转成普通 dict。
    assert type(unmasked["user_vless_uuids"]) is dict
    assert unmasked["user_vless_uuids"] == {"alice": _UUID_ALICE}
    assert json.loads(json.dumps(unmasked)) == unmasked


def test_state_replace_tolerates_a_uuid_map_left_over_from_the_old_whitelist() -> None:
    """`edit_subscription` 先换 token 表再 reconcile：中间态的键集可以暂时失配。"""
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    config, _node = _subscription_with_node(0)
    config["allowedTokens"] = {"alice": _TOKEN_ALICE, "bob": _TOKEN_BOB}
    intermediate = dataclasses.replace(
        state, subscription_config=validate_subscription_config(config)
    )
    assert dict(intermediate.user_vless_uuids) == {"alice": _UUID_ALICE}
    assert set(intermediate.subscription_config.allowed_tokens) == {"alice", "bob"}


def test_state_direct_construction_normalises_the_per_user_uuid_map() -> None:
    state = State.from_json_dict(_topology_payload("reality-cloudflare"))
    constructed = dataclasses.replace(state, user_vless_uuids={" alice ": _UUID_ALICE.upper()})
    assert dict(constructed.user_vless_uuids) == {"alice": _UUID_ALICE}
    assert constructed.to_json_dict()["user_vless_uuids"] == {"alice": _UUID_ALICE}
