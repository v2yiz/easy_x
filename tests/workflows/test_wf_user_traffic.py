"""End-to-end tests for per-user traffic accounting (hard-cut plan A)."""

import json
from pathlib import Path

import pytest

from easy_x.domain.constants import STATE_SCHEMA_VERSION
from easy_x.domain.errors import ExternalCommandError
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import lifecycle, user_traffic
from tests.workflows.support import (
    _ALICE_TOKEN,
    _BOB_TOKEN,
    _Host,
    _install,
    _subscription_products,
)


def _multi_user_document() -> dict[str, object]:
    return {"allowedTokens": {"alice": _ALICE_TOKEN, "bob": _BOB_TOKEN}, "nodes": []}


def _rewrite_as_pending_v2(host: _Host) -> None:
    """Rewrite the persisted state as a pre-upgrade v2 document shared by two users."""
    state = host.state_store.load_state()
    legacy = state.to_json_dict()
    legacy["schema_version"] = 2
    legacy.pop("user_vless_uuids", None)
    legacy["subscription_config"] = {
        **legacy["subscription_config"],  # type: ignore[dict-item]
        "allowedTokens": {"alice": _ALICE_TOKEN, "bob": _BOB_TOKEN},
    }
    host.paths.state_file.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")


def _xray_clients(host: _Host, tag: str) -> list[dict[str, object]]:
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    inbound = next(item for item in config["inbounds"] if item["tag"] == tag)
    return list(inbound["settings"]["clients"])


def test_install_meters_single_owner_without_rotation(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    assert state.user_vless_uuids == {"alice": state.vless_uuid}
    assert _xray_clients(host, "vless-reality-in") == [
        {"id": state.vless_uuid, "flow": "xtls-rprx-vision", "email": "alice"}
    ]
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert config["stats"] == {}
    assert config["policy"] == {
        "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}
    }
    assert config["api"] == {
        "tag": "api",
        "listen": "127.0.0.1:10085",
        "services": ["StatsService"],
    }
    assert (host.paths.systemd_dir / "easy_x-user-traffic-sync.timer").exists()


def test_user_traffic_sync_accumulates_and_detects_restart(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    assert host.container.xray_stats.read_invocation_id() == host.runner.invocation_id
    host.runner.user_counters = {"alice": (100, 200)}
    assert host.container.xray_stats.read_user_counters()["alice"].uplink_bytes == 100

    first = user_traffic.sync_user_traffic(host.container, state)
    alice = first.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (100, 200)

    host.runner.user_counters = {"alice": (150, 260)}
    second = user_traffic.sync_user_traffic(host.container, state)
    alice = second.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (150, 260)

    # Xray restarted (new InvocationID) and its in-memory counters restarted from zero.
    host.runner.invocation_id = "inv-2"
    host.runner.user_counters = {"alice": (10, 20)}
    third = user_traffic.sync_user_traffic(host.container, state)
    alice = third.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (160, 280)


def test_ledger_round_trip_and_quarantine_helpers(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    host.runner.user_counters = {"alice": (7, 9)}
    ledger = user_traffic.sync_user_traffic(host.container, state).ledger
    user_traffic.save_user_traffic(host.container, ledger)
    assert user_traffic.read_user_traffic(host.container) == ledger
    host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")
    user_traffic.quarantine_user_traffic(host.container)
    assert not host.paths.user_traffic_file.exists()
    assert host.paths.user_traffic_file.with_name("user-traffic.json.invalid").exists()


def test_corrupt_ledger_is_quarantined_and_reanchored_fail_open(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")
    host.runner.user_counters = {"alice": (7, 9)}
    outcome = user_traffic.sync_user_traffic(host.container, state)
    assert outcome.corrupt is True
    alice = outcome.ledger.users["alice"]
    # 损坏重建按当前计数器重新锚定：已丢字节不追认，只从这一拍开始累计。
    assert (alice.uplink_bytes, alice.downlink_bytes) == (0, 0)
    assert (alice.last_uplink, alice.last_downlink) == (7, 9)
    assert host.paths.user_traffic_file.exists()
    assert host.paths.user_traffic_file.with_name("user-traffic.json.invalid").exists()

    host.runner.user_counters = {"alice": (10, 15)}
    next_outcome = user_traffic.sync_user_traffic(host.container, state)
    alice = next_outcome.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (3, 6)


def test_edit_subscription_assigns_each_user_a_distinct_uuid(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    before = host.state_store.load_state()
    lifecycle.edit_subscription(host.container, _multi_user_document())
    after = host.state_store.load_state()
    assert after.schema_version == STATE_SCHEMA_VERSION
    assert set(after.user_vless_uuids) == {"alice", "bob"}
    assert after.user_vless_uuids["alice"] == before.vless_uuid
    assert after.user_vless_uuids["bob"] != before.vless_uuid
    clients = _xray_clients(host, "vless-reality-in")
    assert [(item["email"], item["id"]) for item in clients] == [
        ("alice", after.user_vless_uuids["alice"]),
        ("bob", after.user_vless_uuids["bob"]),
    ]
    products = _subscription_products(host)
    assert products  # per-user bundles are published under subscriptions/users/
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "map {query.token} {easy_x_sub_user} {" in caddyfile


def test_apply_migrates_pending_v2_state_and_rotates_multi_user_uuids(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    _rewrite_as_pending_v2(host)

    pending = host.state_store.load_state()
    assert pending.user_vless_uuids == {}
    assert pending.schema_version == STATE_SCHEMA_VERSION

    lifecycle.apply_local(host.container)
    migrated = host.state_store.load_state()
    assert set(migrated.user_vless_uuids) == {"alice", "bob"}
    assert migrated.user_vless_uuids["alice"] != migrated.vless_uuid
    assert migrated.user_vless_uuids["bob"] != migrated.vless_uuid
    assert migrated.user_vless_uuids["alice"] != migrated.user_vless_uuids["bob"]
    clients = _xray_clients(host, "vless-reality-in")
    assert [item["email"] for item in clients] == ["alice", "bob"]
    assert all(item["id"] != migrated.vless_uuid for item in clients)


def test_apply_checkpoint_branch_persists_the_migrated_state(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    _rewrite_as_pending_v2(host)

    # apply --blocked 走 apply_cdn_traffic_state 的 checkpoint 分支（模式 3）。
    lifecycle.apply_local(host.container, blocked=True)
    migrated = host.state_store.load_state()
    assert set(migrated.user_vless_uuids) == {"alice", "bob"}
    assert len(set(migrated.user_vless_uuids.values())) == 2
    assert migrated.user_vless_uuids["alice"] != migrated.vless_uuid
    assert lifecycle.get_show_info(host.container).pending_migration is False
    host.runner.user_counters = {"alice": (5, 6)}
    outcome = user_traffic.sync_user_traffic(host.container, migrated)
    alice = outcome.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (5, 6)


def test_corrupt_ledger_survives_a_failed_snapshot_before_rebuilding(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")
    host.runner.invocation_id = ""
    with pytest.raises(ExternalCommandError):
        user_traffic.sync_user_traffic(host.container, state)
    # 采样失败时坏账本必须原地保留，下一次仍能被识别为损坏并归零重建。
    assert host.paths.user_traffic_file.read_text(encoding="utf-8") == "{not json"
    assert not host.paths.user_traffic_file.with_name("user-traffic.json.invalid").exists()

    host.runner.invocation_id = "inv-1"
    host.runner.user_counters = {"alice": (7, 9)}
    outcome = user_traffic.sync_user_traffic(host.container, state)
    assert outcome.corrupt is True
    alice = outcome.ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (0, 0)
    assert (alice.last_uplink, alice.last_downlink) == (7, 9)
    assert host.paths.user_traffic_file.with_name("user-traffic.json.invalid").exists()


@pytest.mark.parametrize("ledger_state", ["missing", "corrupt"])
def test_users_traffic_summary_reports_without_uuid(tmp_path: Path, ledger_state: str) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    if ledger_state == "corrupt":
        host.paths.user_traffic_file.write_text("[]", encoding="utf-8")
    summary = user_traffic.user_traffic_summary(host.container)
    assert summary.corrupt is (ledger_state == "corrupt")
    assert [row.username for row in summary.rows] == ["alice"]
    assert summary.rows[0].total_bytes == 0
