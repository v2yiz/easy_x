"""Tests split from test_workflows_e2e.py."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    CERTBOT_LINEAGE_DIRECT,
    CLOUDFLARE_ORIGIN_IPV4_CIDRS,
    PORT_LOCAL_CDN_BACKEND,
)
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    ExternalCommandError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import (
    lifecycle,
    traffic_guard,
    user_traffic,
)
from easy_x.workflows.container import ServiceContainer
from tests.workflows.support import (
    _ALICE_TOKEN,
    _AWS_KEY,
    _AWS_SECRET,
    _BOB_TOKEN,
    _caddy_is_blocked,
    _external_node_document,
    _Host,
    _install,
    _Skyline,
    _subscription_products,
    _xray_tags,
)


def _multi_user_document() -> dict[str, object]:
    return {"allowedTokens": {"alice": _ALICE_TOKEN, "bob": _BOB_TOKEN}, "nodes": []}


def _xray_clients(host: _Host) -> list[tuple[str, str]]:
    """The Reality inbound ``clients[]`` as ``(email, id)`` pairs, in rendered order."""
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    inbound = next(item for item in config["inbounds"] if item["tag"] == "vless-reality-in")
    return [(client["email"], client["id"]) for client in inbound["settings"]["clients"]]


def test_apply_local_converges_hardened_core_service_units(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    for unit in ("easy_x-xray.service", "easy_x-caddy.service"):
        (host.paths.systemd_dir / unit).write_text("[Unit]\nDescription=legacy\n", encoding="utf-8")

    lifecycle.apply_local(host.container)

    for unit in ("easy_x-xray.service", "easy_x-caddy.service"):
        content = (host.paths.systemd_dir / unit).read_text(encoding="utf-8")
        assert "LimitNOFILE=65535" in content
        assert "NoNewPrivileges=yes" in content
        assert "PrivateTmp=yes" in content


def test_apply_local_never_calls_the_cloud(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cloudflare.calls.clear()
    host.cloudfront.calls.clear()
    host.certbot.calls.clear()
    host.http.calls.clear()
    published = lifecycle.apply_local(host.container)
    assert published.written_files
    assert host.cloudflare.calls == []
    assert host.cloudfront.calls == []
    assert [call for call in host.certbot.calls if call.startswith(("issue:", "delete:"))] == []
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == 1


def test_apply_local_still_fails_when_caddy_never_binds(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    # 一直不就绪也不能变成无限等待：轮询用完即按原样报 listen_9443 失败。
    host.runner.caddy_bind_lag_samples = 10_000
    host.runner.calls.clear()
    with pytest.raises(VerificationError, match="listen_9443"):
        lifecycle.apply_local(host.container)
    assert host.runner.count("ss", "-ltnH") == 25


def test_apply_local_waits_for_caddy_listeners_before_accepting(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    # Caddy 重启后还要被抽样几次才真正监听 9443：验收要等它就绪，而不是直接判死回滚。
    host.runner.caddy_bind_lag_samples = 3
    published = lifecycle.apply_local(host.container)
    assert published.written_files


def test_edit_subscription_publishes_then_persists(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    lifecycle.edit_subscription(
        host.container,
        {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []},
        direct_node_name="direct-renamed",
        cf_node_prefix="cdn-renamed",
    )
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"bob"}
    assert set(state.user_vless_uuids) == {"bob"}
    assert state.direct_node_name == "direct-renamed"
    assert state.cf_node_prefix == "cdn-renamed"
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert f"'{_BOB_TOKEN}'" in caddyfile
    assert _subscription_products(host) == [
        "users/bob/base64-all.txt",
        "users/bob/base64.txt",
        "users/bob/mihomo-all.yaml",
        "users/bob/mihomo.yaml",
    ]
    mihomo = (host.paths.user_subscriptions_dir / "bob" / "mihomo.yaml").read_text(encoding="utf-8")
    assert "direct-renamed" in mihomo
    assert "cdn-renamed" in mihomo


def test_edit_subscription_syncs_xray_clients_with_the_user_directories(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    initial = host.state_store.load_state()

    lifecycle.edit_subscription(host.container, _multi_user_document())

    added = host.state_store.load_state()
    assert set(added.user_vless_uuids) == {"alice", "bob"}
    assert added.user_vless_uuids["alice"] == initial.vless_uuid
    assert _xray_clients(host) == [
        ("alice", added.user_vless_uuids["alice"]),
        ("bob", added.user_vless_uuids["bob"]),
    ]
    for username in ("alice", "bob"):
        assert (host.paths.user_subscriptions_dir / username / "base64.txt").exists()

    # 仅大小写改名保号：Xray 的 email 逐字跟随 allowedTokens，产物目录仍按小写落盘。
    lifecycle.edit_subscription(
        host.container,
        {"allowedTokens": {"alice": _ALICE_TOKEN, "Bob": _BOB_TOKEN}, "nodes": []},
    )

    renamed = host.state_store.load_state()
    assert set(renamed.user_vless_uuids) == {"alice", "Bob"}
    assert renamed.user_vless_uuids["Bob"] == added.user_vless_uuids["bob"]
    assert _xray_clients(host) == [
        ("Bob", renamed.user_vless_uuids["Bob"]),
        ("alice", renamed.user_vless_uuids["alice"]),
    ]
    assert _subscription_products(host) == [
        "users/alice/base64-all.txt",
        "users/alice/base64.txt",
        "users/alice/mihomo-all.yaml",
        "users/alice/mihomo.yaml",
        "users/bob/base64-all.txt",
        "users/bob/base64.txt",
        "users/bob/mihomo-all.yaml",
        "users/bob/mihomo.yaml",
    ]

    # 删掉 alice：clients[] 与 users/alice 目录必须同步消失。
    lifecycle.edit_subscription(host.container, {"allowedTokens": {"Bob": _BOB_TOKEN}, "nodes": []})

    pruned = host.state_store.load_state()
    assert set(pruned.user_vless_uuids) == {"Bob"}
    assert _xray_clients(host) == [("Bob", renamed.user_vless_uuids["Bob"])]
    assert _subscription_products(host) == [
        "users/bob/base64-all.txt",
        "users/bob/base64.txt",
        "users/bob/mihomo-all.yaml",
        "users/bob/mihomo.yaml",
    ]


def test_edit_subscription_restores_the_xray_config_when_publishing_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    initial = host.state_store.load_state()
    xray_before = host.paths.xray_config.read_bytes()
    caddy_before = host.paths.caddy_config.read_bytes()
    state_before = host.paths.state_file.read_bytes()
    products_before = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    host.runner.fail_matches.append("caddy reload")

    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(host.container, _multi_user_document())

    # Xray 配置、Caddyfile 与订阅产物三方都回到旧字节，state.json 保持旧快照供重试。
    assert host.paths.xray_config.read_bytes() == xray_before
    assert host.paths.caddy_config.read_bytes() == caddy_before
    assert host.paths.state_file.read_bytes() == state_before
    assert products_before
    assert {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    } == products_before
    assert _xray_clients(host) == [("alice", initial.vless_uuid)]


def test_edit_subscription_rejects_local_node_name_collisions(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    with pytest.raises(ValidationError, match="不能与直连节点名称"):
        lifecycle.edit_subscription(
            host.container,
            {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []},
            direct_node_name="same",
            cf_node_prefix="same",
        )
    with pytest.raises(ValidationError, match="固定边缘域节点名"):
        lifecycle.edit_subscription(
            host.container,
            {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []},
            direct_node_name="cdn-Visa-SG",
            cf_node_prefix="cdn",
        )


def test_edit_subscription_rolls_back_when_caddy_reload_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    before_caddy = host.paths.caddy_config.read_bytes()
    before_state = host.paths.state_file.read_bytes()
    host.runner.fail_matches.append("caddy reload")
    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )
    assert host.paths.caddy_config.read_bytes() == before_caddy
    assert host.paths.state_file.read_bytes() == before_state


def test_edit_subscription_keeps_a_steady_traffic_block(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    steady = traffic_guard.read_traffic_usage(host.container)
    assert steady is not None and steady.blocked and steady.enforced
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)
    reloads_before = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert _caddy_is_blocked(host)
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")
    assert _xray_tags(host) == ["vless-reality-in"]
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    # 硬切后用户表就是 Xray 的 clients[]：删掉 alice 必须重建并以 blocked 态重启 Xray 才生效。
    assert (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
        == reloads_before + 1
    )


def test_edit_subscription_fails_closed_on_a_corrupt_traffic_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    lifecycle.edit_subscription(host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []})

    assert host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid").exists()
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    assert _caddy_is_blocked(host)
    assert _xray_tags(host) == ["vless-reality-in"]


def test_status_reports_a_corrupt_traffic_checkpoint_without_mutating_it(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    status = lifecycle.get_status(host.container)

    assert status.traffic_usage is None
    assert status.traffic_usage_corrupt is True
    assert host.paths.traffic_state_file.read_text(encoding="utf-8") == "{truncated"
    assert not host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid").exists()


def test_edit_subscription_completes_a_pending_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    pending = traffic_guard.read_traffic_usage(host.container)
    assert pending is not None and not pending.blocked and not pending.enforced
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)
    host.runner.fail_matches.clear()

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    assert not _caddy_is_blocked(host)
    assert "reverse_proxy 127.0.0.1:10086" in host.paths.caddy_config.read_text(encoding="utf-8")
    settled = traffic_guard.read_traffic_usage(host.container)
    assert settled is not None and not settled.blocked and settled.enforced
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_edit_subscription_does_not_persist_a_pending_failure(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    host.runner.fail_matches.clear()
    state_before = host.paths.state_file.read_bytes()
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")

    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )

    assert host.paths.state_file.read_bytes() == state_before
    still_pending = traffic_guard.read_traffic_usage(host.container)
    assert still_pending is not None
    assert not still_pending.blocked and not still_pending.enforced

    host.runner.fail_matches.clear()
    lifecycle.edit_subscription(host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []})
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    recovered = traffic_guard.read_traffic_usage(host.container)
    assert recovered is not None and not recovered.blocked and recovered.enforced


def test_edit_subscription_state_write_failure_requires_a_retry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state_before = host.paths.state_file.read_bytes()
    host.store.failed_writes.add(host.paths.state_file)

    with pytest.raises(OSError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )

    # The publish already ran; only the state document is still the old snapshot.
    assert host.paths.state_file.read_bytes() == state_before
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")

    host.store.failed_writes.clear()
    lifecycle.edit_subscription(host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []})

    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_edit_subscription_rolls_back_a_pending_publish_when_caddy_reload_fails(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    host.runner.fail_matches.clear()
    state_before = host.paths.state_file.read_bytes()
    products_before = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    host.runner.fail_matches.append("caddy reload")

    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(host.container, _external_node_document())

    assert host.paths.state_file.read_bytes() == state_before
    assert _caddy_is_blocked(host)
    assert {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    } == products_before
    still_pending = traffic_guard.read_traffic_usage(host.container)
    assert still_pending is not None
    assert not still_pending.blocked and not still_pending.enforced

    host.runner.fail_matches.clear()
    lifecycle.edit_subscription(host.container, _external_node_document())

    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    published = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    assert published != products_before
    recovered = traffic_guard.read_traffic_usage(host.container)
    assert recovered is not None and not recovered.blocked and recovered.enforced
    assert not _caddy_is_blocked(host)


def test_apply_local_keeps_a_pending_v2_state_until_the_switch_succeeds(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    legacy = state.to_json_dict()
    legacy["schema_version"] = 2
    legacy.pop("user_vless_uuids", None)
    subscription = state.subscription_config.to_json_dict()
    subscription["allowedTokens"] = {"alice": _ALICE_TOKEN, "bob": _BOB_TOKEN}
    legacy["subscription_config"] = subscription
    host.paths.state_file.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")
    pending_bytes = host.paths.state_file.read_bytes()
    xray_before = host.paths.xray_config.read_bytes()

    # 多用户 pending 迁移失败：Xray 配置回到旧字节，state.json 保持 pending 供重试。
    host.runner.fail_matches.append("caddy reload")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container)
    assert host.paths.state_file.read_bytes() == pending_bytes
    assert host.paths.xray_config.read_bytes() == xray_before

    host.runner.fail_matches.clear()
    lifecycle.apply_local(host.container)

    migrated = host.state_store.load_state()
    assert set(migrated.user_vless_uuids) == {"alice", "bob"}
    assert migrated.user_vless_uuids["alice"] != migrated.vless_uuid
    assert migrated.user_vless_uuids["bob"] != migrated.vless_uuid
    assert _xray_clients(host) == [
        ("alice", migrated.user_vless_uuids["alice"]),
        ("bob", migrated.user_vless_uuids["bob"]),
    ]
    for username in ("alice", "bob"):
        assert (host.paths.user_subscriptions_dir / username / "base64.txt").exists()


def test_apply_local_rebuilds_the_persisted_state_after_a_failed_state_write(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.store.failed_writes.add(host.paths.state_file)
    with pytest.raises(OSError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")
    host.store.failed_writes.clear()

    lifecycle.apply_local(host.container)

    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert f"'{_ALICE_TOKEN}'" in caddyfile
    assert f"'{_BOB_TOKEN}'" not in caddyfile


def test_edit_subscription_ignores_a_stray_checkpoint_in_reality_cloudflare(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":10,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    before = host.paths.traffic_state_file.read_bytes()

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert host.paths.traffic_state_file.read_bytes() == before
    assert not _caddy_is_blocked(host)
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_renew_certificates_renews_the_single_cloudfront_lineage_and_reloads_caddy(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.certbot.calls.clear()
    host.runner.calls.clear()
    renewed = lifecycle.renew_certificates(host.container)
    assert renewed == (CERTBOT_LINEAGE_DIRECT,)
    assert host.certbot.calls == [f"issue:{CERTBOT_LINEAGE_DIRECT}"]
    assert host.runner.count(str(host.paths.caddy_bin), "reload") == 1


def test_apply_cloud_converges_dns_and_edge_rules(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cloudflare.calls.clear()
    state = lifecycle.apply_cloud(host.container)
    assert "upsert:node.example.com" in host.cloudflare.calls
    assert "transform_rule:node.example.com" in host.cloudflare.calls
    assert state.cloudflare_transform_ruleset_id == "ruleset-transform"
    assert host.state_store.load_state().cloudflare_transform_rule_id == "rule-transform"
    assert result.state.cloudflare_transform_ruleset_id == "ruleset-transform"


def test_update_cores_reinstalls_and_restarts_services(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cores.calls.clear()
    host.runner.calls.clear()
    versions = lifecycle.update_cores(host.container)
    assert host.cores.calls == ["caddy", "xray"]
    assert len(versions) == 2
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == 1
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service") == 1


def test_update_cores_flushes_user_traffic_before_restarting(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    host.runner.user_counters = {"alice": (100, 250)}
    host.runner.calls.clear()

    lifecycle.update_cores(host.container)

    # 非受管重启会换掉 InvocationID 并清零 Xray 计数器：重启前必须先把这段流量入账。
    ledger = user_traffic.read_user_traffic(host.container)
    assert ledger is not None
    alice = ledger.users["alice"]
    assert (alice.uplink_bytes, alice.downlink_bytes) == (100, 250)
    assert ledger.xray_invocation_id == host.runner.invocation_id
    sample = next(
        index for index, call in enumerate(host.runner.calls) if call[1:3] == ("api", "statsquery")
    )
    restart = host.runner.calls.index(("systemctl", "reload-or-restart", "easy_x-xray.service"))
    assert sample < restart


def test_update_cores_forwards_a_requested_xray_version(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cores.calls.clear()
    versions = lifecycle.update_cores(host.container, xray_version="v26.11.9")
    assert host.cores.calls == ["caddy", "xray:v26.11.9"]
    assert "26.11.9" in versions


def test_update_cores_validates_the_version_before_installing_anything(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cores.calls.clear()
    with pytest.raises(ValidationError, match="正式稳定版"):
        lifecycle.update_cores(host.container, xray_version="26.11")
    assert host.cores.calls == []


def test_apply_local_blocks_an_over_limit_checkpoint_without_the_flag(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":1060000000000,'
        '"last_uplink":0,"last_downlink":0,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container)

    assert _caddy_is_blocked(host)
    # 检查点必须当场跟运行态对齐：apply 之后立刻 status 就该看到 blocked=true。
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced


def test_apply_local_backfills_the_probe_log_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    unit.unlink()
    lifecycle.apply_local(host.container)
    assert unit.exists()


def test_apply_local_calls_skyline_ensure_applied_and_drops_the_setup_unit(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.container = replace(
        host.container,
        skyline=_Skyline(  # type: ignore[arg-type]
            "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
        ),
    )
    _install(host, ProtocolId.REALITY_CLOUDFRONT, tcp_acceleration="skyline")
    unit = host.paths.systemd_dir / "easy_x-skyline-setup.service"
    assert unit.exists()

    skyline = _Skyline("active")
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]
    steps: list[str] = []
    lifecycle.apply_local(host.container, on_step=steps.append)
    assert skyline.applied is True
    assert skyline.got_on_step is True
    start = steps.index("开始：Skyline Speeder 调优")
    assert steps[start + 1] == "已完成：Skyline Speeder 调优"
    assert not unit.exists()


def test_production_container_resolves_the_packaged_templates() -> None:
    """模板随包发布：production() 的默认目录必须真实存在（不依赖安装目录下的 templates）。"""
    container = ServiceContainer.production()
    assert (container.templates_dir / "mihomo.yaml").is_file()


def test_apply_local_fails_acceptance_when_the_certificate_lineage_is_gone(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.certbot.lineages.clear()

    with pytest.raises(VerificationError, match="origin_tls_fingerprint"):
        lifecycle.apply_local(host.container)


def test_apply_cloud_persists_the_distribution_before_waiting_for_deployment(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    # 模拟 state 落后于云端（旧 id），才能区分“先落盘”与“等完再落盘”。
    host.state_store.save_state(
        replace(host.state_store.load_state(), aws_cloudfront_distribution_id="dist-stale")
    )
    host.cloudfront.failures.add("deploy")
    host.cloudfront.calls.clear()

    with pytest.raises(CloudApiError):
        lifecycle.apply_cloud(
            host.container,
            aws_access_key_id=_AWS_KEY,
            aws_secret_access_key=SecretStr(_AWS_SECRET),
        )

    # apply-cloud 跟随最新：CLI 准备先于任何 AWS 业务调用。
    assert host.cloudfront.calls[0] == "ensure_cli_version:True"
    # 部署等待失败不能丢掉已收敛的分发：否则 uninstall 只按 state 里的旧 id 删除。
    converged = next(iter(host.cloudfront.distributions.values()))
    assert host.state_store.load_state().aws_cloudfront_distribution_id == converged.distribution_id


def test_apply_cloud_reports_an_unreadable_cf_token_file(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    (host.paths.etc_dir / "cloudflare.token").write_bytes(b"\xff\xfe\x00")

    with pytest.raises(ConfigError, match="Token 文件无法读取"):
        lifecycle.apply_cloud(host.container)


def test_apply_cloud_converges_pure_reality_cloud_records(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    host.cloudflare.calls.clear()
    host.http.calls.clear()
    state = lifecycle.apply_cloud(host.container)

    assert [call for call in host.cloudflare.calls if call.startswith("upsert:")] == [
        "upsert:sub.example.com",
        "upsert:direct.example.com",
    ]
    assert not any(call.startswith("settings") for call in host.cloudflare.calls)
    assert not any(call.startswith("transform_rule") for call in host.cloudflare.calls)
    assert [record.proxied for record in host.cloudflare.records.values()] == [False, False]
    assert state.cf_node_domain is None
    probes = host.http.sub_probe_headers()
    assert probes
    assert all(headers is None for headers in probes)
    assert all("sub.example.com" in url for url, _ in host.http.calls)


def test_renew_certificates_renews_both_pure_reality_lineages(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    host.certbot.calls.clear()
    renewed = lifecycle.renew_certificates(host.container)
    assert renewed == ("easy_x", "easy_x-cdn")
    assert host.certbot.lineages["easy_x"].domains == ("direct.example.com",)
    assert host.certbot.lineages["easy_x-cdn"].domains == ("sub.example.com",)


def test_renew_certificates_without_subscription_renews_only_the_direct_lineage(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.http.override = {"token=invalid": 404}
    _install(host, ProtocolId.REALITY, deploy_subscription=False, subscription_domain=None)
    host.certbot.calls.clear()
    assert lifecycle.renew_certificates(host.container) == (CERTBOT_LINEAGE_DIRECT,)
    assert host.certbot.calls == [f"issue:{CERTBOT_LINEAGE_DIRECT}"]


def test_apply_cloud_without_subscription_skips_the_subscription_record(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.http.override = {"token=invalid": 404}
    _install(host, ProtocolId.REALITY, deploy_subscription=False, subscription_domain=None)
    host.cloudflare.calls.clear()
    host.http.calls.clear()
    state = lifecycle.apply_cloud(host.container)

    assert [call for call in host.cloudflare.calls if call.startswith("upsert:")] == [
        "upsert:direct.example.com"
    ]
    assert state.subscription_domain is None
    # 没有订阅面时公网验收改为探直连站点的未知路径。
    assert [url for url, _ in host.http.calls] == [
        "https://direct.example.com/__easy_x_404_check__"
    ]


def test_apply_without_subscription_removes_the_leftover_products(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY)
    assert len(_subscription_products(host)) == 4
    host.state_store.save_state(
        replace(result.state, deploy_subscription=False, subscription_domain=None)
    )
    host.http.override = {"token=invalid": 404}

    published = lifecycle.apply_local(host.container)

    assert published.written_files == ()
    assert _subscription_products(host) == []
    assert "@easy_x_sub" not in host.paths.caddy_config.read_text(encoding="utf-8")


def test_apply_blocked_is_rejected_for_pure_reality(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    before_config = host.container.proxy_config_path(host.state_store.load_state()).read_bytes()
    with pytest.raises(ConfigError, match="不使用 CDN 流量保护"):
        lifecycle.apply_local(host.container, blocked=True)
    with pytest.raises(ConfigError, match="不使用 CDN 流量保护"):
        lifecycle.apply_local(host.container, unblock=True)
    assert not host.paths.traffic_state_file.exists()
    assert (
        host.container.proxy_config_path(host.state_store.load_state()).read_bytes()
        == before_config
    )


def test_apply_local_rebuilds_pure_reality_without_cloud_side_effects(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    host.cloudflare.calls.clear()
    host.cloudfront.calls.clear()
    host.certbot.calls.clear()
    published = lifecycle.apply_local(host.container)

    assert sorted(published.written_files) == _subscription_products(host)
    assert host.cloudflare.calls == []
    assert host.cloudfront.calls == []
    assert [call for call in host.certbot.calls if call.startswith(("issue:", "delete:"))] == []
    assert _xray_tags(host) == ["vless-reality-in"]
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == 1
    assert not _caddy_is_blocked(host)
    assert not host.paths.traffic_state_file.exists()


def test_edit_subscription_publishes_pure_reality_document(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    result = lifecycle.edit_subscription(host.container, _external_node_document())

    assert sorted(result.written_files) == _subscription_products(host)
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"bob"}
    # 纯 Reality 没有 CDN 节点名：校验时本地节点名只有直连节点。
    assert state.cf_node_prefix is None
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")
    assert _xray_tags(host) == ["vless-reality-in"]
    assert not _caddy_is_blocked(host)
    assert not host.paths.traffic_state_file.exists()


def test_apply_local_cloudflare_steady_state_makes_zero_ufw_writes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.CLOUDFLARE)
    host.runner.calls.clear()

    lifecycle.apply_local(host.container)

    ufw_writes = [
        call
        for call in host.runner.calls
        if call[:2] in {("ufw", "allow"), ("ufw", "deny")}
        or call[:3] == ("ufw", "--force", "delete")
    ]
    assert ufw_writes == []


def test_apply_local_cloudflare_converges_legacy_anywhere_and_stale_deny(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.CLOUDFLARE)
    host.runner.ufw_rules.append(443)
    host.runner.ufw_scoped_rules.append((443, "DENY", "198.51.100.0/24", "easy_x-managed"))

    lifecycle.apply_local(host.container)

    assert 443 not in host.runner.ufw_rules
    assert {(port, action, source) for port, action, source, _ in host.runner.ufw_scoped_rules} == {
        (443, "ALLOW", cidr) for cidr in CLOUDFLARE_ORIGIN_IPV4_CIDRS
    }


def test_apply_local_cloudflare_fails_fast_on_unmanaged_allow_and_inactive_ufw(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.CLOUDFLARE)
    host.runner.ufw_scoped_rules.append((443, "ALLOW", "Anywhere", ""))

    with pytest.raises(ConfigError, match="未受管"):
        lifecycle.apply_local(host.container)

    host.runner.ufw_scoped_rules.pop()
    host.runner.ufw_active = False
    with pytest.raises(ConfigError, match="UFW 未启用.*白名单未生效"):
        lifecycle.apply_local(host.container)


def test_apply_local_cloudflare_adds_missing_cidr_before_deleting_stale_rules(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.CLOUDFLARE)
    removed = host.runner.ufw_scoped_rules.pop()
    host.runner.ufw_rules.append(443)
    host.runner.calls.clear()

    lifecycle.apply_local(host.container)

    assert 443 not in host.runner.ufw_rules
    assert {(port, action, source) for port, action, source, _ in host.runner.ufw_scoped_rules} == {
        (443, "ALLOW", cidr) for cidr in CLOUDFLARE_ORIGIN_IPV4_CIDRS
    }
    allow_indices = [
        idx
        for idx, call in enumerate(host.runner.calls)
        if call[:4] == ("ufw", "allow", "from", removed[2])
    ]
    delete_indices = [
        idx
        for idx, call in enumerate(host.runner.calls)
        if call[:3] == ("ufw", "--force", "delete")
    ]
    assert len(allow_indices) == 1
    assert len(delete_indices) == 1
    assert allow_indices[0] < delete_indices[0]
