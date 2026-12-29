"""Tests split from test_workflows_e2e.py."""

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_XRAY_API,
)
from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
    StateError,
)
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import (
    lifecycle,
    traffic_guard,
)
from tests.workflows.support import (
    _ALICE_TOKEN,
    _BOB_TOKEN,
    _GIB,
    _caddy_is_blocked,
    _Host,
    _install,
    _subscription_products,
    _xray_tags,
)


def test_traffic_guard_state_machine(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    host.state_store.save_state(replace(state, cdn_traffic_protection_gb=1))
    limit = 1 * _GIB

    host.runner.downlink_bytes = 1000
    reloads_before_first = host.runner.count(
        "systemctl", "reload-or-restart", "easy_x-xray.service"
    )
    first = traffic_guard.sync_cdn_traffic(host.container, state)
    assert (first.usage.used_bytes, first.transition) == (0, "none")
    # A first sample writes the finished checkpoint without switching any runtime.
    assert first.usage.enforced is True
    baseline = traffic_guard.read_traffic_usage(host.container)
    assert baseline is not None
    assert baseline.blocked is False and baseline.enforced is True
    assert (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
        == reloads_before_first
    )

    host.runner.downlink_bytes = 4000
    second = traffic_guard.sync_cdn_traffic(host.container, state)
    assert second.usage.used_bytes == 3000
    assert second.usage.blocked is False

    host.runner.downlink_bytes = 500
    rebooted = traffic_guard.sync_cdn_traffic(host.container, state)
    assert rebooted.usage.used_bytes == 3500

    host.runner.downlink_bytes = limit + 10
    blocked = traffic_guard.sync_cdn_traffic(host.container, state)
    assert blocked.transition == "blocked"
    assert blocked.usage.blocked is True
    assert blocked.usage.enforced is True
    assert blocked.limit_bytes == limit
    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    # 用量与上限同为原始字节（上限按二进制 GiB 计），直接下发才能保持进度比例。
    assert f"download={limit + 3010}" in userinfo
    assert f"total={limit}" in userinfo
    assert userinfo.endswith("expire=1780272000")
    assert len(_subscription_products(host)) == 4
    proxy_config = json.loads(host.container.proxy_config_path(state).read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in proxy_config["inbounds"]] == ["vless-reality-in"]

    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    host.runner.downlink_bytes = 700
    rolled = traffic_guard.sync_cdn_traffic(host.container, state)
    assert rolled.transition == "unblocked_new_period"
    assert rolled.usage.blocked is False
    assert rolled.usage.used_bytes == 0
    restored = json.loads(host.container.proxy_config_path(state).read_text(encoding="utf-8"))
    assert restored["inbounds"]


def test_traffic_guard_retries_a_transient_mangle_failure(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    reloads_before = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
    host.runner.downlink_bytes = 2000
    host.runner.fail_once_matches.append("iptables -t mangle -w 5 -L easy_x-cdn")

    outcome = traffic_guard.sync_cdn_traffic(host.container, state)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert (usage.blocked, usage.enforced) == (False, True)
    assert (usage.used_bytes, usage.last_downlink) == (0, 2000)
    assert outcome.transition == "none"
    # 就地重试一次就够：不写阻断态、不重载代理、不动订阅。
    assert host.clock.sleeps == [2.0]
    assert (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == reloads_before
    )


def test_traffic_guard_fails_closed_and_keeps_the_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    host.runner.downlink_bytes = 2000
    traffic_guard.sync_cdn_traffic(host.container, state)
    host.runner.fail_matches.append("iptables -t mangle -w 5 -L easy_x-cdn")
    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)
    # 重试全部用尽才落阻断态。
    assert host.clock.sleeps == [2.0, 2.0]
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked is True
    assert usage.last_downlink == 2000


def test_apply_local_preserves_active_traffic_block(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container)

    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_local_unblock_clears_traffic_block_and_rebuilds(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":1000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container, unblock=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert not usage.blocked
    assert usage.enforced
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == [
        "vless-reality-in",
        "vless-cdn-in",
    ]


def test_apply_local_unblock_checkpoint_first_and_blocks_over_quota(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":1000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    # The checkpoint is written before the runtime changes, so a crash/failure leaves the
    # user's intent on disk instead of a stale ``blocked+enforced`` pair.
    unblocked = traffic_guard.read_traffic_usage(host.container)
    assert unblocked is not None
    assert not unblocked.blocked and not unblocked.enforced

    host.runner.fail_matches.clear()
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":9999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="流量上限"):
        lifecycle.apply_local(host.container, unblock=True)


def test_apply_local_unblock_rolls_over_a_finished_billing_period(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-04","used_bytes":9999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container, unblock=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.period == "2026-05"
    assert usage.used_bytes == 0
    assert not usage.blocked and usage.enforced
    limit_bytes = (
        host.state_store.load_state().cdn_traffic_protection_gb or DEFAULT_CDN_TRAFFIC_PROTECTION_GB
    ) * (1024**3)
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={limit_bytes}; expire=1780272000"
    )


def test_apply_local_unblock_rejects_reality_cloudflare_and_cloudfront_blocked_persists(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    with pytest.raises(ConfigError):
        lifecycle.apply_local(host.container, unblock=True)

    host_cf = _Host(tmp_path / "cloudfront")
    state = _install(host_cf, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host_cf.container, state)
    lifecycle.apply_local(host_cf.container, blocked=True)
    usage = traffic_guard.read_traffic_usage(host_cf.container)
    assert usage is not None
    assert usage.blocked and usage.enforced


def test_traffic_guard_read_failure_marks_blocked_before_enforcing_and_short_circuits(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    host.runner.fail_matches.extend(["-j easy_x-cdn", "reload-or-restart easy_x-xray.service"])

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked
    assert not usage.enforced
    # 切换失败已回滚：Xray 配置回到阻断前的字节，检查点停在 blocked+未生效等重试。
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == [
        "vless-reality-in",
        "vless-cdn-in",
    ]

    host.runner.fail_matches.clear()
    outcome = traffic_guard.sync_cdn_traffic(host.container, state)
    assert outcome.usage.blocked and outcome.usage.enforced

    reloads_before = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
    host.runner.fail_matches.append("iptables -t mangle -w 5 -L easy_x-cdn")
    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)
    reloads_after = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
    assert reloads_after == reloads_before


def test_apply_local_blocked_creates_a_checkpoint_without_cdn_traffic_json(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert not host.paths.traffic_state_file.exists()
    lifecycle.apply_local(host.container, blocked=True)
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert usage.last_downlink == host.runner.downlink_bytes
    assert usage.period == "2026-05"


def test_apply_local_blocked_persists_the_checkpoint_before_the_runtime(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    before = traffic_guard.read_traffic_usage(host.container)
    assert before is not None and not before.blocked
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, blocked=True)
    partial = traffic_guard.read_traffic_usage(host.container)
    assert partial is not None and partial.blocked and not partial.enforced

    host.runner.fail_matches.clear()
    traffic_guard.sync_cdn_traffic(host.container, state)
    enforced = traffic_guard.read_traffic_usage(host.container)
    assert enforced is not None and enforced.blocked and enforced.enforced

    lifecycle.apply_local(host.container)
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_local_without_flags_replays_the_persisted_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)

    host.runner.fail_matches.clear()
    lifecycle.apply_local(host.container)
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == [
        "vless-reality-in",
        "vless-cdn-in",
    ]


def test_sync_retries_a_failed_cross_month_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()
    host.runner.fail_matches.append("caddy reload")

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    split = traffic_guard.read_traffic_usage(host.container)
    assert split is not None and split.period == "2026-06"
    assert not split.blocked and not split.enforced
    # 解封的订阅发布失败即回滚：Xray 配置与回源口仍停在阻断态，下一拍按检查点重试。
    assert _xray_tags(host) == ["vless-reality-in"]
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)

    host.runner.fail_matches.clear()
    retried = traffic_guard.sync_cdn_traffic(host.container, state)
    assert retried.transition == "none"
    assert not retried.usage.blocked and retried.usage.enforced
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert not _caddy_is_blocked(host)
    settled = traffic_guard.read_traffic_usage(host.container)
    assert settled is not None and not settled.blocked and settled.enforced

    reloads = (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )
    steady = traffic_guard.sync_cdn_traffic(host.container, state)
    assert steady.transition == "none"
    assert reloads == (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )


def test_sync_unblocks_a_pending_block_from_the_previous_period(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-04","used_bytes":4096,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()

    outcome = traffic_guard.sync_cdn_traffic(host.container, state)

    assert outcome.transition == "unblocked_new_period"
    assert outcome.usage.period == "2026-06"
    assert not outcome.usage.blocked and outcome.usage.enforced
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert not _caddy_is_blocked(host)


def test_sync_keeps_a_steady_unblock_across_the_month_boundary(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":4096,'
        '"last_uplink":1000,"last_downlink":2000,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()
    reloads = (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )

    outcome = traffic_guard.sync_cdn_traffic(host.container, state)

    assert outcome.transition == "none"
    assert outcome.usage.period == "2026-06"
    assert outcome.usage.used_bytes == 0
    assert outcome.usage.blocked is False
    assert outcome.usage.enforced is True
    persisted = traffic_guard.read_traffic_usage(host.container)
    assert persisted is not None
    assert persisted.blocked is False and persisted.enforced is True
    assert reloads == (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )


def test_sync_migrates_a_pending_v2_state_only_on_a_real_switch(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    legacy = state.to_json_dict()
    legacy["schema_version"] = 2
    legacy.pop("user_vless_uuids", None)
    subscription = state.subscription_config.to_json_dict()
    subscription["allowedTokens"] = {"alice": _ALICE_TOKEN, "bob": _BOB_TOKEN}
    legacy["subscription_config"] = subscription
    host.paths.state_file.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")
    pending = host.paths.state_file.read_bytes()

    # 常规 15s 采样没有任何切换：不许抢跑把 pending 的 v2 覆写成 v3（运行中的 Xray 还是旧
    # 共享 UUID，提前落盘会让 show 谎报已经迁移的新随机 UUID）。
    steady = traffic_guard.sync_cdn_traffic(host.container, host.state_store.load_state())
    assert steady.transition == "none" and steady.usage.enforced
    assert host.paths.state_file.read_bytes() == pending

    # 触发真正的切换（超额熔断）：Xray+Caddy+订阅重建成功后才把迁移后的状态落盘。
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":1060000000000,'
        '"last_uplink":0,"last_downlink":0,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )
    blocked = traffic_guard.sync_cdn_traffic(host.container, host.state_store.load_state())

    assert blocked.transition == "blocked"
    assert blocked.usage.blocked and blocked.usage.enforced
    migrated = host.state_store.load_state()
    assert set(migrated.user_vless_uuids) == {"alice", "bob"}
    assert migrated.user_vless_uuids["alice"] != state.vless_uuid
    assert migrated.user_vless_uuids["bob"] != state.vless_uuid
    assert _xray_tags(host) == ["vless-reality-in"]
    assert _caddy_is_blocked(host)
    assert PORT_LOCAL_XRAY_API in host.runner.listen_ports
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    reality = next(item for item in xray["inbounds"] if item["tag"] == "vless-reality-in")
    assert [(client["email"], client["id"]) for client in reality["settings"]["clients"]] == [
        ("alice", migrated.user_vless_uuids["alice"]),
        ("bob", migrated.user_vless_uuids["bob"]),
    ]


def test_cdn_traffic_usage_reports_download_only(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    host.runner.uplink_bytes = 4096
    host.runner.downlink_bytes = 2048

    traffic_guard.sync_cdn_traffic(host.container, state)

    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    assert userinfo.startswith("upload=0; download=")
    assert "upload=4096" not in userinfo


def test_first_counter_read_failure_blocks_without_a_previous_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    host.paths.traffic_state_file.unlink(missing_ok=True)
    host.runner.fail_matches.append("iptables -t mangle")

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert usage.used_bytes == 0
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_converges_a_blocked_but_unenforced_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":4096,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert _xray_tags(host) == ["vless-reality-in"]
    assert _caddy_is_blocked(host)


def test_cdn_traffic_sync_quarantines_a_corrupt_checkpoint_and_blocks(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    with pytest.raises(StateError, match="已按阻断处理"):
        traffic_guard.sync_cdn_traffic(host.container, host.state_store.load_state())

    quarantined = host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid")
    assert quarantined.read_text(encoding="utf-8") == "{truncated"
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_local_blocked_still_works_with_a_corrupt_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    lifecycle.apply_local(host.container, blocked=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    assert host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid").exists()


def test_apply_local_without_flags_fails_closed_on_a_corrupt_checkpoint(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    lifecycle.apply_local(host.container)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_install_seeds_the_userinfo_header_with_a_month_end_expiry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    # 到期日不需要安装问答：由计费周期推出「下月 1 日 UTC 零点」（假时钟是 2026-05）。
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={DEFAULT_CDN_TRAFFIC_PROTECTION_GB * (1024**3)}; "
        "expire=1780272000"
    )


def test_traffic_guard_on_cloudfront_blocks_the_cdn_inbound_and_rolls_over(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    assert state.cdn_traffic_protection_gb == 100
    assert state.cdn_traffic_protection_gb == DEFAULT_CDN_TRAFFIC_PROTECTION_GB
    assert (host.paths.systemd_dir / "easy_x-cdn-traffic-guard.timer").exists()
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={DEFAULT_CDN_TRAFFIC_PROTECTION_GB * _GIB}; expire=1780272000"
    )

    state = replace(state, cdn_traffic_protection_gb=1)
    host.state_store.save_state(state)
    limit = 1 * _GIB
    host.runner.downlink_bytes = limit
    baseline = traffic_guard.sync_cdn_traffic(host.container, state)
    assert (baseline.usage.used_bytes, baseline.usage.blocked) == (0, False)
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports

    host.runner.downlink_bytes = limit * 2
    blocked = traffic_guard.sync_cdn_traffic(host.container, state)
    assert blocked.transition == "blocked"
    assert blocked.usage.blocked is True and blocked.usage.enforced is True
    assert blocked.limit_bytes == limit
    assert blocked.usage.used_bytes == limit
    assert _xray_tags(host) == ["vless-reality-in"]
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)
    caddy = host.paths.caddy_config.read_text(encoding="utf-8")
    assert f"reverse_proxy 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}" not in caddy
    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    # 阻断态仍下发订阅头：download 不再为 0，上限与到期日不变。
    assert userinfo.startswith("upload=0; download=")
    assert "download=0;" not in userinfo
    assert userinfo.endswith(f"total={limit}; expire=1780272000")

    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    host.runner.downlink_bytes = limit * 2 + 700
    rolled = traffic_guard.sync_cdn_traffic(host.container, state)
    assert rolled.transition == "unblocked_new_period"
    assert rolled.usage.blocked is False and rolled.usage.enforced is True
    assert rolled.usage.used_bytes == 0
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    assert not _caddy_is_blocked(host)
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={limit}; expire=1782864000"
    )


def test_apply_local_converges_the_guard_units_and_userinfo(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    # 老版本没有这两个单元与 userinfo 文件：apply 必须补齐，否则熔断静默不生效。
    for unit in ("easy_x-cdn-traffic-guard.service", "easy_x-cdn-traffic-guard.timer"):
        (host.paths.systemd_dir / unit).unlink()
    host.container.userinfo_file().unlink()
    host.runner.calls.clear()

    lifecycle.apply_local(host.container)

    for unit in ("easy_x-cdn-traffic-guard.service", "easy_x-cdn-traffic-guard.timer"):
        assert (host.paths.systemd_dir / unit).exists()
    assert (
        "systemctl",
        "enable",
        "--now",
        "easy_x-cdn-traffic-guard.timer",
    ) in host.runner.calls
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={DEFAULT_CDN_TRAFFIC_PROTECTION_GB * _GIB}; expire=1780272000"
    )
    assert "Subscription-Userinfo" in host.paths.caddy_config.read_text(encoding="utf-8")


def test_without_a_subscription_no_userinfo_file_is_maintained(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.http.override = {"token=invalid": 404}
    _install(host, ProtocolId.REALITY_CLOUDFRONT, deploy_subscription=False)
    userinfo = host.container.userinfo_file()
    assert not userinfo.exists()

    traffic_guard.sync_cdn_traffic(host.container, host.state_store.load_state())

    # Caddyfile 不引用这个文件时，每 15 秒的采样也不应该再写它。
    assert not userinfo.exists()
    assert "Subscription-Userinfo" not in host.paths.caddy_config.read_text(encoding="utf-8")
