"""Preferred-IP refresh, quota budgeting and origin allowlist tests for mode 4."""

import json
from pathlib import Path

from easy_x.domain.constants import GCORE_OPTIMIZER_CARRIER_ASNS
from easy_x.domain.gcore_ip_pool import SelectedEdgeIp
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import gcore_ips, gcore_origins
from tests.workflows.support import _Host, _install

_GEOFEED = "\n".join(
    f"198.51.{100 + index}.0/24,HK,,," for index in range(8)
)
_CDN_NETS = ("198.51.0.0/16",)


def _install_gcore_with_pool(tmp_path: Path) -> _Host:
    host = _Host(tmp_path)
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS
    _install(host, ProtocolId.REALITY_GCORE)
    return host


def test_build_candidate_pool_intersects_geofeed_with_cdn_nets(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS

    candidates = gcore_ips.build_candidate_pool(host.container)

    assert len(candidates) == 8
    assert {candidate.pop for candidate in candidates} == {"HK"}
    assert len({candidate.cidr24 for candidate in candidates}) == 8


def test_refresh_writes_two_nodes_per_carrier(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    assert len(report.entries) == 6
    assert report.pending_carriers == ()
    assert {entry.carrier_asn for entry in report.entries} == set(GCORE_OPTIMIZER_CARRIER_ASNS)
    cache = gcore_ips.read_gcore_cdn_cache(host.container)
    assert cache is not None
    assert len(cache.entries) == 6
    state = host.state_store.load_state()
    endpoints = gcore_ips.load_gcore_cdn_endpoints(host.container, state)
    assert len(endpoints) == 6
    labels = {"电信", "联通", "移动"}
    assert {label for name, _ip in endpoints for label in labels if label in name} == labels
    assert all(name.startswith("edge") and name[-1] in "12" for name, _ip in endpoints)
    assert len({name for name, _ip in endpoints}) == 6


def test_refresh_keeps_old_cache_when_the_budget_is_below_one_round(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    before = gcore_ips.read_gcore_cdn_cache(host.container)
    assert before is not None
    calls_before = len(host.globalping.calls)
    host.globalping.remaining = 10

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    assert report.pending_carriers == GCORE_OPTIMIZER_CARRIER_ASNS
    assert len(host.globalping.calls) == calls_before + 1
    after = gcore_ips.read_gcore_cdn_cache(host.container)
    assert after is not None
    assert after.entries == before.entries


def test_refresh_slices_carriers_and_keeps_unfinished_cache(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    before = gcore_ips.read_gcore_cdn_cache(host.container)
    assert before is not None
    host.globalping.remaining = 40

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    assert report.pending_carriers == (9808,)
    assert all(
        tuple(request[1]) == (4134,) or tuple(request[1]) == (4837,)
        for request in host.globalping.calls[-14:]
    )
    after = gcore_ips.read_gcore_cdn_cache(host.container)
    assert after is not None
    assert after.pending_carriers == (9808,)
    old_cm = {entry.ip for entry in before.entries if entry.carrier_asn == 9808}
    new_cm = {entry.ip for entry in after.entries if entry.carrier_asn == 9808}
    assert new_cm == old_cm


def test_refresh_marks_carriers_pending_when_the_tail_cannot_be_sliced(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    before = gcore_ips.read_gcore_cdn_cache(host.container)
    assert before is not None
    # 24 个候选：合并探测跑到第 20 个时额度被别处抢到只剩 23，尾部 4 个候选不够一次切片。
    host.gcore.geofeed_csv = "\n".join(
        f"198.51.{100 + index}.0/24,HK,,," for index in range(24)
    )
    host.globalping.remaining_plan = [500] * 19 + [23]
    host.globalping.reset_seconds = 1800
    host.globalping.calls.clear()

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    assert len(host.globalping.calls) == 20
    # 一个运营商都没被完整探完：绝不能拿 0 条样本把它记成“已完成”。
    assert report.pending_carriers == GCORE_OPTIMIZER_CARRIER_ASNS
    assert len(report.entries) == 6
    assert report.warnings and "额度" in report.warnings[0]
    after = gcore_ips.read_gcore_cdn_cache(host.container)
    assert after is not None
    assert after.entries == before.entries
    assert after.pending_carriers == GCORE_OPTIMIZER_CARRIER_ASNS
    assert after.next_retry_after_utc == "2026-05-01T12:30:00Z"


def test_refresh_waits_out_a_short_globalping_reset_window(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    host.globalping.reset_seconds = 30
    host.globalping.fail_on_call = 4
    host.globalping.calls.clear()

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    # 短窗（reset_seconds <= 60）只等一次 reset+1 秒就重试，不把整轮任务炸掉。
    assert host.clock.sleeps == [31]
    assert len(host.globalping.calls) == 9
    assert report.pending_carriers == ()
    assert len(report.entries) == 6
    assert report.warnings == ()


def test_refresh_waits_for_a_short_reset_window_before_giving_up(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    # 第一次探测就把额度花光，但窗口 45 秒后就重置：等一次再续，整轮可以跑完。
    host.globalping.reset_seconds = 45
    host.globalping.remaining_plan = [0, 500]
    host.globalping.calls.clear()
    host.clock.sleeps.clear()

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    assert host.clock.sleeps == [46]
    assert len(host.globalping.calls) == 8
    assert report.pending_carriers == ()
    assert len(report.entries) == 6


def test_refresh_keeps_the_old_cache_and_persists_the_retry_time(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    before = gcore_ips.read_gcore_cdn_cache(host.container)
    assert before is not None
    host.globalping.reset_seconds = 1800
    host.globalping.fail_on_call = 3
    host.globalping.error = OSError("network unreachable")
    host.globalping.calls.clear()

    report = gcore_ips.refresh_gcore_cdn_ips(host.container)

    # 长窗（reset_seconds > 60）绝不阻塞：立即停手、丢弃半截结果并保留旧缓存。
    assert host.clock.sleeps == []
    assert len(host.globalping.calls) == 3
    assert report.pending_carriers == GCORE_OPTIMIZER_CARRIER_ASNS
    assert report.warnings and "network unreachable" in report.warnings[0]
    after = gcore_ips.read_gcore_cdn_cache(host.container)
    assert after is not None
    assert after.entries == before.entries
    assert after.next_retry_after_utc == "2026-05-01T12:30:00Z"


def test_load_endpoints_warns_for_a_stale_cache_but_keeps_six_nodes(tmp_path: Path) -> None:
    host = _install_gcore_with_pool(tmp_path)
    gcore_ips.refresh_gcore_cdn_ips(host.container)
    cache_path = host.paths.gcore_cdn_ips_file
    document = json.loads(cache_path.read_text(encoding="utf-8"))
    document["updated_at_utc"] = "2000-01-01T00:00:00Z"
    host.store.write_atomic(cache_path, json.dumps(document).encode("utf-8"), mode=0o600)
    warnings: list[str] = []

    endpoints = gcore_ips.load_gcore_cdn_endpoints(
        host.container, host.state_store.load_state(), on_warning=warnings.append
    )

    assert len(endpoints) == 6
    assert warnings and "过期" in warnings[0]


def test_cache_round_trips_through_write_and_read(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    entry = SelectedEdgeIp(
        ip="198.51.100.10",
        pop="HK",
        carrier_asn=4134,
        carrier_tag="CT",
        slot=1,
        p50_ms=40.0,
        p90_ms=50.0,
        loss_ratio=0.0,
        score_ms=44.0,
    )

    written = gcore_ips.write_gcore_cdn_cache(host.container, (entry,), (4134,))
    loaded = gcore_ips.read_gcore_cdn_cache(host.container)

    assert loaded == written
    assert loaded is not None and loaded.entries == (entry,)


def test_origin_refresh_persists_the_cidrs_and_keeps_them_on_failure(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.gcore.origin_ipv4_cidrs = ("203.0.113.0/24",)

    assert gcore_origins.refresh_gcore_origin_cidrs(host.container) == ()
    assert gcore_origins.read_gcore_origin_cidrs(host.container) == ("203.0.113.0/24",)
    assert host.origin_ip_set.applied

    host.origin_ip_set.fail = True
    warnings = gcore_origins.refresh_gcore_origin_cidrs(host.container)

    assert warnings and "回源 IP" in warnings[0]
    assert gcore_origins.read_gcore_origin_cidrs(host.container) == ("203.0.113.0/24",)


def test_apply_origin_snapshot_reloads_the_persisted_ruleset(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    gcore_origins.apply_gcore_origin_snapshot(host.container)

    assert host.origin_ip_set.snapshots == [host.paths.gcore_origin_nft_file]
