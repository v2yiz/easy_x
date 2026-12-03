"""Gcore preferred edge-IP refresh and cache loading.

The pure ranking lives in :mod:`easy_x.domain.gcore_ip_pool`; this module owns the IO
around it: sampling candidates, spending the Globalping credit budget, persisting
``/var/lib/easy_x/gcore-cdn-ips.json`` and reading it back for subscriptions.
"""

import ipaddress
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import cast

from easy_x.domain.constants import (
    GCORE_IP_CACHE_TTL_SECONDS,
    GCORE_OPTIMIZER_CARRIER_ASNS,
    GCORE_OPTIMIZER_MIN_SLICED_CANDIDATES,
)
from easy_x.domain.errors import EasyXError
from easy_x.domain.gcore_ip_pool import (
    CARRIER_LABELS,
    CandidateEdgeIp,
    CarrierTag,
    ScoredEdgeIp,
    SelectedEdgeIp,
    TcpProbeSample,
    evaluate_probe_samples,
    parse_geofeed_csv,
    sample_slash24_candidates,
    select_optimized_ips,
)
from easy_x.domain.models import SecretStr, State
from easy_x.ports.probe import GlobalpingQuota, TcpProbeRequest
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_CACHE_SCHEMA_VERSION = 1
_MERGED_CREDITS_PER_IP = 6
_SLICED_CREDITS_PER_IP = 2
_TIER3_REMAINING_FLOOR = 12
# 档位 3 只等“一眼就能重置”的窗口：更长的冷却交给下一次定时器，绝不阻塞进程。
_TIER3_MAX_WAIT_SECONDS = 60
_CARRIER_TAGS = ("CT", "CU", "CM")


@dataclass(frozen=True)
class GcoreCdnCache:
    """One persisted preferred-IP snapshot with its diagnostics and pending carriers."""

    updated_at_utc: str
    ttl_seconds: int
    pending_carriers: tuple[int, ...]
    next_retry_after_utc: str | None
    entries: tuple[SelectedEdgeIp, ...]


@dataclass(frozen=True)
class GcoreIpRefreshReport:
    """Outcome of one refresh: selected nodes, carriers left for later and warnings."""

    entries: tuple[SelectedEdgeIp, ...]
    pending_carriers: tuple[int, ...]
    warnings: tuple[str, ...]
    # 本轮真正探完的运营商：空表示没有任何新样本，调用方不得把它当成“刷新成功”。
    updated_carriers: tuple[int, ...] = ()


def read_gcore_cdn_cache(container: ServiceContainer) -> GcoreCdnCache | None:
    """Parse the preferred-IP cache; None when it is absent, corrupt or empty."""
    path = container.paths.gcore_cdn_ips_file
    if not container.fs.exists(path):
        return None
    try:
        document: object = json.loads(container.fs.read_text(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(document, Mapping):
        return None
    raw_entries = document.get("entries")
    if not isinstance(raw_entries, list):
        return None
    entries: list[SelectedEdgeIp] = []
    for item in raw_entries:
        if not isinstance(item, Mapping):
            continue
        try:
            ip = str(ipaddress.IPv4Address(str(item["ip"])))
            tag = item["carrier_tag"]
            if not isinstance(tag, str) or tag not in _CARRIER_TAGS:
                continue
            entries.append(
                SelectedEdgeIp(
                    ip=ip,
                    pop=str(item.get("pop", "")),
                    carrier_asn=int(item["carrier_asn"]),
                    carrier_tag=cast(CarrierTag, tag),
                    slot=int(item["slot"]),
                    p50_ms=float(item["p50_ms"]),
                    p90_ms=float(item["p90_ms"]),
                    loss_ratio=float(item["loss_ratio"]),
                    score_ms=float(item["score_ms"]),
                )
            )
        except (KeyError, TypeError, ValueError):
            continue
    if not entries:
        return None
    raw_pending = document.get("pending_carriers")
    pending = tuple(
        int(asn)
        for asn in (raw_pending if isinstance(raw_pending, list) else ())
        if isinstance(asn, int) and not isinstance(asn, bool)
    )
    retry = document.get("next_retry_after_utc")
    ttl = document.get("ttl_seconds")
    ttl_seconds = (
        ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else GCORE_IP_CACHE_TTL_SECONDS
    )
    return GcoreCdnCache(
        updated_at_utc=str(document.get("updated_at_utc", "")),
        ttl_seconds=ttl_seconds,
        pending_carriers=pending,
        next_retry_after_utc=retry if isinstance(retry, str) else None,
        entries=tuple(entries),
    )


def write_gcore_cdn_cache(
    container: ServiceContainer,
    entries: tuple[SelectedEdgeIp, ...],
    pending_carriers: tuple[int, ...],
    *,
    next_retry_after_utc: str | None = None,
    updated_at_utc: str | None = None,
) -> GcoreCdnCache:
    """Atomically persist a preferred-IP snapshot and return the cache it represents.

    ``updated_at_utc`` 默认取当前时间；本轮一个运营商都没探完时调用方会传旧值，
    让 TTL 照常过期告警，而不是把一次失败的刷新伪装成“刚刚更新”。
    """
    cache = GcoreCdnCache(
        updated_at_utc=(
            updated_at_utc
            if updated_at_utc is not None
            else container.clock.now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
        ttl_seconds=GCORE_IP_CACHE_TTL_SECONDS,
        pending_carriers=tuple(pending_carriers),
        next_retry_after_utc=next_retry_after_utc,
        entries=tuple(entries),
    )
    payload = json.dumps(
        {
            "schema_version": _CACHE_SCHEMA_VERSION,
            "updated_at_utc": cache.updated_at_utc,
            "ttl_seconds": cache.ttl_seconds,
            "pending_carriers": list(cache.pending_carriers),
            "next_retry_after_utc": cache.next_retry_after_utc,
            "entries": [
                {
                    "ip": entry.ip,
                    "pop": entry.pop,
                    "carrier_asn": entry.carrier_asn,
                    "carrier_tag": entry.carrier_tag,
                    "slot": entry.slot,
                    "p50_ms": entry.p50_ms,
                    "p90_ms": entry.p90_ms,
                    "loss_ratio": entry.loss_ratio,
                    "score_ms": entry.score_ms,
                }
                for entry in cache.entries
            ],
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    container.fs.write_atomic(
        container.paths.gcore_cdn_ips_file, (payload + "\n").encode("utf-8"), mode=0o600
    )
    return cache


def load_gcore_cdn_endpoints(
    container: ServiceContainer,
    state: State,
    *,
    on_warning: Callable[[str], None] | None = None,
) -> tuple[tuple[str, str], ...]:
    """``(node_name, ip)`` pairs from the cache; stale caches warn but never degrade."""
    cache = read_gcore_cdn_cache(container)
    if cache is None or state.cf_node_prefix is None:
        return ()
    try:
        updated = datetime.strptime(cache.updated_at_utc, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        updated = None
    now = container.clock.now_utc()
    stale = updated is None or (now - updated).total_seconds() > cache.ttl_seconds
    if stale and on_warning is not None:
        on_warning(
            "Gcore 优选缓存已过期，请检查 easy_x-gcore-ip-refresh.timer；"
            "仍沿用现有节点，不做降级"
        )
    return tuple(
        (f"{state.cf_node_prefix}{CARRIER_LABELS[entry.carrier_tag]}{entry.slot}", entry.ip)
        for entry in cache.entries
    )


def build_candidate_pool(container: ServiceContainer) -> tuple[CandidateEdgeIp, ...]:
    """Sample deterministic ``/24`` representatives from the official Gcore sources."""
    geofeed = parse_geofeed_csv(container.gcore.fetch_geofeed_csv())
    origin_list = container.gcore.fetch_origin_ip_list()
    return sample_slash24_candidates(
        geofeed,
        cdn_ipv4_cidrs=origin_list.ipv4_cidrs,
        cdn_host_ips=container.gcore.fetch_public_edge_ips(),
    )


def refresh_gcore_cdn_ips(
    container: ServiceContainer,
    *,
    token: SecretStr | None = None,
    on_step: Callable[[str], None] | None = None,
) -> GcoreIpRefreshReport:
    """Probe China-mainland carriers within the hourly credit budget and persist the top-N.

    The budget is read from ``GlobalpingQuota`` after every measurement: a full round is
    probed while credits are plentiful, then single-carrier slices run for the rest of the
    candidates as long as the merged prefix plus that tail still cover
    ``GCORE_OPTIMIZER_MIN_SLICED_CANDIDATES`` entries. Carriers that cannot be probed keep
    their old cache entries and are written to ``pending_carriers``; no partial carrier
    result is ever persisted, and a round where nothing completes keeps the previous
    ``updated_at_utc`` so the 24h TTL warning still fires.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    store = StateStore(container.fs, container.paths)
    token = token if token is not None else store.load_globalping_token()
    if token is None:
        return GcoreIpRefreshReport((), (), ("缺少 Globalping Token，已保留现有缓存",))
    previous = read_gcore_cdn_cache(container)
    try:
        candidates = build_candidate_pool(container)
    except (EasyXError, OSError) as exc:
        kept = () if previous is None else previous.entries
        return GcoreIpRefreshReport(
            kept, (), (f"刷新 Gcore 优选 IP 失败（{exc}），已保留现有缓存",)
        )
    if not candidates:
        kept = () if previous is None else previous.entries
        return GcoreIpRefreshReport(kept, (), ("Gcore 候选 IP 池为空，已保留现有缓存",))
    pop_by_ip = {candidate.ip: candidate.pop for candidate in candidates}
    samples: list[TcpProbeSample] = []
    completed: set[int] = set()
    quota = GlobalpingQuota(remaining=None, limit=None, reset_seconds=None)
    failure: str | None = None

    def measure(request: TcpProbeRequest) -> bool:
        """Spend one measurement, waiting out a short reset window once; False stops the round."""
        nonlocal quota, failure
        for attempt in (0, 1):
            try:
                batch, reported = container.globalping.measure_tcp(request, token=token)
            except (EasyXError, OSError) as exc:
                failure = str(exc)
                reset = quota.reset_seconds
                if attempt == 0 and reset is not None and reset <= _TIER3_MAX_WAIT_SECONDS:
                    # 窗口马上重置：等完这一小段再试一次，不让整轮任务直接挂掉。
                    container.clock.sleep(reset + 1)
                    continue
                return False
            samples.extend(batch)
            quota = reported
            failure = None
            return True
        return False

    index = 0
    waits = 0
    while index < len(candidates):
        if not measure(TcpProbeRequest(target_ip=candidates[index].ip)):
            break
        index += 1
        notify(f"已合并探测 {index}/{len(candidates)} 个候选 IP（剩余额度 {quota.remaining}）")
        remaining = quota.remaining
        if remaining is None or remaining >= _MERGED_CREDITS_PER_IP * (
            len(candidates) - index
        ):
            continue
        reset = quota.reset_seconds
        # 档位 3：窗口马上重置就等一次再续（有界），否则立即收手，绝不长阻塞。
        if waits < 1 and reset is not None and reset <= _TIER3_MAX_WAIT_SECONDS:
            waits += 1
            container.clock.sleep(reset + 1)
            quota = GlobalpingQuota(remaining=None, limit=quota.limit, reset_seconds=None)
            continue
        break
    if failure is None and index == len(candidates):
        completed = set(GCORE_OPTIMIZER_CARRIER_ASNS)
    order = (
        list(
            dict.fromkeys(
                [
                    *(() if previous is None else previous.pending_carriers),
                    *GCORE_OPTIMIZER_CARRIER_ASNS,
                ]
            )
        )
        if failure is None and index < len(candidates)
        else []
    )
    for asn in order:
        remaining = quota.remaining
        if remaining is not None and remaining < _SLICED_CREDITS_PER_IP:
            break
        # 预算按“候选条数”计：已合并探完的前 index 个不再重复消耗额度。
        slice_budget = (
            len(candidates) - index
            if remaining is None
            else min(len(candidates) - index, remaining // _SLICED_CREDITS_PER_IP)
        )
        # 门槛看累计覆盖而不是尾部长度：合并段已探完的前 index 个同样计入该运营商的样本，
        # 尾部不足 6 个时继续补完，而不是把这一轮已花掉的额度整笔作废。
        if slice_budget <= 0 or index + slice_budget < GCORE_OPTIMIZER_MIN_SLICED_CANDIDATES:
            break
        probed = 0
        for candidate in candidates[index : index + slice_budget]:
            if not measure(TcpProbeRequest(target_ip=candidate.ip, carrier_asns=(asn,))):
                break
            probed += 1
        if probed < slice_budget:
            # 只跑了一半的运营商不落残缺结果：保留旧缓存，交给下一轮补齐。
            break
        completed.add(asn)
        notify(f"已完成 {asn} 运营商切片探测（剩余额度 {quota.remaining}）")
    degraded = failure
    remaining = quota.remaining
    if (
        degraded is None
        and index < len(candidates)
        and remaining is not None
        and remaining < _TIER3_REMAINING_FLOOR
    ):
        degraded = f"Globalping 额度耗尽（remaining={remaining}）"
    scored = dict(evaluate_probe_samples(samples, pop_by_ip=pop_by_ip))
    for asn in GCORE_OPTIMIZER_CARRIER_ASNS:
        if asn in completed:
            continue
        scored.pop(asn, None)
        old = () if previous is None else tuple(
            entry for entry in previous.entries if entry.carrier_asn == asn
        )
        if old:
            scored[asn] = tuple(
                ScoredEdgeIp(
                    ip=entry.ip,
                    pop=entry.pop,
                    carrier_asn=entry.carrier_asn,
                    p50_ms=entry.p50_ms,
                    p90_ms=entry.p90_ms,
                    loss_ratio=entry.loss_ratio,
                    score_ms=entry.score_ms,
                )
                for entry in old
            )
    selected = select_optimized_ips(scored)
    pending = tuple(
        asn for asn in GCORE_OPTIMIZER_CARRIER_ASNS if asn not in completed
    )
    reason = degraded
    if reason is None and pending:
        reason = f"额度不足或候选尾部过短（remaining={quota.remaining}）"
    # 冷却窗口已知时把重试时点落盘：下一次 2h 定时器与人工排查都能据此判断何时再跑。
    retry_after = None
    if reason is not None and quota.reset_seconds is not None:
        retry_after = (
            container.clock.now_utc() + timedelta(seconds=quota.reset_seconds)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    warnings = (
        ()
        if reason is None
        else (
            f"Gcore 优选 IP 刷新未完整完成（{reason}），已保留现有缓存 / 仅更新已完成运营商；"
            f"未完成运营商：{'、'.join(str(asn) for asn in pending)}；将在下一轮优先补齐",
        )
    )
    if not selected:
        kept = () if previous is None else previous.entries
        return GcoreIpRefreshReport(
            kept,
            pending,
            (
                *warnings,
                "未选出可用节点，已保留现有缓存" if kept else "未选出可用节点",
            ),
        )
    write_gcore_cdn_cache(
        container,
        selected,
        pending,
        next_retry_after_utc=retry_after,
        updated_at_utc=None if completed or previous is None else previous.updated_at_utc,
    )
    return GcoreIpRefreshReport(
        tuple(selected),
        pending,
        warnings,
        tuple(asn for asn in GCORE_OPTIMIZER_CARRIER_ASNS if asn in completed),
    )
