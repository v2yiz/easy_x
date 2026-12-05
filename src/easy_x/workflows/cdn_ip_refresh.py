"""Preferred CDN edge-IP refresh and cache loading.

The pure ranking lives in :mod:`easy_x.domain.cdn_ip_pool`; this module owns the IO
around it: sampling candidates, spending the Globalping credit budget, persisting
``/var/lib/easy_x/cloudflare-cdn-ips.json`` and reading it back for subscriptions.
"""

import ipaddress
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import TypeVar, cast

from easy_x.domain.cdn_ip_pool import (
    CandidateEdgeIp,
    CarrierTag,
    HttpProbeSample,
    ScoredEdgeIp,
    SelectedEdgeIp,
    TcpProbeSample,
    evaluate_probe_samples,
    sample_candidates,
    score_edge_ip,
    select_optimized_ips,
)
from easy_x.domain.constants import (
    CDN_IP_CACHE_TTL_SECONDS,
    CDN_OPTIMIZER_CARRIER_ASNS,
    CDN_OPTIMIZER_MIN_SLICED_CANDIDATES,
    CDN_OPTIMIZER_PROBES_PER_CARRIER,
    CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
    CLOUDFLARE_OPTIMIZER_INITIAL_PRECHECK,
    CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES,
    CLOUDFLARE_OPTIMIZER_REGULAR_PRECHECK,
)
from easy_x.domain.errors import CloudApiError, EasyXError
from easy_x.domain.models import SecretStr, State
from easy_x.ports.probe import GlobalpingQuota, HttpProbeRequest, TcpProbeRequest
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_T = TypeVar("_T")
_CACHE_SCHEMA_VERSION = 2
# 每候选 IP 同轮执行 TCP Ping（6 额度）+ HTTPS GET（6 额度）= 12 额度；单运营商切片 4 额度。
_MERGED_CREDITS_PER_IP = 12
_SLICED_CREDITS_PER_IP = 4
_TIER3_REMAINING_FLOOR = 24
# 档位 3 只等“一眼就能重置”的窗口：更长的冷却交给下一次定时器，绝不阻塞进程。
_TIER3_MAX_WAIT_SECONDS = 60
_CARRIER_TAGS = ("CT", "CU", "CM")


@dataclass(frozen=True)
class QuotaLedger:
    """Globalping 额度账本：上一轮花了多少、还剩多少、什么时候重置。

    落盘的唯一用途是下一轮开工前判断额度是否已经恢复，避免先花一个候选的额度
    再发现不够、白跑一轮（见 :func:`refresh_preferred_cdn_ips` 的预检）。

    ``credits_spent`` 是按成功返回的测量请求上限估算的（运营商 × 探针数），实际扣费
    可能更少（某个运营商在线探针不足）或略多（POST 成功后轮询超时也计费），只用于预算
    判断与排障，不当财务对账。
    """

    started_with: int | None
    credits_spent: int
    remaining: int | None
    limit: int | None
    reset_at_utc: str | None


@dataclass(frozen=True)
class PreferredIpCache:
    """One persisted preferred-IP snapshot with its diagnostics and pending carriers."""

    updated_at_utc: str
    ttl_seconds: int
    pending_carriers: tuple[int, ...]
    next_retry_after_utc: str | None
    entries: tuple[SelectedEdgeIp, ...]
    quota: QuotaLedger | None = None


@dataclass(frozen=True)
class IpRefreshReport:
    """Outcome of one refresh: selected nodes, carriers left for later and warnings."""

    entries: tuple[SelectedEdgeIp, ...]
    pending_carriers: tuple[int, ...]
    warnings: tuple[str, ...]
    # 本轮真正探完的运营商：空表示没有任何新样本，调用方不得把它当成“刷新成功”。
    updated_carriers: tuple[int, ...] = ()
    quota: QuotaLedger | None = None


def _optional_float(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _parse_utc(text: str | None) -> datetime | None:
    if text is None:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def read_preferred_ip_cache(container: ServiceContainer) -> PreferredIpCache | None:
    """Parse the preferred-IP cache; None when it is absent, corrupt or empty."""
    path = container.paths.cloudflare_cdn_ips_file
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
            p50_ms = float(item["p50_ms"])
            p90_ms = float(item["p90_ms"])
            loss_ratio = float(item["loss_ratio"])
            ttfb_ms = _optional_float(item.get("ttfb_ms"))
            bandwidth_mbps = _optional_float(item.get("bandwidth_mbps"))
            # 兼容 schema v1 旧缓存：旧 score_ms 是毫秒（越小越好），不能直接当 0-100 综合分；
            # 按新公式重算为 0-100（越大越好），避免兜底沿用旧缓存时 slot 顺序反转。
            if "score" not in item and "score_ms" not in item:
                continue
            if "score" in item:
                score = float(item["score"])
            else:
                recomputed = score_edge_ip(
                    p50_ms=p50_ms,
                    p90_ms=p90_ms,
                    loss_ratio=loss_ratio,
                    ttfb_ms=ttfb_ms,
                    bandwidth_mbps=bandwidth_mbps,
                )
                if recomputed is None:
                    continue
                score = recomputed
            entries.append(
                SelectedEdgeIp(
                    ip=ip,
                    pop=str(item.get("pop", "")),
                    carrier_asn=int(item["carrier_asn"]),
                    carrier_tag=cast(CarrierTag, tag),
                    slot=int(item["slot"]),
                    p50_ms=p50_ms,
                    p90_ms=p90_ms,
                    loss_ratio=loss_ratio,
                    score=score,
                    ttfb_ms=ttfb_ms,
                    bandwidth_mbps=bandwidth_mbps,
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
        ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else CDN_IP_CACHE_TTL_SECONDS
    )
    raw_quota = document.get("quota")
    quota: QuotaLedger | None = None
    if isinstance(raw_quota, Mapping):
        reset_at = raw_quota.get("reset_at_utc")
        quota = QuotaLedger(
            started_with=_int_or_none(raw_quota.get("started_with")),
            credits_spent=_int_or_none(raw_quota.get("credits_spent")) or 0,
            remaining=_int_or_none(raw_quota.get("remaining")),
            limit=_int_or_none(raw_quota.get("limit")),
            reset_at_utc=reset_at if isinstance(reset_at, str) else None,
        )
    return PreferredIpCache(
        updated_at_utc=str(document.get("updated_at_utc", "")),
        ttl_seconds=ttl_seconds,
        pending_carriers=pending,
        next_retry_after_utc=retry if isinstance(retry, str) else None,
        entries=tuple(entries),
        quota=quota,
    )


def write_preferred_ip_cache(
    container: ServiceContainer,
    entries: tuple[SelectedEdgeIp, ...],
    pending_carriers: tuple[int, ...],
    *,
    next_retry_after_utc: str | None = None,
    updated_at_utc: str | None = None,
    quota: QuotaLedger | None = None,
) -> PreferredIpCache:
    """Atomically persist a preferred-IP snapshot and return the cache it represents.

    ``updated_at_utc`` 默认取当前时间；本轮一个运营商都没探完时调用方会传旧值，
    让 TTL 照常过期告警，而不是把一次失败的刷新伪装成“刚刚更新”。
    """
    cache = PreferredIpCache(
        updated_at_utc=(
            updated_at_utc
            if updated_at_utc is not None
            else container.clock.now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
        ttl_seconds=CDN_IP_CACHE_TTL_SECONDS,
        pending_carriers=tuple(pending_carriers),
        next_retry_after_utc=next_retry_after_utc,
        entries=tuple(entries),
        quota=quota,
    )
    payload = json.dumps(
        {
            "schema_version": _CACHE_SCHEMA_VERSION,
            "updated_at_utc": cache.updated_at_utc,
            "ttl_seconds": cache.ttl_seconds,
            "pending_carriers": list(cache.pending_carriers),
            "next_retry_after_utc": cache.next_retry_after_utc,
            "quota": None if cache.quota is None else asdict(cache.quota),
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
                    "ttfb_ms": entry.ttfb_ms,
                    "bandwidth_mbps": entry.bandwidth_mbps,
                    "score": entry.score,
                }
                for entry in cache.entries
            ],
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    container.fs.write_atomic(
        container.paths.cloudflare_cdn_ips_file,
        (payload + "\n").encode("utf-8"),
        mode=0o600,
    )
    return cache


def load_preferred_cdn_endpoints(
    container: ServiceContainer,
    state: State,
    *,
    on_warning: Callable[[str], None] | None = None,
) -> tuple[tuple[str, str], ...]:
    """``(node_name, ip)`` pairs from the cache; stale caches warn but never degrade."""
    cache = read_preferred_ip_cache(container)
    if cache is None or state.cf_node_prefix is None:
        return ()
    updated = _parse_utc(cache.updated_at_utc)
    now = container.clock.now_utc()
    stale = updated is None or (now - updated).total_seconds() > cache.ttl_seconds
    if stale and on_warning is not None:
        on_warning(
            "Cloudflare 优选缓存已过期，请检查 easy_x-cloudflare-ip-refresh.timer；"
            "仍沿用现有节点，不做降级"
        )
    # 同一个 IP 可能同时登上两家运营商的榜：去重后节点名顺延，避免客户端出现重复节点。
    ips = tuple(dict.fromkeys(entry.ip for entry in cache.entries))
    return tuple(
        (f"{state.cf_node_prefix}{index}", ip)
        for index, ip in enumerate(ips, start=1)
    )


def build_candidate_pool(
    container: ServiceContainer,
    *,
    sni: str,
    previous_ips: Sequence[str] = (),
    max_candidates: int | None = None,
) -> tuple[CandidateEdgeIp, ...]:
    """Sample Cloudflare official CIDRs, keep historical winners and precheck TLS+H2."""
    if max_candidates is not None:
        target = max_candidates
        precheck = max(target, (target * 3) // 2)
    elif previous_ips:
        target = CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES
        precheck = CLOUDFLARE_OPTIMIZER_REGULAR_PRECHECK
    else:
        target = CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES
        precheck = CLOUDFLARE_OPTIMIZER_INITIAL_PRECHECK
    official = container.cloudflare.fetch_official_ipv4_cidrs()
    rotation = int(container.clock.now_utc().timestamp() // 7200)
    sampled = sample_candidates(
        official,
        previous_ips=previous_ips,
        rotation_seed=rotation,
        max_candidates=precheck,
    )
    if not sampled:
        return ()
    by_ip = {candidate.ip: candidate for candidate in sampled}
    verified = container.cloudflare.filter_tls_h2_candidates(
        tuple(by_ip), sni=sni, limit=target
    )
    return tuple(by_ip[ip] for ip in verified if ip in by_ip)


def refresh_preferred_cdn_ips(
    container: ServiceContainer,
    *,
    token: SecretStr | None = None,
    on_step: Callable[[str], None] | None = None,
    sni: str | None = None,
    max_candidates: int | None = None,
) -> IpRefreshReport:
    """Probe China-mainland carriers (TCP + HTTPS) within the hourly budget and persist top-N.

    Every probed candidate gets both a TCP ping (p50/p90/loss) and an HTTPS GET (status +
    TTFB) in the same round so all dimensions enter :func:`evaluate_probe_samples` together.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    with container.lock.acquire(container.paths.preferred_ip_refresh_lock):
        store = StateStore(container.fs, container.paths)
        token = token if token is not None else store.load_globalping_token()
        if token is None:
            return IpRefreshReport((), (), ("缺少 Globalping Token，已保留现有缓存",))
        previous = read_preferred_ip_cache(container)
        try:
            if not sni:
                raise EasyXError("Cloudflare 优选缺少节点域名 SNI")
            resolved_sni: str = sni
            prior_ips = (
                tuple(dict.fromkeys(entry.ip for entry in previous.entries))
                if previous is not None
                else ()
            )
            candidates = build_candidate_pool(
                container, sni=resolved_sni, previous_ips=prior_ips, max_candidates=max_candidates
            )
        except (EasyXError, OSError) as exc:
            kept = () if previous is None else previous.entries
            return IpRefreshReport(
                kept, (), (f"刷新 Cloudflare 优选 IP 失败（{exc}），已保留现有缓存",)
            )
        if not candidates:
            kept = () if previous is None else previous.entries
            return IpRefreshReport(kept, (), ("Cloudflare 候选 IP 池为空，已保留现有缓存",))
        # 预检（不花额度）之后、花额度之前先看上一轮账本：额度未恢复时直接不启动，
        # 否则只会先花掉一个候选的额度再发现不够。只在 reset 时点已知且未到时拦住，
        # 避免账本陈旧就把人永久挡在外面。
        budget = len(candidates) * _MERGED_CREDITS_PER_IP
        ledger = None if previous is None else previous.quota
        reset_at = None if ledger is None else _parse_utc(ledger.reset_at_utc)
        if (
            ledger is not None
            and ledger.remaining is not None
            and ledger.remaining < budget
            and reset_at is not None
            and container.clock.now_utc() < reset_at
        ):
            return IpRefreshReport(
                () if previous is None else previous.entries,
                () if previous is None else previous.pending_carriers,
                (
                    "上一轮结束时 Globalping 剩余额度 "
                    f"{ledger.remaining}，不足本轮预算 {budget}（{len(candidates)} 个候选 × "
                    f"{_MERGED_CREDITS_PER_IP}）；本轮未启动，额度预计 {ledger.reset_at_utc} 重置；"
                    "急用可加 --candidates <N> 缩小本轮规模（预算 = N × "
                    f"{_MERGED_CREDITS_PER_IP}）",
                ),
                quota=ledger,
            )
        pop_by_ip = {candidate.ip: candidate.pop for candidate in candidates}
        samples: list[TcpProbeSample] = []
        http_samples: list[HttpProbeSample] = []
        completed: set[int] = set()
        quota = GlobalpingQuota(remaining=None, limit=None, reset_seconds=None)
        credits_spent = 0
        started_with: int | None = None
        failure: str | None = None

        def run_measurement(
            call: Callable[[], tuple[Sequence[_T], GlobalpingQuota]],
            sink: list[_T],
        ) -> bool:
            """Spend one measurement, waiting out a short reset window once; False stops."""
            nonlocal quota, failure
            for attempt in (0, 1):
                try:
                    batch, reported = call()
                except (EasyXError, OSError) as exc:
                    failure = str(exc)
                    exc_reset = exc.retry_after_seconds if isinstance(exc, CloudApiError) else None
                    if exc_reset is not None and exc_reset >= 0:
                        quota = GlobalpingQuota(
                            remaining=quota.remaining,
                            limit=quota.limit,
                            reset_seconds=exc_reset,
                        )
                        if attempt == 0 and exc_reset <= _TIER3_MAX_WAIT_SECONDS:
                            # 窗口马上重置：等完这一小段再试一次，不让整轮任务直接挂掉。
                            # 只认本次异常给的窗口：上一次成功探测留下的 reset 与本轮错误无关。
                            container.clock.sleep(exc_reset + 1)
                            continue
                    return False
                sink.extend(batch)
                quota = reported
                failure = None
                return True
            return False

        def measure_candidate(
            target_ip: str, *, carrier_asns: tuple[int, ...] = CDN_OPTIMIZER_CARRIER_ASNS
        ) -> bool:
            nonlocal credits_spent, started_with
            cost = len(carrier_asns) * CDN_OPTIMIZER_PROBES_PER_CARRIER
            tcp_ok = run_measurement(
                lambda: container.globalping.measure_tcp(
                    TcpProbeRequest(target_ip=target_ip, carrier_asns=carrier_asns),
                    token=token,
                ),
                samples,
            )
            if not tcp_ok:
                return False
            credits_spent += cost
            http_ok = run_measurement(
                lambda: container.globalping.measure_http(
                    HttpProbeRequest(
                        target_ip=target_ip, host=resolved_sni, carrier_asns=carrier_asns
                    ),
                    token=token,
                ),
                http_samples,
            )
            if http_ok:
                credits_spent += cost
            if started_with is None and quota.remaining is not None:
                # 用首个带额度的上报值倒推本轮起点：首次测量缺额度头时不会算偏，
                # 中途碰上窗口重置也不会把起点算成假的。
                started_with = quota.remaining + credits_spent
            return http_ok

        index = 0
        waits = 0
        while index < len(candidates):
            if not measure_candidate(candidates[index].ip):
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
            completed = set(CDN_OPTIMIZER_CARRIER_ASNS)
        order = (
            list(
                dict.fromkeys(
                    [
                        *(() if previous is None else previous.pending_carriers),
                        *CDN_OPTIMIZER_CARRIER_ASNS,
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
            if slice_budget <= 0 or index + slice_budget < CDN_OPTIMIZER_MIN_SLICED_CANDIDATES:
                break
            probed = 0
            for candidate in candidates[index : index + slice_budget]:
                if not measure_candidate(candidate.ip, carrier_asns=(asn,)):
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
        scored = dict(
            evaluate_probe_samples(
                samples,
                pop_by_ip=pop_by_ip,
                http_samples=http_samples,
            )
        )
        for asn in CDN_OPTIMIZER_CARRIER_ASNS:
            if asn in completed and scored.get(asn):
                continue
            completed.discard(asn)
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
                        score=entry.score,
                        ttfb_ms=entry.ttfb_ms,
                        bandwidth_mbps=entry.bandwidth_mbps,
                    )
                    for entry in old
                )
        selected = select_optimized_ips(scored)
        pending = tuple(
            asn for asn in CDN_OPTIMIZER_CARRIER_ASNS if asn not in completed
        )
        reason = degraded
        if reason is None and pending:
            reason = f"额度不足、候选尾部过短或无达标节点（remaining={quota.remaining}）"
        now_utc = container.clock.now_utc()
        reset_at_utc = (
            None
            if quota.reset_seconds is None
            else (now_utc + timedelta(seconds=quota.reset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        ledger = QuotaLedger(
            started_with=started_with,
            credits_spent=credits_spent,
            remaining=quota.remaining,
            limit=quota.limit,
            reset_at_utc=reset_at_utc,
        )
        # 冷却窗口已知时把重试时点同时落盘并写进告警：定时器回 journal、人工跑命令回终端，
        # 两种路径都能看到下一轮什么时候才真的有额度。
        retry_after = None if reason is None else reset_at_utc
        if reason is None:
            warnings: tuple[str, ...] = ()
        else:
            # pending 为空时不能拼“未完成运营商：”，否则告警会带一串空列表和无效的“优先补齐”。
            part = (
                "已保留现有缓存 / 仅更新已完成运营商；"
                f"未完成运营商：{'、'.join(str(asn) for asn in pending)}；将在下一轮优先补齐"
                if pending
                else "三家运营商均已探完，剩余候选留待下一轮；已更新全部运营商"
            )
            warnings = (
                f"Cloudflare 优选 IP 刷新未完整完成（{reason}），{part}"
                + (f"；Globalping 额度预计 {retry_after} 重置" if retry_after else ""),
            )
        if not selected:
            kept = () if previous is None else previous.entries
            return IpRefreshReport(
                kept,
                pending,
                (
                    *warnings,
                    "未选出可用节点，已保留现有缓存" if kept else "未选出可用节点",
                ),
                quota=ledger,
            )
        write_preferred_ip_cache(
            container,
            selected,
            pending,
            next_retry_after_utc=retry_after,
            updated_at_utc=None if completed or previous is None else previous.updated_at_utc,
            quota=ledger,
        )
        return IpRefreshReport(
            tuple(selected),
            pending,
            warnings,
            tuple(asn for asn in CDN_OPTIMIZER_CARRIER_ASNS if asn in completed),
            quota=ledger,
        )
