"""Pure CDN edge-IP optimisation: candidate sampling, scoring and deterministic top-N.

Zero IO, zero clock and zero network: every input arrives as text or as probe samples, so
the whole selection is reproducible in tests. Only the standard library and
``domain.constants`` are used.
"""

import ipaddress
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import zip_longest
from typing import Literal

from easy_x.domain.constants import (
    CDN_OPTIMIZER_BANDWIDTH_CAP_MBPS,
    CDN_OPTIMIZER_CARRIER_ASNS,
    CDN_OPTIMIZER_MAX_LOSS_RATIO,
    CDN_OPTIMIZER_MIN_BANDWIDTH_MBPS,
    CDN_OPTIMIZER_PER_CARRIER_LIMIT,
    CDN_OPTIMIZER_PROBE_COUNTRY,
    CLOUDFLARE_EXCLUDED_EGRESS_CIDRS,
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
    CLOUDFLARE_PREFERRED_CIDRS,
)
from easy_x.domain.errors import ValidationError

CarrierTag = Literal["CT", "CU", "CM"]

# 客户端展示用中文名：节点名与诊断输出共用，避免两处各写一份映射。
CARRIER_LABELS: Mapping[CarrierTag, str] = {"CT": "电信", "CU": "联通", "CM": "移动"}

_CT_ASN, _CU_ASN, _CM_ASN = CDN_OPTIMIZER_CARRIER_ASNS
_CARRIER_TAGS: Mapping[int, CarrierTag] = {_CT_ASN: "CT", _CU_ASN: "CU", _CM_ASN: "CM"}


def fixed_cdn_endpoints(prefix: str) -> tuple[tuple[str, str], ...]:
    """The fixed ``(node_name, domain)`` Cloudflare edge endpoints baked into mode 3."""
    return tuple(
        (f"{prefix}-{suffix}", domain) for suffix, domain in CLOUDFLARE_FIXED_EDGE_ENDPOINTS
    )


def preferred_node_names(
    prefix: str, *, per_carrier_limit: int = CDN_OPTIMIZER_PER_CARRIER_LIMIT
) -> tuple[str, ...]:
    """Every dynamic or fixed CDN node name mode 3 can render at most.

    The dynamic names come from the preferred-IP cache and the fixed names come from
    :data:`CLOUDFLARE_FIXED_EDGE_ENDPOINTS`, so the subscription editor has to know them
    all up front: a same-named external node would collide.
    """
    total = len(CDN_OPTIMIZER_CARRIER_ASNS) * per_carrier_limit
    dynamic = tuple(f"{prefix}{index}" for index in range(1, total + 1))
    fixed = tuple(name for name, _domain in fixed_cdn_endpoints(prefix))
    return (*dynamic, *fixed)


@dataclass(frozen=True)
class TcpProbeSample:
    """Aggregated TCP probe result from one China-mainland vantage point.

    Lives in the domain layer because :func:`evaluate_probe_samples` is a pure function;
    the probe port re-uses this type instead of declaring a second sample shape.
    """

    target_ip: str
    carrier_asn: int
    probe_city: str
    probe_country: str
    rtts_ms: tuple[float, ...]
    loss_ratio: float


@dataclass(frozen=True)
class HttpProbeSample:
    """Aggregated HTTPS GET probe result from one China-mainland vantage point.

    ``bandwidth_mbps`` is reserved for future measured-bandwidth sources (Globalping
    measurements leave it ``None``).
    """

    target_ip: str
    carrier_asn: int
    probe_city: str
    probe_country: str
    http_ok: bool
    ttfb_ms: float | None = None
    bandwidth_mbps: float | None = None


@dataclass(frozen=True)
class CandidateEdgeIp:
    """One representative edge IP for a ``/24`` inside the Cloudflare edge prefix space."""

    ip: str
    cidr24: str
    pop: str


@dataclass(frozen=True)
class ScoredEdgeIp:
    """One probed ``(carrier, ip)`` pair; eliminated candidates never reach here."""

    ip: str
    pop: str
    carrier_asn: int
    p50_ms: float
    p90_ms: float
    loss_ratio: float
    score: float
    ttfb_ms: float | None = None
    bandwidth_mbps: float | None = None


@dataclass(frozen=True)
class SelectedEdgeIp:
    """One IP that won a per-carrier slot under pure ranking."""

    ip: str
    pop: str
    carrier_asn: int
    carrier_tag: CarrierTag
    slot: int
    p50_ms: float
    p90_ms: float
    loss_ratio: float
    score: float
    ttfb_ms: float | None = None
    bandwidth_mbps: float | None = None


def sample_candidates(
    official_ipv4_cidrs: Sequence[str],
    *,
    preferred_cidrs: Sequence[tuple[str, str]] = CLOUDFLARE_PREFERRED_CIDRS,
    excluded_cidrs: Sequence[str] = CLOUDFLARE_EXCLUDED_EGRESS_CIDRS,
    previous_ips: Sequence[str] = (),
    rotation_seed: int = 0,
    max_candidates: int = CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
) -> tuple[CandidateEdgeIp, ...]:
    """Intersect known preferred Cloudflare subnets with official CIDRs, then round-robin."""
    if max_candidates <= 0:
        return ()
    official_nets: list[ipaddress.IPv4Network] = []
    for raw in official_ipv4_cidrs:
        try:
            official_nets.append(ipaddress.IPv4Network(raw, strict=False))
        except ValueError:
            continue
    if not official_nets:
        return ()
    excluded_nets = tuple(ipaddress.IPv4Network(raw, strict=False) for raw in excluded_cidrs)
    selected: list[CandidateEdgeIp] = []
    seen_ips: set[str] = set()
    seen_slash24: set[str] = set()
    for raw_ip in previous_ips:
        if len(selected) >= max_candidates:
            break
        try:
            addr = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        ip_text = str(addr)
        if ip_text in seen_ips:
            continue
        if not any(addr in net for net in official_nets) or any(
            addr in net for net in excluded_nets
        ):
            continue
        cidr24 = str(ipaddress.IPv4Network((int(addr) & 0xFFFFFF00, 24)))
        seen_ips.add(ip_text)
        seen_slash24.add(cidr24)
        selected.append(CandidateEdgeIp(ip=ip_text, cidr24=cidr24, pop="KEEP"))
    active_blocks: list[tuple[str, ipaddress.IPv4Network]] = []
    seen_blocks: set[str] = set()
    for seed_cidr, tier in preferred_cidrs:
        seed_net = ipaddress.IPv4Network(seed_cidr, strict=False)
        for official_net in official_nets:
            if not seed_net.overlaps(official_net):
                continue
            finer = seed_net if seed_net.prefixlen >= official_net.prefixlen else official_net
            if any(finer.subnet_of(excluded) for excluded in excluded_nets):
                continue
            key = str(finer)
            if key not in seen_blocks:
                seen_blocks.add(key)
                active_blocks.append((tier, finer))
    if not active_blocks:
        for official_net in official_nets:
            if not any(official_net.subnet_of(excluded) for excluded in excluded_nets):
                active_blocks.append(("CF", official_net))
    buckets: list[list[CandidateEdgeIp]] = []
    host_offset = 10 + (rotation_seed % 5)
    for tier, block in active_blocks:
        bucket: list[CandidateEdgeIp] = []
        if block.prefixlen >= 24:
            addr = next(block.hosts(), block.network_address)
            # 粗粒度排除段已在上面的 subnet_of 拦住：这里再按单 IP 校一次，
            # 将来加入 /25–/32 粒度的排除段也不会被这个分支绕过。
            if any(addr in excluded for excluded in excluded_nets):
                continue
            cidr24 = str(block.supernet(new_prefix=24)) if block.prefixlen > 24 else str(block)
            bucket.append(CandidateEdgeIp(ip=str(addr), cidr24=cidr24, pop=tier))
        else:
            slash24_count = 1 << (24 - block.prefixlen)
            take = min(slash24_count, max_candidates)
            step = max(1, slash24_count // take)
            base_int = int(block.network_address)
            for slot in range(take):
                idx = (rotation_seed + slot * step) % slash24_count
                net_int = base_int + (idx << 8)
                ip_addr = ipaddress.IPv4Address(net_int + host_offset)
                if any(ip_addr in excluded for excluded in excluded_nets):
                    continue
                bucket.append(
                    CandidateEdgeIp(
                        ip=str(ip_addr),
                        cidr24=str(ipaddress.IPv4Network((net_int, 24))),
                        pop=tier,
                    )
                )
        if bucket:
            buckets.append(bucket)
    for row in zip_longest(*buckets):
        for candidate in row:
            if candidate is None or len(selected) >= max_candidates:
                continue
            if candidate.ip in seen_ips or candidate.cidr24 in seen_slash24:
                continue
            seen_ips.add(candidate.ip)
            seen_slash24.add(candidate.cidr24)
            selected.append(candidate)
    return tuple(selected[:max_candidates])


def compute_percentile(sorted_values: Sequence[float], percentile: float) -> float:
    """Linear-interpolated percentile of an ascending sample (``index = p * (n - 1)``)."""
    if not sorted_values:
        raise ValidationError("分位数计算需要至少一个 RTT 样本")
    index = percentile * (len(sorted_values) - 1)
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return sorted_values[lower]
    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


# p90 在极小样本上几乎等于最大值：RTT 少于 12 个时关掉抖动惩罚，避免单个离群包吃满 30 分。
# 默认 2 探针 × 16 包 = 32 个（丢包硬门 20% 下最少 26 个），某运营商只分到 1 个探针时
# 是 13–16 个；降到 12 以下只会是数据残缺的退化情形，不能反过来给少探针的节点送分。
_MIN_JITTER_SAMPLES = 12


def score_edge_ip(
    *,
    p50_ms: float,
    p90_ms: float,
    loss_ratio: float,
    ttfb_ms: float | None = None,
    http_ok: bool = True,
    http_success_ratio: float = 1.0,
    bandwidth_mbps: float | None = None,
    rtt_samples: int | None = None,
) -> float | None:
    """Return the 0..100 composite score (higher is better), or None when eliminated.

    Weights follow what the probe data can reproduce: stability 0.50, latency 0.35,
    HTTPS TTFB 0.15. ``bandwidth_mbps`` is a reserved slot: when ``None`` (the current
    Globalping path) the three measured dimensions are used, otherwise the four
    dimensions weigh 0.45 / 0.30 / 0.10 / 0.15.

    ``rtt_samples`` is the RTT count behind ``p50_ms``/``p90_ms``; the jitter penalty is
    skipped only when that count is known to be below :data:`_MIN_JITTER_SAMPLES`
    (``None`` means unknown and keeps the penalty on, for legacy cache recomputation).
    """
    if not http_ok or loss_ratio > CDN_OPTIMIZER_MAX_LOSS_RATIO:
        return None
    if bandwidth_mbps is not None and bandwidth_mbps < CDN_OPTIMIZER_MIN_BANDWIDTH_MBPS:
        return None
    # 分段丢包曲线：拐点取 BBR/Skyline 的经验值（1%、2.5%、5%、20%）。
    if loss_ratio <= 1.0:
        loss_score = 100.0 - 8.0 * loss_ratio
    elif loss_ratio <= 2.5:
        loss_score = 92.0 - (17.0 / 1.5) * (loss_ratio - 1.0)
    elif loss_ratio <= 5.0:
        loss_score = 75.0 - 16.0 * (loss_ratio - 2.5)
    else:
        loss_score = max(0.0, 35.0 - (35.0 / 15.0) * (loss_ratio - 5.0))
    jitter = max(0.0, p90_ms - p50_ms)
    enough_rtts = rtt_samples is None or rtt_samples >= _MIN_JITTER_SAMPLES
    jitter_penalty = min(30.0, max(0.0, jitter - 10.0) * 0.5) if enough_rtts else 0.0
    s_stab = max(0.0, loss_score - jitter_penalty)
    effective_lat = 0.6 * p50_ms + 0.4 * p90_ms
    s_lat = _clamp((350.0 - effective_lat) / (350.0 - 60.0) * 100.0)
    s_bw = (
        _clamp(math.log1p(bandwidth_mbps) / math.log1p(CDN_OPTIMIZER_BANDWIDTH_CAP_MBPS) * 100.0)
        if bandwidth_mbps is not None
        else None
    )
    # 权重固定：缺少 HTTP 样本时 s_http=0，确保“未测到 HTTPS”不会反而排在已验证节点前面。
    if ttfb_ms is None:
        s_http = 0.0
    else:
        ratio = _clamp(http_success_ratio, 0.0, 1.0)
        # 上界取 2500ms：同一节点 TTFB 实测在 1.0–4.4s 间波动，旧上界 1200ms 会把一半样本压成 0。
        s_http = _clamp((2500.0 - ttfb_ms) / (2500.0 - 150.0) * 100.0) * ratio
    if s_bw is None:
        return 0.50 * s_stab + 0.35 * s_lat + 0.15 * s_http
    return 0.45 * s_stab + 0.30 * s_lat + 0.10 * s_http + 0.15 * s_bw


def _rank_key(entry: ScoredEdgeIp) -> tuple[float, float, float, float, str]:
    return (
        -round(entry.score, 4),
        entry.loss_ratio,
        entry.p50_ms,
        entry.ttfb_ms if entry.ttfb_ms is not None else float("inf"),
        entry.ip,
    )


def evaluate_probe_samples(
    samples: Sequence[TcpProbeSample],
    *,
    pop_by_ip: Mapping[str, str],
    http_samples: Sequence[HttpProbeSample] = (),
) -> Mapping[int, tuple[ScoredEdgeIp, ...]]:
    """Score every reachable ``(carrier, ip)`` pair, sorted by composite score descending.

    Samples from outside mainland China are dropped. Candidates above
    :data:`CDN_OPTIMIZER_MAX_LOSS_RATIO`, failing all HTTPS probes for that
    ``(carrier, ip)`` or below :data:`CDN_OPTIMIZER_MIN_BANDWIDTH_MBPS` are eliminated;
    a candidate whose HTTPS probe was not collected receives 0 for the HTTPS dimension
    under the fixed weights (so it never outranks verified HTTPS candidates). The HTTPS
    dimension uses the fastest probe's TTFB and scales by the probe success ratio.
    """
    rtts: dict[tuple[int, str], list[float]] = {}
    losses: dict[tuple[int, str], list[float]] = {}
    for sample in samples:
        if sample.probe_country != CDN_OPTIMIZER_PROBE_COUNTRY:
            continue
        key = (sample.carrier_asn, sample.target_ip)
        rtts.setdefault(key, []).extend(sample.rtts_ms)
        losses.setdefault(key, []).append(sample.loss_ratio)
    http_by_key: dict[tuple[int, str], list[HttpProbeSample]] = {}
    for http_sample in http_samples:
        if http_sample.probe_country != CDN_OPTIMIZER_PROBE_COUNTRY:
            continue
        http_by_key.setdefault((http_sample.carrier_asn, http_sample.target_ip), []).append(
            http_sample
        )
    scored: dict[int, list[ScoredEdgeIp]] = {}
    for (carrier_asn, ip), values in rtts.items():
        if not values:
            continue
        ordered = sorted(values)
        p50_ms = compute_percentile(ordered, 0.5)
        p90_ms = compute_percentile(ordered, 0.9)
        observed_losses = losses[(carrier_asn, ip)]
        loss_ratio = sum(observed_losses) / len(observed_losses)
        ttfb_ms: float | None = None
        bandwidth_mbps: float | None = None
        http_ok = True
        http_success_ratio = 1.0
        key_http = http_by_key.get((carrier_asn, ip))
        if key_http:
            ok_http = [
                entry for entry in key_http if entry.http_ok and entry.ttfb_ms is not None
            ]
            if not ok_http:
                http_ok = False
            else:
                http_success_ratio = len(ok_http) / len(key_http)
                # TTFB 取探针最小值：中位数对“某一次排队”零抗性，最小值估计链路可达的最好情况。
                ttfb_ms = min(entry.ttfb_ms for entry in ok_http if entry.ttfb_ms is not None)
                bws = sorted(
                    entry.bandwidth_mbps for entry in ok_http if entry.bandwidth_mbps is not None
                )
                if bws:
                    bandwidth_mbps = compute_percentile(bws, 0.5)
        composite = score_edge_ip(
            p50_ms=p50_ms,
            p90_ms=p90_ms,
            loss_ratio=loss_ratio,
            ttfb_ms=ttfb_ms,
            http_ok=http_ok,
            http_success_ratio=http_success_ratio,
            bandwidth_mbps=bandwidth_mbps,
            rtt_samples=len(values),
        )
        if composite is None:
            continue
        scored.setdefault(carrier_asn, []).append(
            ScoredEdgeIp(
                ip=ip,
                pop=pop_by_ip.get(ip, ""),
                carrier_asn=carrier_asn,
                p50_ms=p50_ms,
                p90_ms=p90_ms,
                loss_ratio=loss_ratio,
                score=composite,
                ttfb_ms=ttfb_ms,
                bandwidth_mbps=bandwidth_mbps,
            )
        )
    return {
        carrier_asn: tuple(sorted(entries, key=_rank_key))
        for carrier_asn, entries in scored.items()
    }


def select_optimized_ips(
    scored_by_carrier: Mapping[int, Sequence[ScoredEdgeIp]],
    *,
    carrier_order: Sequence[int] = CDN_OPTIMIZER_CARRIER_ASNS,
    per_carrier_limit: int = CDN_OPTIMIZER_PER_CARRIER_LIMIT,
) -> tuple[SelectedEdgeIp, ...]:
    """Pure top-N per carrier; each carrier keeps its own best IPs even if they overlap."""
    selected: list[SelectedEdgeIp] = []
    for carrier_asn in carrier_order:
        ranked = sorted(scored_by_carrier.get(carrier_asn, ()), key=_rank_key)
        for slot, entry in enumerate(ranked[:per_carrier_limit], start=1):
            selected.append(
                SelectedEdgeIp(
                    ip=entry.ip,
                    pop=entry.pop,
                    carrier_asn=carrier_asn,
                    carrier_tag=_CARRIER_TAGS[carrier_asn],
                    slot=slot,
                    p50_ms=entry.p50_ms,
                    p90_ms=entry.p90_ms,
                    loss_ratio=entry.loss_ratio,
                    score=entry.score,
                    ttfb_ms=entry.ttfb_ms,
                    bandwidth_mbps=entry.bandwidth_mbps,
                )
            )
    return tuple(selected)
