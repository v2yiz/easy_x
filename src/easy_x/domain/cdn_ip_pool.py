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
    CDN_OPTIMIZER_CARRIER_ASNS,
    CDN_OPTIMIZER_MAX_LOSS_RATIO,
    CDN_OPTIMIZER_PER_CARRIER_LIMIT,
    CDN_OPTIMIZER_PROBE_COUNTRY,
    CLOUDFLARE_EXCLUDED_EGRESS_CIDRS,
    CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
    CLOUDFLARE_PREFERRED_CIDRS,
)
from easy_x.domain.errors import ValidationError

CarrierTag = Literal["CT", "CU", "CM"]

# 客户端展示用中文名：节点名与诊断输出共用，避免两处各写一份映射。
CARRIER_LABELS: Mapping[CarrierTag, str] = {"CT": "电信", "CU": "联通", "CM": "移动"}

_CT_ASN, _CU_ASN, _CM_ASN = CDN_OPTIMIZER_CARRIER_ASNS
_CARRIER_TAGS: Mapping[int, CarrierTag] = {_CT_ASN: "CT", _CU_ASN: "CU", _CM_ASN: "CM"}


def preferred_node_names(
    prefix: str, *, per_carrier_limit: int = CDN_OPTIMIZER_PER_CARRIER_LIMIT
) -> tuple[str, ...]:
    """Every ``<prefix><序号>`` node name the optimised subscription can render at most.

    The rendered names come from the preferred-IP cache, so the subscription editor has to
    know them even before a cache exists: a same-named external node would collide.
    """
    total = len(CDN_OPTIMIZER_CARRIER_ASNS) * per_carrier_limit
    return tuple(f"{prefix}{index}" for index in range(1, total + 1))


@dataclass(frozen=True)
class TcpProbeSample:
    """Aggregated probe result from one China-mainland vantage point.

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
class CandidateEdgeIp:
    """One representative edge IP for a ``/24`` inside the Cloudflare edge prefix space."""

    ip: str
    cidr24: str
    pop: str


@dataclass(frozen=True)
class ScoredEdgeIp:
    """One probed ``(carrier, ip)`` pair; samples above the loss ceiling never reach here."""

    ip: str
    pop: str
    carrier_asn: int
    p50_ms: float
    p90_ms: float
    loss_ratio: float
    score_ms: float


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
    score_ms: float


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


def evaluate_probe_samples(
    samples: Sequence[TcpProbeSample],
    *,
    pop_by_ip: Mapping[str, str],
    loss_penalty_ms: float = 0.0,
) -> Mapping[int, tuple[ScoredEdgeIp, ...]]:
    """Score every reachable ``(carrier, ip)`` pair, sorted by score and latency.

    Samples from outside mainland China are dropped. A candidate whose average packet loss is
    above :data:`CDN_OPTIMIZER_MAX_LOSS_RATIO` is eliminated before ranking; callers may
    pass ``loss_penalty_ms`` (15 ms per 1% loss for Cloudflare edges) to penalise
    surviving packet loss directly in ``score_ms``.
    """
    rtts: dict[tuple[int, str], list[float]] = {}
    losses: dict[tuple[int, str], list[float]] = {}
    for sample in samples:
        if sample.probe_country != CDN_OPTIMIZER_PROBE_COUNTRY:
            continue
        key = (sample.carrier_asn, sample.target_ip)
        rtts.setdefault(key, []).extend(sample.rtts_ms)
        losses.setdefault(key, []).append(sample.loss_ratio)
    scored: dict[int, list[ScoredEdgeIp]] = {}
    for (carrier_asn, ip), values in rtts.items():
        if not values:
            continue
        ordered = sorted(values)
        p50_ms = compute_percentile(ordered, 0.5)
        p90_ms = compute_percentile(ordered, 0.9)
        observed_losses = losses[(carrier_asn, ip)]
        loss_ratio = sum(observed_losses) / len(observed_losses)
        if loss_ratio > CDN_OPTIMIZER_MAX_LOSS_RATIO:
            continue
        scored.setdefault(carrier_asn, []).append(
            ScoredEdgeIp(
                ip=ip,
                pop=pop_by_ip.get(ip, ""),
                carrier_asn=carrier_asn,
                p50_ms=p50_ms,
                p90_ms=p90_ms,
                loss_ratio=loss_ratio,
                score_ms=0.6 * p50_ms + 0.4 * p90_ms + loss_penalty_ms * loss_ratio,
            )
        )
    return {
        carrier_asn: tuple(
            sorted(
                entries,
                key=lambda entry: (entry.score_ms, entry.loss_ratio, entry.p50_ms, entry.ip),
            )
        )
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
        ranked = sorted(
            scored_by_carrier.get(carrier_asn, ()),
            key=lambda entry: (entry.score_ms, entry.loss_ratio, entry.p50_ms, entry.ip),
        )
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
                    score_ms=entry.score_ms,
                )
            )
    return tuple(selected)
