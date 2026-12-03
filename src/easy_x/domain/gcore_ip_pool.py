"""Pure Gcore edge-IP optimisation: candidate sampling, scoring and deterministic top-N.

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
    GCORE_OPTIMIZER_CARRIER_ASNS,
    GCORE_OPTIMIZER_DEFAULT_MAX_CANDIDATES,
    GCORE_OPTIMIZER_MAX_LOSS_RATIO,
    GCORE_OPTIMIZER_PER_CARRIER_LIMIT,
    GCORE_OPTIMIZER_POPS,
    GCORE_OPTIMIZER_PROBE_COUNTRY,
)
from easy_x.domain.errors import ValidationError

CarrierTag = Literal["CT", "CU", "CM"]

# 客户端展示用中文名：节点名与诊断输出共用，避免两处各写一份映射。
CARRIER_LABELS: Mapping[CarrierTag, str] = {"CT": "电信", "CU": "联通", "CM": "移动"}

_CT_ASN, _CU_ASN, _CM_ASN = GCORE_OPTIMIZER_CARRIER_ASNS
_CARRIER_TAGS: Mapping[int, CarrierTag] = {_CT_ASN: "CT", _CU_ASN: "CU", _CM_ASN: "CM"}

# RFC 8805 的 city 字段只有这 4 个东亚城市能映射到 POP；香港按 country 直接命中。
_POP_BY_CITY: Mapping[tuple[str, str], str] = {
    ("KR", "incheon"): "ICN",
    ("KR", "seoul"): "SEL",
    ("JP", "tokyo"): "TYO",
    ("JP", "osaka"): "OSA",
}


def gcore_node_names(
    prefix: str, *, per_carrier_limit: int = GCORE_OPTIMIZER_PER_CARRIER_LIMIT
) -> tuple[str, ...]:
    """Every ``CDN<运营商><槽位>`` node name mode 4 can render at most.

    The rendered names come from the preferred-IP cache, so the subscription editor has to
    know them even before a cache exists: a same-named external node would collide.
    """
    return tuple(
        f"{prefix}{CARRIER_LABELS[tag]}{slot}"
        for tag in ("CT", "CU", "CM")
        for slot in range(1, per_carrier_limit + 1)
    )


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
    """One representative edge IP for a ``/24`` inside the Gcore CDN prefix space."""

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


def parse_geofeed_csv(
    csv_text: str, *, allowed_pops: frozenset[str] = GCORE_OPTIMIZER_POPS
) -> tuple[tuple[str, str], ...]:
    """Parse an RFC 8805 geofeed into ``(ipv4_cidr, pop)`` pairs inside the allowed POPs."""
    entries: list[tuple[str, str]] = []
    for line in csv_text.splitlines():
        fields = [field.strip() for field in line.split(",")]
        if len(fields) < 4:
            continue
        try:
            network = ipaddress.IPv4Network(fields[0], strict=False)
        except ValueError:
            continue
        country = fields[1].upper()
        pop = "HK" if country == "HK" else _POP_BY_CITY.get((country, fields[3].lower()))
        if pop is None or pop not in allowed_pops:
            continue
        entries.append((str(network), pop))
    return tuple(entries)


def sample_slash24_candidates(
    geofeed_entries: Sequence[tuple[str, str]],
    *,
    cdn_ipv4_cidrs: Sequence[str],
    cdn_host_ips: Sequence[str] = (),
    max_candidates: int = GCORE_OPTIMIZER_DEFAULT_MAX_CANDIDATES,
) -> tuple[CandidateEdgeIp, ...]:
    """Intersect the geofeed with the CDN prefixes, then keep one representative per ``/24``."""
    cdn_networks = [ipaddress.IPv4Network(cidr, strict=False) for cidr in cdn_ipv4_cidrs]
    hosts = {ip: ipaddress.IPv4Address(ip) for ip in cdn_host_ips}
    # 同一个 /24 可能由多条 geofeed 记录命中：保留前缀最长（更细）的那段作为代表区。
    intersections: dict[str, tuple[str, ipaddress.IPv4Network]] = {}
    for cidr, pop in sorted(geofeed_entries, key=lambda entry: (entry[1], entry[0])):
        geofeed_net = ipaddress.IPv4Network(cidr, strict=False)
        for cdn_net in cdn_networks:
            if not geofeed_net.overlaps(cdn_net):
                continue
            finer = geofeed_net if geofeed_net.prefixlen >= cdn_net.prefixlen else cdn_net
            # 更细的 /25../32 归入其所属 /24（代表区仍是该细子网）；更粗的前缀按 /24 切分。
            granular = (
                [(str(finer.supernet(new_prefix=24)), finer)]
                if finer.prefixlen > 24
                else [(str(block), block) for block in finer.subnets(new_prefix=24)]
            )
            for key, region in granular:
                previous = intersections.get(key)
                if previous is None or region.prefixlen > previous[1].prefixlen:
                    intersections[key] = (pop, region)
    buckets: dict[str, list[CandidateEdgeIp]] = {}
    for cidr24, (pop, intersect) in intersections.items():
        inside = sorted((address for address in hosts.values() if address in intersect), key=int)
        representative = (
            inside[0] if inside else next(intersect.hosts(), intersect.network_address)
        )
        buckets.setdefault(pop, []).append(CandidateEdgeIp(str(representative), cidr24, pop))
    ranked = [
        sorted(bucket, key=lambda entry: int(ipaddress.IPv4Address(entry.ip)))
        for _pop, bucket in sorted(buckets.items())
    ]
    return tuple(
        candidate for row in zip_longest(*ranked) for candidate in row if candidate is not None
    )[:max_candidates]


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
    samples: Sequence[TcpProbeSample], *, pop_by_ip: Mapping[str, str]
) -> Mapping[int, tuple[ScoredEdgeIp, ...]]:
    """Score every reachable ``(carrier, ip)`` pair, sorted by ``(score, ip)``.

    Samples from outside mainland China are dropped. A candidate whose average packet loss is
    above :data:`GCORE_OPTIMIZER_MAX_LOSS_RATIO` is eliminated before ranking: a low RTT on the
    surviving packets says nothing about TCP throughput once retransmits dominate.
    """
    rtts: dict[tuple[int, str], list[float]] = {}
    losses: dict[tuple[int, str], list[float]] = {}
    for sample in samples:
        if sample.probe_country != GCORE_OPTIMIZER_PROBE_COUNTRY:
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
        if loss_ratio > GCORE_OPTIMIZER_MAX_LOSS_RATIO:
            continue
        scored.setdefault(carrier_asn, []).append(
            ScoredEdgeIp(
                ip=ip,
                pop=pop_by_ip.get(ip, ""),
                carrier_asn=carrier_asn,
                p50_ms=p50_ms,
                p90_ms=p90_ms,
                loss_ratio=loss_ratio,
                score_ms=0.6 * p50_ms + 0.4 * p90_ms,
            )
        )
    return {
        carrier_asn: tuple(sorted(entries, key=lambda entry: (entry.score_ms, entry.ip)))
        for carrier_asn, entries in scored.items()
    }


def select_optimized_ips(
    scored_by_carrier: Mapping[int, Sequence[ScoredEdgeIp]],
    *,
    carrier_order: Sequence[int] = GCORE_OPTIMIZER_CARRIER_ASNS,
    per_carrier_limit: int = GCORE_OPTIMIZER_PER_CARRIER_LIMIT,
) -> tuple[SelectedEdgeIp, ...]:
    """Pure top-N per carrier; each carrier keeps its own best IPs even if they overlap."""
    selected: list[SelectedEdgeIp] = []
    for carrier_asn in carrier_order:
        ranked = sorted(
            scored_by_carrier.get(carrier_asn, ()),
            key=lambda entry: (entry.score_ms, entry.ip),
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
