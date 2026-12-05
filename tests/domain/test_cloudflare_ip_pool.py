"""Unit tests for Mode 3 Cloudflare candidate sampling and multi-dimensional scoring."""

import ipaddress

import pytest

from easy_x.domain.cdn_ip_pool import (
    HttpProbeSample,
    TcpProbeSample,
    evaluate_probe_samples,
    sample_candidates,
    score_edge_ip,
)
from easy_x.domain.constants import (
    CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
    CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES,
)

_OFFICIAL_CIDRS: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)


def _sample(ip: str, asn: int, rtts: tuple[float, ...], loss: float) -> TcpProbeSample:
    return TcpProbeSample(
        target_ip=ip,
        carrier_asn=asn,
        probe_city="Shanghai",
        probe_country="CN",
        rtts_ms=rtts,
        loss_ratio=loss,
    )


def _http_sample(
    ip: str,
    asn: int,
    *,
    http_ok: bool = True,
    ttfb_ms: float | None = 350.0,
    bandwidth_mbps: float | None = None,
) -> HttpProbeSample:
    return HttpProbeSample(
        target_ip=ip,
        carrier_asn=asn,
        probe_city="Shanghai",
        probe_country="CN",
        http_ok=http_ok,
        ttfb_ms=ttfb_ms,
        bandwidth_mbps=bandwidth_mbps,
    )


def test_sample_candidates_intersects_official_and_excludes_egress() -> None:
    candidates = sample_candidates(
        _OFFICIAL_CIDRS,
        max_candidates=CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
        rotation_seed=3,
    )

    assert len(candidates) == CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES
    official_nets = [ipaddress.IPv4Network(cidr) for cidr in _OFFICIAL_CIDRS]
    excluded = ipaddress.IPv4Network("162.158.0.0/16")
    for candidate in candidates:
        addr = ipaddress.IPv4Address(candidate.ip)
        assert any(addr in net for net in official_nets)
        assert addr not in excluded
    # 第一档经典小段与第二档主力大段都必须进入初始候选。
    tiers = {candidate.pop for candidate in candidates}
    assert {"T1", "T2"} <= tiers
    assert len({candidate.cidr24 for candidate in candidates}) == len(candidates)


def test_sample_candidates_preserves_valid_previous_winners_and_drops_foreign() -> None:
    previous = ("104.16.10.10", "162.158.1.10", "1.1.1.1", "103.21.244.10")
    candidates = sample_candidates(
        _OFFICIAL_CIDRS,
        previous_ips=previous,
        max_candidates=CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES,
    )

    assert len(candidates) == CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES
    # 官方入站内的历史优胜者保留在最前；纯回源 162.158.x.x 与非官方 1.1.1.1 被剔除。
    assert [c.ip for c in candidates[:2]] == ["104.16.10.10", "103.21.244.10"]
    assert [c.pop for c in candidates[:2]] == ["KEEP", "KEEP"]
    assert "162.158.1.10" not in {c.ip for c in candidates}
    assert "1.1.1.1" not in {c.ip for c in candidates}


def test_sample_candidates_falls_back_when_no_preferred_seed_matches() -> None:
    candidates = sample_candidates(
        ("198.51.100.0/22",),
        max_candidates=4,
    )

    assert len(candidates) == 4
    assert {candidate.pop for candidate in candidates} == {"CF"}


def test_sample_candidates_skips_a_fine_excluded_network_inside_the_slash24_branch() -> None:
    # /24 分支只取 block 的第一个可用地址：排除段比 /24 更细时也必须逐 IP 校验。
    assert (
        sample_candidates(
            ("203.0.113.0/24",),
            preferred_cidrs=(("203.0.113.0/24", "T1"),),
            excluded_cidrs=("203.0.113.1/32",),
            max_candidates=1,
        )
        == ()
    )


def test_sample_candidates_early_returns_on_empty_or_non_positive_limit() -> None:
    assert sample_candidates(_OFFICIAL_CIDRS, max_candidates=0) == ()
    assert sample_candidates(_OFFICIAL_CIDRS, max_candidates=-1) == ()
    assert sample_candidates(()) == ()
    assert sample_candidates(("not-a-cidr",)) == ()


def test_score_edge_ip_enforces_hard_gates_and_four_tier_ordering() -> None:
    assert score_edge_ip(p50_ms=100.0, p90_ms=110.0, loss_ratio=20.1, ttfb_ms=300.0) is None
    assert (
        score_edge_ip(p50_ms=100.0, p90_ms=110.0, loss_ratio=0.0, ttfb_ms=300.0, http_ok=False)
        is None
    )
    assert (
        score_edge_ip(
            p50_ms=100.0, p90_ms=110.0, loss_ratio=0.0, ttfb_ms=300.0, bandwidth_mbps=4.9
        )
        is None
    )

    # 同延迟/同 TTFB 下：0 丢包 40M > 1.5% 丢包 150M > 0 丢包 8M > 5% 丢包 150M。
    s_a = score_edge_ip(
        p50_ms=156.0, p90_ms=166.0, loss_ratio=0.0, ttfb_ms=350.0, bandwidth_mbps=40.0
    )
    s_b = score_edge_ip(
        p50_ms=156.0, p90_ms=166.0, loss_ratio=1.5, ttfb_ms=350.0, bandwidth_mbps=150.0
    )
    s_c = score_edge_ip(
        p50_ms=156.0, p90_ms=166.0, loss_ratio=0.0, ttfb_ms=350.0, bandwidth_mbps=8.0
    )
    s_d = score_edge_ip(
        p50_ms=156.0, p90_ms=166.0, loss_ratio=5.0, ttfb_ms=350.0, bandwidth_mbps=150.0
    )
    assert s_a is not None and s_b is not None and s_c is not None and s_d is not None
    assert s_a > s_b > s_c > s_d
    # 四维权重（接入带宽后）：稳定性 0.45 / 延迟 0.30 / TTFB 0.10 / 带宽 0.15。
    assert s_a == pytest.approx(86.48, abs=0.05)
    assert s_b == pytest.approx(82.65, abs=0.05)
    assert s_c == pytest.approx(81.30, abs=0.05)
    assert s_d == pytest.approx(59.55, abs=0.05)


def test_score_edge_ip_keeps_the_ttfb_scale_linear_across_the_observed_range() -> None:
    # 同一节点内测到的 TTFB 跨轮在 1.0–4.4s 间波动：旧上界 1200ms 会把两个不同质量的
    # 节点都压成 0 分（电信两个节点因此打成 75.00 平手）。
    fast = score_edge_ip(p50_ms=50.0, p90_ms=55.0, loss_ratio=0.0, ttfb_ms=1022.0)
    slow = score_edge_ip(p50_ms=50.0, p90_ms=55.0, loss_ratio=0.0, ttfb_ms=1942.0)
    assert fast is not None and slow is not None
    assert fast > slow
    # 上限 2500ms：1022ms → 62.9 分，1942ms → 23.7 分，都还在区间内而不再被截断。
    assert fast == pytest.approx(0.50 * 100 + 0.35 * 100 + 0.15 * 62.89, abs=0.05)
    assert slow == pytest.approx(0.50 * 100 + 0.35 * 100 + 0.15 * 23.74, abs=0.05)


def test_score_edge_ip_skips_the_jitter_penalty_on_too_few_rtts() -> None:
    # p90 在极小样本上几乎等于最大值，一个离群包就能吃满 30 分惩罚。默认 2 探针 × 16 包
    # 是 32 个 RTT（丢包硬门 20% 下最少 26 个），某运营商只分到 1 个探针时是 13–16 个，
    # 两者都必须启用惩罚；只有低于 12 个的残缺样本才关掉，否则少探针的节点反而白拿 15 分。
    enough = score_edge_ip(
        p50_ms=100.0, p90_ms=300.0, loss_ratio=0.0, ttfb_ms=300.0, rtt_samples=32
    )
    at_threshold = score_edge_ip(
        p50_ms=100.0, p90_ms=300.0, loss_ratio=0.0, ttfb_ms=300.0, rtt_samples=12
    )
    single_probe = score_edge_ip(
        p50_ms=100.0, p90_ms=300.0, loss_ratio=0.0, ttfb_ms=300.0, rtt_samples=13
    )
    too_few = score_edge_ip(
        p50_ms=100.0, p90_ms=300.0, loss_ratio=0.0, ttfb_ms=300.0, rtt_samples=11
    )
    assert enough is not None and at_threshold is not None
    assert single_probe is not None and too_few is not None
    assert at_threshold == pytest.approx(enough, abs=0.001)
    assert single_probe == pytest.approx(enough, abs=0.001)
    assert too_few == pytest.approx(enough + 0.50 * 30.0, abs=0.05)


def test_evaluate_eliminates_failed_https_and_ranks_zero_loss_ahead_of_lossy_low_rtt() -> None:
    tcp_samples = [
        _sample("104.16.1.10", 4134, (90.0, 100.0), 10.0),
        _sample("104.16.2.10", 4134, (145.0, 155.0), 0.0),
        _sample("104.16.3.10", 4134, (80.0, 90.0), 0.0),
    ]
    http_samples = [
        _http_sample("104.16.1.10", 4134, http_ok=True, ttfb_ms=300.0),
        _http_sample("104.16.2.10", 4134, http_ok=True, ttfb_ms=320.0),
        # 104.16.3.10 虽然 TCP 延迟最低且 0 丢包，但 HTTPS 失败必须被淘汰。
        _http_sample("104.16.3.10", 4134, http_ok=False, ttfb_ms=None),
    ]
    scored = evaluate_probe_samples(
        tcp_samples,
        pop_by_ip={},
        http_samples=http_samples,
    )

    assert [entry.ip for entry in scored[4134]] == ["104.16.2.10", "104.16.1.10"]
    assert scored[4134][0].score > scored[4134][1].score
    assert scored[4134][0].ttfb_ms == 320.0


def test_evaluate_penalises_partial_http_failures_and_keeps_unprobed_http_keys() -> None:
    tcp_samples = [
        _sample("104.16.1.10", 4134, (100.0, 100.0), 0.0),
        _sample("104.16.2.10", 4134, (100.0, 100.0), 0.0),
        _sample("104.16.3.10", 4134, (100.0, 100.0), 0.0),
    ]
    http_samples = [
        # 104.16.1.10：2 个 HTTPS 探针全成功
        _http_sample("104.16.1.10", 4134, http_ok=True, ttfb_ms=300.0),
        _http_sample("104.16.1.10", 4134, http_ok=True, ttfb_ms=300.0),
        # 104.16.2.10：2 个 HTTPS 探针 1 成功 1 失败，应扣减 HTTP 分
        _http_sample("104.16.2.10", 4134, http_ok=True, ttfb_ms=300.0),
        _http_sample("104.16.2.10", 4134, http_ok=False, ttfb_ms=None),
        # 104.16.3.10：无 HTTP 样本（例如 HTTPS 提交被限流中断），按 TCP 降级保留而不误杀
    ]
    scored = evaluate_probe_samples(tcp_samples, pop_by_ip={}, http_samples=http_samples)
    # 排序必须严格满足：2/2 HTTPS 全成功 > 1/2 部分失败 > 未采到 HTTP 样本（不淘汰也不加分）。
    assert [entry.ip for entry in scored[4134]] == [
        "104.16.1.10",
        "104.16.2.10",
        "104.16.3.10",
    ]
    by_ip = {entry.ip: entry for entry in scored[4134]}
    assert by_ip["104.16.1.10"].score > by_ip["104.16.2.10"].score > by_ip["104.16.3.10"].score
    assert by_ip["104.16.3.10"].ttfb_ms is None


def test_evaluate_uses_the_fastest_https_probe_for_the_ttfb_dimension() -> None:
    tcp_samples = [_sample("104.16.1.10", 4134, (100.0, 100.0), 0.0)]
    http_samples = [
        _http_sample("104.16.1.10", 4134, ttfb_ms=300.0),
        _http_sample("104.16.1.10", 4134, ttfb_ms=5000.0),
    ]
    scored = evaluate_probe_samples(tcp_samples, pop_by_ip={}, http_samples=http_samples)
    # 中位数会把“某一次排队”算进来；最小值估计的是链路可达的最好情况。
    assert scored[4134][0].ttfb_ms == 300.0
