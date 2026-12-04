"""Unit tests for Mode 3 Cloudflare candidate sampling and loss-penalised scoring."""

import ipaddress

import pytest

from easy_x.domain.cdn_ip_pool import (
    TcpProbeSample,
    evaluate_probe_samples,
    sample_candidates,
)
from easy_x.domain.constants import (
    CDN_OPTIMIZER_LOSS_PENALTY_MS,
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
    # 第一档经典小段与第二档主力大段都必须进入前 48 候选。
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


def test_evaluate_with_cloudflare_loss_penalty_ranks_zero_loss_ahead_of_lossy_low_rtt() -> None:
    samples = [
        _sample("104.16.1.10", 4134, (90.0, 100.0), 10.0),
        _sample("104.16.2.10", 4134, (145.0, 155.0), 0.0),
        _sample("104.16.3.10", 4134, (80.0, 90.0), 20.0),
    ]
    scored = evaluate_probe_samples(
        samples,
        pop_by_ip={},
        loss_penalty_ms=CDN_OPTIMIZER_LOSS_PENALTY_MS,
    )

    assert [entry.ip for entry in scored[4134]] == [
        "104.16.2.10",
        "104.16.1.10",
        "104.16.3.10",
    ]
    assert scored[4134][0].score_ms == pytest.approx(0.6 * 150.0 + 0.4 * 154.0)
    assert scored[4134][1].score_ms == pytest.approx(
        0.6 * 95.0 + 0.4 * 99.0 + CDN_OPTIMIZER_LOSS_PENALTY_MS * 10.0
    )
    assert scored[4134][2].score_ms == pytest.approx(
        0.6 * 85.0 + 0.4 * 89.0 + CDN_OPTIMIZER_LOSS_PENALTY_MS * 20.0
    )
