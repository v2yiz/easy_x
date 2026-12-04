"""Unit tests for the pure CDN edge-IP optimiser in ``easy_x.domain.cdn_ip_pool``.

Addresses are built from integer bases on purpose: the fixtures stay readable without
carrying hand-written dotted quads that would have to be kept in sync by hand.
"""

import ast
import ipaddress
from pathlib import Path

import pytest

from easy_x.domain.cdn_ip_pool import (
    HttpProbeSample,
    ScoredEdgeIp,
    TcpProbeSample,
    compute_percentile,
    evaluate_probe_samples,
    score_edge_ip,
    select_optimized_ips,
)
from easy_x.domain.errors import ValidationError

_PORTS_ROOT = Path(__file__).resolve().parents[2] / "src" / "easy_x" / "ports"

_BLOCK_A = 0xC0000000
_BLOCK_B = 0xC6336400
_BLOCK_C = 0xCB007100


def _host(base: int, offset: int = 1) -> str:
    return str(ipaddress.IPv4Address(base + offset))


def _sample(
    ip: str,
    asn: int,
    rtts: tuple[float, ...],
    loss: float,
    *,
    country: str = "CN",
) -> TcpProbeSample:
    return TcpProbeSample(
        target_ip=ip,
        carrier_asn=asn,
        probe_city="Shanghai",
        probe_country=country,
        rtts_ms=rtts,
        loss_ratio=loss,
    )


def _scored(ip: str, score: float, asn: int, pop: str = "TYO") -> ScoredEdgeIp:
    return ScoredEdgeIp(
        ip=ip,
        pop=pop,
        carrier_asn=asn,
        p50_ms=50.0,
        p90_ms=55.0,
        loss_ratio=0.0,
        score=score,
    )


def test_compute_percentile_uses_linear_interpolation() -> None:
    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert compute_percentile(values, 0.5) == 30.0
    assert compute_percentile(values, 0.9) == pytest.approx(46.0)
    assert compute_percentile([7.5], 0.9) == 7.5


def test_compute_percentile_rejects_an_empty_sample() -> None:
    with pytest.raises(ValidationError):
        compute_percentile([], 0.5)


def test_evaluate_drops_candidates_above_the_loss_ceiling() -> None:
    samples = [
        _sample(_host(_BLOCK_A), 4134, (40.0, 50.0, 60.0), 0.0),
        _sample(_host(_BLOCK_A), 4134, (60.0,), 20.0),
        _sample(_host(_BLOCK_B), 4837, (10.0,), 0.0, country="US"),
        _sample(_host(_BLOCK_C), 4837, (), 100.0),
        _sample(_host(_BLOCK_C, 5), 9808, (90.0, 90.0), 40.0),
    ]
    scored = evaluate_probe_samples(
        samples,
        pop_by_ip={_host(_BLOCK_A): "TYO", _host(_BLOCK_C, 5): "ICN"},
    )
    # 40% 丢包的 CM 候选即使 RTT 再低也必须剔除；10% 均值的 CT 样本保留。
    assert set(scored) == {4134}
    ct = scored[4134][0]
    assert (ct.ip, ct.pop, ct.carrier_asn) == (_host(_BLOCK_A), "TYO", 4134)
    assert ct.p50_ms == 55.0
    assert ct.p90_ms == 60.0
    expected = score_edge_ip(p50_ms=55.0, p90_ms=60.0, loss_ratio=10.0)
    assert expected is not None
    assert ct.score == pytest.approx(expected)
    assert ct.loss_ratio == 10.0


def test_evaluate_keeps_a_candidate_at_exactly_the_loss_ceiling() -> None:
    scored = evaluate_probe_samples(
        [_sample(_host(_BLOCK_A), 4134, (50.0,), 20.0)], pop_by_ip={}
    )
    assert scored[4134][0].loss_ratio == 20.0


def test_evaluate_ranks_each_carrier_by_score_descending_then_ip() -> None:
    samples = [
        _sample(_host(_BLOCK_B, 2), 4134, (180.0,), 0.0),
        _sample(_host(_BLOCK_B), 4134, (180.0,), 0.0),
        _sample(_host(_BLOCK_B, 3), 4134, (80.0,), 0.0),
    ]
    scored = evaluate_probe_samples(samples, pop_by_ip={})
    assert [entry.ip for entry in scored[4134]] == [
        _host(_BLOCK_B, 3),
        _host(_BLOCK_B),
        _host(_BLOCK_B, 2),
    ]
    assert scored[4134][0].score > scored[4134][1].score
    assert scored[4134][0].pop == ""


def test_select_optimized_ips_lets_carriers_share_the_same_best_ip() -> None:
    scored = {
        4134: [
            _scored(_host(_BLOCK_A), 90.0, 4134),
            _scored(_host(_BLOCK_A, 2), 80.0, 4134),
        ],
        4837: [
            _scored(_host(_BLOCK_A), 95.0, 4837),
            _scored(_host(_BLOCK_B), 70.0, 4837),
            _scored(_host(_BLOCK_B, 2), 60.0, 4837),
        ],
        9808: [
            _scored(_host(_BLOCK_C), 50.0, 9808),
            _scored(_host(_BLOCK_C, 2), 40.0, 9808),
        ],
    }
    selected = select_optimized_ips(scored)
    # 每个运营商独立取自己的前 2；联通的最优 IP 与电信相同也照常保留。
    assert [(entry.carrier_tag, entry.slot, entry.ip) for entry in selected] == [
        ("CT", 1, _host(_BLOCK_A)),
        ("CT", 2, _host(_BLOCK_A, 2)),
        ("CU", 1, _host(_BLOCK_A)),
        ("CU", 2, _host(_BLOCK_B)),
        ("CM", 1, _host(_BLOCK_C)),
        ("CM", 2, _host(_BLOCK_C, 2)),
    ]
    assert len({entry.ip for entry in selected}) == 5


def test_select_optimized_ips_returns_fewer_than_six_without_failing() -> None:
    scored = {
        4134: [
            _scored(_host(_BLOCK_A), 90.0, 4134),
            _scored(_host(_BLOCK_A, 2), 80.0, 4134),
        ],
        9808: [
            _scored(_host(_BLOCK_C), 50.0, 9808),
            _scored(_host(_BLOCK_C, 2), 40.0, 9808),
        ],
    }
    selected = select_optimized_ips(scored)
    assert [entry.ip for entry in selected] == [
        _host(_BLOCK_A),
        _host(_BLOCK_A, 2),
        _host(_BLOCK_C),
        _host(_BLOCK_C, 2),
    ]
    assert {entry.carrier_tag for entry in selected} == {"CT", "CM"}


def test_select_optimized_ips_returns_nothing_when_no_candidate_was_scored() -> None:
    assert select_optimized_ips({}) == ()


def test_select_optimized_ips_honours_a_custom_carrier_order_and_limit() -> None:
    scored = {
        4134: [_scored(_host(_BLOCK_A), 90.0, 4134)],
        4837: [_scored(_host(_BLOCK_B), 80.0, 4837)],
    }
    selected = select_optimized_ips(scored, carrier_order=(4837, 4134), per_carrier_limit=1)
    assert [entry.carrier_tag for entry in selected] == ["CU", "CT"]


def test_probe_samples_are_owned_by_the_domain_layer() -> None:
    defined = {
        node.name
        for path in sorted(_PORTS_ROOT.glob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.ClassDef)
    }
    assert "TcpProbeSample" not in defined
    assert "HttpProbeSample" not in defined
    assert TcpProbeSample.__module__ == "easy_x.domain.cdn_ip_pool"
    assert HttpProbeSample.__module__ == "easy_x.domain.cdn_ip_pool"
