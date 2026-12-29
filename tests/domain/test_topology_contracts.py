"""Tests split from test_phase1_contracts.py."""

import pytest

from easy_x.domain.constants import PORT_LOCAL_XRAY_API
from easy_x.domain.errors import ValidationError
from easy_x.domain.topology import (
    TOPOLOGIES,
    ProtocolId,
    get_topology,
    required_listen_ports,
)


def test_get_topology_accepts_members_and_raw_values() -> None:
    assert get_topology(ProtocolId.REALITY_CLOUDFRONT) is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]
    assert get_topology("reality-cloudfront") is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]
    assert get_topology(ProtocolId.CLOUDFLARE) is TOPOLOGIES[ProtocolId.CLOUDFLARE]
    assert get_topology("cloudflare") is TOPOLOGIES[ProtocolId.CLOUDFLARE]
    assert get_topology(ProtocolId.REALITY) is TOPOLOGIES[ProtocolId.REALITY]
    assert get_topology("reality") is TOPOLOGIES[ProtocolId.REALITY]


@pytest.mark.parametrize("bad", ["", "wireguard", "Cloudflare", "reality-tls"])
def test_get_topology_rejects_unknown(bad: str) -> None:
    with pytest.raises(ValidationError):
        get_topology(bad)


def test_mode_numbers_put_pure_reality_first() -> None:
    numbered = {
        spec.mode_number: spec.protocol
        for spec in sorted(TOPOLOGIES.values(), key=lambda entry: entry.mode_number)
    }
    assert numbered == {
        1: ProtocolId.REALITY,
        2: ProtocolId.CLOUDFLARE,
        3: ProtocolId.REALITY_CLOUDFRONT,
        4: ProtocolId.REALITY_CLOUDFLARE,
    }


@pytest.mark.parametrize("protocol", list(ProtocolId))
def test_required_listen_ports_include_the_local_xray_stats_api(protocol: ProtocolId) -> None:
    # 按用户流量计量 API 挂在 127.0.0.1:10085：四种拓扑都必须占位（blocked 态也保留）。
    assert PORT_LOCAL_XRAY_API == 10085
    assert PORT_LOCAL_XRAY_API in required_listen_ports(protocol)
