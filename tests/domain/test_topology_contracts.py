"""Tests split from test_phase1_contracts.py."""

import pytest

from easy_x.domain.errors import ValidationError
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology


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
