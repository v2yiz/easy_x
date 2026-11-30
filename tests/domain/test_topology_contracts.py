"""Tests split from test_phase1_contracts.py."""

import pytest

from easy_x.domain.errors import ValidationError
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology


def test_get_topology_accepts_members_and_raw_values() -> None:
    assert get_topology(ProtocolId.REALITY_CLOUDFRONT) is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]
    assert get_topology("reality-cloudfront") is TOPOLOGIES[ProtocolId.REALITY_CLOUDFRONT]


@pytest.mark.parametrize("bad", ["", "wireguard", "Cloudflare", "reality"])
def test_get_topology_rejects_unknown(bad: str) -> None:
    with pytest.raises(ValidationError):
        get_topology(bad)
