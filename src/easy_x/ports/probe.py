"""Abstract port for Globalping TCP measurements scoped to China mainland carriers."""

from dataclasses import dataclass
from typing import Protocol

from easy_x.domain.constants import (
    GCORE_OPTIMIZER_CARRIER_ASNS,
    GCORE_OPTIMIZER_PROBE_COUNTRY,
    GCORE_OPTIMIZER_PROBES_PER_CARRIER,
    GCORE_OPTIMIZER_TARGET_PORT,
    GCORE_OPTIMIZER_TCP_PACKETS,
)
from easy_x.domain.gcore_ip_pool import TcpProbeSample
from easy_x.domain.models import SecretStr


@dataclass(frozen=True)
class TcpProbeRequest:
    """One Globalping TCP ping measurement scoped strictly to China mainland carrier ASNs."""

    target_ip: str
    port: int = GCORE_OPTIMIZER_TARGET_PORT
    country: str = GCORE_OPTIMIZER_PROBE_COUNTRY
    carrier_asns: tuple[int, ...] = GCORE_OPTIMIZER_CARRIER_ASNS
    probe_limit_per_carrier: int = GCORE_OPTIMIZER_PROBES_PER_CARRIER
    packets: int = GCORE_OPTIMIZER_TCP_PACKETS


@dataclass(frozen=True)
class GlobalpingQuota:
    """Rate-limit telemetry parsed from Globalping response headers (unit: probe tests/credits)."""

    remaining: int | None
    limit: int | None
    reset_seconds: int | None


class GlobalpingGateway(Protocol):
    """Globalping v1 API surface for authenticated China-mainland TCP:443 measurements."""

    def measure_tcp(
        self,
        request: TcpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        """Submit ``POST /v1/measurements`` with a Bearer token and poll until finished."""
        ...
