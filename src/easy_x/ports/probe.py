"""Abstract port for Globalping TCP/HTTPS measurements scoped to China mainland carriers."""

from dataclasses import dataclass
from typing import Protocol

from easy_x.domain.cdn_ip_pool import HttpProbeSample, TcpProbeSample
from easy_x.domain.constants import (
    CDN_OPTIMIZER_CARRIER_ASNS,
    CDN_OPTIMIZER_HTTP_PROBE_PATH,
    CDN_OPTIMIZER_PROBE_COUNTRY,
    CDN_OPTIMIZER_PROBES_PER_CARRIER,
    CDN_OPTIMIZER_TARGET_PORT,
    CDN_OPTIMIZER_TCP_PACKETS,
)
from easy_x.domain.models import SecretStr


@dataclass(frozen=True)
class TcpProbeRequest:
    """One Globalping TCP ping measurement scoped strictly to China mainland carrier ASNs."""

    target_ip: str
    port: int = CDN_OPTIMIZER_TARGET_PORT
    country: str = CDN_OPTIMIZER_PROBE_COUNTRY
    carrier_asns: tuple[int, ...] = CDN_OPTIMIZER_CARRIER_ASNS
    probe_limit_per_carrier: int = CDN_OPTIMIZER_PROBES_PER_CARRIER
    packets: int = CDN_OPTIMIZER_TCP_PACKETS


@dataclass(frozen=True)
class HttpProbeRequest:
    """One Globalping HTTPS GET measurement scoped strictly to China mainland carrier ASNs."""

    target_ip: str
    host: str
    path: str = CDN_OPTIMIZER_HTTP_PROBE_PATH
    port: int = CDN_OPTIMIZER_TARGET_PORT
    country: str = CDN_OPTIMIZER_PROBE_COUNTRY
    carrier_asns: tuple[int, ...] = CDN_OPTIMIZER_CARRIER_ASNS
    probe_limit_per_carrier: int = CDN_OPTIMIZER_PROBES_PER_CARRIER


@dataclass(frozen=True)
class GlobalpingQuota:
    """Rate-limit telemetry parsed from Globalping response headers (unit: probe tests/credits)."""

    remaining: int | None
    limit: int | None
    reset_seconds: int | None


class GlobalpingGateway(Protocol):
    """Globalping v1 API surface for authenticated China-mainland TCP & HTTPS measurements."""

    def measure_tcp(
        self,
        request: TcpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        """Submit ``POST /v1/measurements`` with a Bearer token and poll until finished."""
        ...

    def measure_http(
        self,
        request: HttpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[HttpProbeSample, ...], GlobalpingQuota]:
        """Submit one HTTPS GET measurement with ``Host`` header and poll until finished."""
        ...
