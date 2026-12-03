"""Declarative capability matrix for all deploy modes: the only place topologies are enumerated."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Literal

from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import ValidationError


class ProtocolId(str, Enum):
    """Stable identifiers for the supported deployment topologies."""

    REALITY = "reality"
    REALITY_CLOUDFRONT = "reality-cloudfront"
    REALITY_CLOUDFLARE = "reality-cloudflare"
    REALITY_GCORE = "reality-gcore"


ProxyCore = Literal["xray"]
CdnProvider = Literal["cloudflare", "cloudfront", "gcore", "none"]
CdnTransport = Literal["ws", "xhttp", "none"]
EdgeGuard = Literal["origin_secret", "none"]
CfRuleKind = Literal["none", "transform_rule_header"]
CertTopology = Literal["single_le", "split_le"]


@dataclass(frozen=True)
class TopologySpec:
    """Declarative capability switches for one topology."""

    protocol: ProtocolId
    mode_number: int
    proxy_core: ProxyCore
    cdn_provider: CdnProvider
    direct_reality: bool
    cdn_transport: CdnTransport
    edge_guard: EdgeGuard
    cf_rule_kind: CfRuleKind
    cert_topology: CertTopology
    traffic_guard: bool
    # 供应商计费覆盖的链路数：本机只数回环下行一段，Gcore 把回源与回端两段都计入。
    cdn_traffic_legs: int
    probe_log: bool


TOPOLOGIES: Mapping[ProtocolId, TopologySpec] = {
    ProtocolId.REALITY: TopologySpec(
        protocol=ProtocolId.REALITY,
        mode_number=1,
        proxy_core="xray",
        cdn_provider="none",
        direct_reality=True,
        cdn_transport="none",
        edge_guard="none",
        cf_rule_kind="none",
        cert_topology="split_le",
        traffic_guard=False,
        cdn_traffic_legs=1,
        probe_log=True,
    ),
    ProtocolId.REALITY_CLOUDFRONT: TopologySpec(
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        mode_number=2,
        proxy_core="xray",
        cdn_provider="cloudfront",
        direct_reality=True,
        cdn_transport="ws",
        edge_guard="origin_secret",
        cf_rule_kind="none",
        cert_topology="single_le",
        traffic_guard=True,
        cdn_traffic_legs=1,
        probe_log=True,
    ),
    ProtocolId.REALITY_CLOUDFLARE: TopologySpec(
        protocol=ProtocolId.REALITY_CLOUDFLARE,
        mode_number=3,
        proxy_core="xray",
        cdn_provider="cloudflare",
        direct_reality=True,
        cdn_transport="xhttp",
        edge_guard="origin_secret",
        cf_rule_kind="transform_rule_header",
        cert_topology="split_le",
        traffic_guard=False,
        cdn_traffic_legs=1,
        probe_log=True,
    ),
    ProtocolId.REALITY_GCORE: TopologySpec(
        protocol=ProtocolId.REALITY_GCORE,
        mode_number=4,
        proxy_core="xray",
        cdn_provider="gcore",
        direct_reality=True,
        cdn_transport="ws",
        edge_guard="origin_secret",
        cf_rule_kind="none",
        cert_topology="single_le",
        traffic_guard=True,
        cdn_traffic_legs=2,
        probe_log=True,
    ),
}

_COMMON_STATE_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "protocol",
        "tcp_acceleration",
        "vps_public_ipv4",
        "cf_zone",
        "cloudflare_zone_id",
        "sub_download_name",
        "owner_token",
        "subscription_config",
        "mihomo_template_snapshot",
        "scheduled_reboot_enabled",
        "vless_uuid",
        "vless_path",
    }
)

_CDN_FIELDS: frozenset[str] = frozenset({"cf_node_domain", "cf_node_prefix"})

_DIRECT_REALITY_FIELDS: frozenset[str] = frozenset(
    {
        "direct_domain",
        "direct_node_name",
        "reality_private_key",
        "reality_public_key",
        "reality_short_id",
    }
)

# 模式 2 与模式 4 都把 CDN 回源固定到一张源站证书上，共用这个回源域名字段。
_ORIGIN_DOMAIN_FIELDS: frozenset[str] = frozenset({"cf_origin_domain"})

_CLOUDFRONT_FIELDS: frozenset[str] = frozenset(
    {
        "aws_cloudfront_distribution_id",
        "aws_cloudfront_domain",
        "aws_acm_certificate_arn",
    }
)

# 模式 2 与模式 4 都按月份计量 CDN 流量，各自保存本机的熔断上限（GiB）。
_TRAFFIC_GUARD_FIELDS: frozenset[str] = frozenset({"cdn_traffic_protection_gb"})

_GCORE_FIELDS: frozenset[str] = frozenset(
    {
        "gcore_origin_group_id",
        "gcore_cdn_resource_id",
        "gcore_cdn_cname",
        "gcore_edge_cert_id",
    }
)

_TRANSFORM_RULE_FIELDS: frozenset[str] = frozenset(
    {"cloudflare_transform_ruleset_id", "cloudflare_transform_rule_id"}
)


def get_topology(protocol: ProtocolId | str) -> TopologySpec:
    """Return the capability matrix entry for a protocol identifier."""
    try:
        key = protocol if isinstance(protocol, ProtocolId) else ProtocolId(protocol)
    except ValueError as exc:
        raise ValidationError(f"unknown protocol: {protocol!r}") from exc
    return TOPOLOGIES[key]


def required_state_fields(
    protocol: ProtocolId, *, deploy_subscription: bool = True
) -> frozenset[str]:
    """State field names that must hold a non-None value under this topology."""
    spec = TOPOLOGIES[protocol]
    fields = set(_COMMON_STATE_FIELDS)
    if spec.direct_reality:
        fields |= _DIRECT_REALITY_FIELDS
    if spec.cdn_provider != "none":
        fields |= _CDN_FIELDS
    # 模式 2/4 的订阅域名兼作 CDN 节点域名，不部署订阅也拆不掉；模式 1 的
    # 订阅域名只为订阅站服务，不部署订阅时整条链路都不存在。
    if spec.cdn_provider in {"cloudfront", "gcore"} or (
        spec.cdn_provider == "none" and deploy_subscription
    ):
        fields.add("subscription_domain")
    if spec.cdn_provider in {"cloudfront", "gcore"}:
        fields |= _ORIGIN_DOMAIN_FIELDS
    if spec.cdn_provider == "cloudfront":
        fields |= _CLOUDFRONT_FIELDS
    if spec.cdn_provider == "gcore":
        fields |= _GCORE_FIELDS
    if spec.traffic_guard:
        fields |= _TRAFFIC_GUARD_FIELDS
    if spec.edge_guard == "origin_secret":
        fields.add("origin_header_secret")
    if spec.cf_rule_kind == "transform_rule_header":
        fields |= _TRANSFORM_RULE_FIELDS
    return frozenset(fields)


def required_listen_ports(protocol: ProtocolId) -> tuple[int, ...]:
    """Local ports that must be free before installing this topology."""
    spec = TOPOLOGIES[protocol]
    ports = {PORT_PUBLIC_HTTPS}
    if spec.cdn_provider != "none":
        ports.add(PORT_LOCAL_CDN_BACKEND)
    if spec.direct_reality:
        ports.add(PORT_LOCAL_REALITY_CAMOUFLAGE)
    return tuple(sorted(ports))
