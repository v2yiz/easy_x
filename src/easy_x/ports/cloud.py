"""Abstract ports for the cloud providers easy_x provisions and later cleans up."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CF_OWNED_COMMENT_PREFIX,
    GCORE_PROPAGATION_INTERVAL_SECONDS,
    GCORE_PROPAGATION_MAX_ATTEMPTS,
)
from easy_x.domain.models import SecretStr


@dataclass(frozen=True)
class DnsRecord:
    """One DNS record as stored by Cloudflare."""

    id: str
    record_type: str
    name: str
    content: str
    proxied: bool
    ttl: int
    comment: str = ""


@dataclass(frozen=True)
class ZoneSettingsSnapshot:
    """Read-only preflight snapshot of the zone settings easy_x depends on."""

    ssl_mode: str


@dataclass(frozen=True)
class CloudFrontDistribution:
    """One CloudFront distribution owned by easy_x."""

    distribution_id: str
    domain_name: str
    status: str
    enabled: bool
    aliases: tuple[str, ...]
    origin_domain: str
    acm_certificate_arn: str
    etag: str = ""
    comment: str = ""


@dataclass(frozen=True)
class AcmCertificateSummary:
    """One ACM certificate with the tags and in-use state the purge needs."""

    arn: str
    domain_name: str
    in_use_by: tuple[str, ...]
    tags: Mapping[str, str]


@dataclass(frozen=True)
class CertbotCertInfo:
    """Certbot lineage paths and the certificate actually presented on the wire."""

    lineage: str
    cert_path: Path
    privkey_path: Path
    fullchain_path: Path
    domains: tuple[str, ...]
    not_after_utc: datetime
    sha256_fingerprint: str


class CloudflareGateway(Protocol):
    """Cloudflare API surface: token, DNS and Origin Rules."""

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str: ...

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot: ...

    def list_active_zones(self, token: SecretStr) -> tuple[tuple[str, str], ...]: ...

    def list_dns_records(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str | None = None,
        record_type: str | None = None,
    ) -> tuple[DnsRecord, ...]: ...

    def upsert_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record_type: str,
        name: str,
        content: str,
        proxied: bool,
        ttl: int = 1,
        comment: str = CF_MANAGED_COMMENT,
        confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    ) -> DnsRecord: ...

    def delete_owned_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record: DnsRecord,
        expected_comment_prefix: str = CF_OWNED_COMMENT_PREFIX,
    ) -> bool: ...

    def ensure_transform_rule_header(
        self,
        token: SecretStr,
        zone_id: str,
        hostname: str,
        header_secret: SecretStr,
    ) -> tuple[str, str]: ...

    def delete_ruleset_rule(
        self, token: SecretStr, zone_id: str, phase: str, ruleset_id: str, rule_id: str
    ) -> None: ...

    def delete_own_transform_rules(
        self, token: SecretStr, zone_id: str, scope: Sequence[str]
    ) -> tuple[str, ...]: ...

    def ensure_ns_delegation(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str,
        nameservers: Sequence[str],
        ttl: int = 1,
        comment: str = CF_MANAGED_COMMENT,
    ) -> tuple[DnsRecord, ...]:
        """Ensure every NS target exists on ``name`` without touching user NS records."""
        ...


class AwsCloudFrontGateway(Protocol):
    """AWS CLI surface for ACM certificates and CloudFront distributions."""

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]: ...

    def wait_acm_issued(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        cert_arn: str,
        *,
        timeout_seconds: float = 300.0,
    ) -> None: ...

    def delete_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> None: ...

    def list_distributions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[CloudFrontDistribution, ...]: ...

    def list_acm_certificates(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[AcmCertificateSummary, ...]: ...

    def ensure_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        alias: str,
        origin_domain: str,
        acm_certificate_arn: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> CloudFrontDistribution: ...

    def wait_distribution_deployed(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None: ...

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None: ...


GcoreEdgeCertState = Literal["ACTIVE", "PENDING", "FAILED", "CANCELLED", "UNKNOWN"]


@dataclass(frozen=True)
class GcoreOriginGroup:
    """One Gcore CDN origin group owned by easy_x."""

    group_id: int
    name: str
    origin_domain: str
    origin_port: int = 443


@dataclass(frozen=True)
class GcoreCdnResource:
    """One Gcore CDN resource snapshot returned by list/get/ensure."""

    resource_id: int
    user_cname: str
    account_cname: str
    origin_group_id: int
    status: str
    ssl_enabled: bool
    ssl_data: int | None
    origin_header_present: bool


@dataclass(frozen=True)
class GcoreEdgeCertStatus:
    """Status snapshot for a Gcore-managed Let's Encrypt edge certificate."""

    cert_id: int | None
    status: GcoreEdgeCertState
    use_dns01_le_challenge: bool
    error_detail: str = ""


@dataclass(frozen=True)
class GcoreOriginIpList:
    """Official Gcore CDN egress CIDR/IP snapshot for the preferred-IP candidate pool."""

    ipv4_cidrs: tuple[str, ...]
    ipv6_cidrs: tuple[str, ...]
    fetched_at_utc: str


@dataclass(frozen=True)
class GcoreWaitResult:
    """Outcome of bounded Gcore edge/cert propagation polling (timeout is non-fatal)."""

    ready: bool
    elapsed_seconds: float
    attempts: int
    resource_status: str
    cert_status: GcoreEdgeCertState
    cert_id: int
    warning: str | None = None


class GcoreGateway(Protocol):
    """Gcore CDN REST API surface: account CNAME, origin groups, resources, certs, purge, IPs."""

    def verify_token_and_get_account_cname(self, token: SecretStr) -> str:
        """Validate an APIKey token via ``GET /cdn/clients/me`` and return the account ``cname``."""
        ...

    def fetch_dns_nameservers(self, token: SecretStr) -> tuple[str, ...]:
        """Read the account's Gcore DNS nameservers from ``/dns/v2/platform/info``."""
        ...

    def ensure_origin_group(
        self,
        token: SecretStr,
        *,
        name: str,
        origin_domain: str,
        origin_port: int = 443,
    ) -> GcoreOriginGroup: ...

    def list_origin_groups(self, token: SecretStr) -> tuple[GcoreOriginGroup, ...]: ...

    def delete_origin_group(self, token: SecretStr, group_id: int) -> None: ...

    def ensure_cdn_resource(
        self,
        token: SecretStr,
        *,
        user_cname: str,
        origin_group_id: int,
        origin_domain: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> GcoreCdnResource: ...

    def get_cdn_resource(self, token: SecretStr, resource_id: int) -> GcoreCdnResource | None: ...

    def list_cdn_resources(self, token: SecretStr) -> tuple[GcoreCdnResource, ...]: ...

    def delete_cdn_resource(self, token: SecretStr, resource_id: int) -> None: ...

    def issue_edge_le_certificate(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        user_cname: str,
    ) -> GcoreEdgeCertStatus:
        """Trigger LE DNS-01 issuance after checking the challenge type and ``cert_id``."""
        ...

    def get_edge_cert_status(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        cert_id: int | None = None,
    ) -> GcoreEdgeCertStatus: ...

    def retry_edge_le_certificate(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        cert_id: int,
        user_cname: str,
    ) -> GcoreEdgeCertStatus:
        """Force-retry (or reissue) a failed certificate; returns a positive ``cert_id``."""
        ...

    def delete_edge_certificate(self, token: SecretStr, cert_id: int) -> None: ...

    def wait_edge_ready(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        user_cname: str,
        cert_id: int,
        max_attempts: int = GCORE_PROPAGATION_MAX_ATTEMPTS,
        interval_seconds: float = GCORE_PROPAGATION_INTERVAL_SECONDS,
        on_progress: Callable[[int, int, float, str], None] | None = None,
    ) -> GcoreWaitResult:
        """Poll resource + cert with the injected clock; warn-only on timeout."""
        ...

    def purge_resource_cache(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        paths: Sequence[str] = (),
    ) -> None: ...

    def fetch_origin_ip_list(self) -> GcoreOriginIpList: ...

    def fetch_public_edge_ips(self) -> tuple[str, ...]: ...

    def fetch_geofeed_csv(self) -> str: ...


class CertbotGateway(Protocol):
    """Certbot DNS-01 surface scoped to one lineage at a time."""

    def issue_or_renew_dns_cf(
        self,
        lineage: str,
        domains: Sequence[str],
        *,
        cf_token: SecretStr,
        staging: bool = False,
    ) -> CertbotCertInfo: ...

    def delete_lineage(self, lineage: str) -> None: ...

    def read_cert_info(self, lineage: str) -> CertbotCertInfo | None: ...

    def verify_tls_handshake_fingerprint(
        self,
        host: str,
        port: int,
        *,
        expected_sha256: str,
        resolve_ip: str | None = None,
        timeout: float = 15.0,
    ) -> str: ...
