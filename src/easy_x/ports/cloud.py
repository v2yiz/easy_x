"""Abstract ports for the cloud providers easy_x provisions and later cleans up."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CF_OWNED_COMMENT_PREFIX,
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
    arn: str = ""
    web_acl_arn: str = ""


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
    """Cloudflare API surface: token, DNS and Transform Rules."""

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


class AwsCloudFrontGateway(Protocol):
    """AWS CLI surface for ACM, WAFv2 Web ACLs, CloudFront and Flat-Rate plans."""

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

    def ensure_cli_version(
        self,
        *,
        follow_latest: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> str: ...

    def ensure_free_plan_subscription(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        distribution_arn: str,
        web_acl_arn: str,
    ) -> None: ...

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None: ...

    def delete_orphan_web_acls(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        scope: Sequence[str] | None = None,
    ) -> tuple[tuple[str, ...], tuple[str, ...]]: ...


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
