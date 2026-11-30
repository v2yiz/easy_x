"""Shared workflow steps: DNS scoping, CloudFront convergence and the probe LOG unit."""

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from easy_x.domain.errors import CloudApiError, StateError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import matches_domain_scope
from easy_x.ports.cloud import CloudFrontDistribution, DnsRecord
from easy_x.ports.system import FileStore
from easy_x.workflows.container import ServiceContainer, install_probe_log_unit


def delete_scoped_dns_records(
    container: ServiceContainer,
    token: SecretStr,
    zone_id: str,
    scope: Sequence[str],
    *,
    deleted: list[str],
    errors: list[str],
    skipped: list[str] | None = None,
) -> None:
    """Delete every easy_x-owned record inside scope, one failure per record."""
    try:
        records = container.cloudflare.list_dns_records(token, zone_id)
    except CloudApiError as exc:
        errors.append(f"cloudflare:dns 列举失败：{exc}")
        return
    for record in records:
        if not matches_domain_scope(record.name, scope):
            continue
        label = f"cloudflare:dns:{record.name}"
        try:
            removed = container.cloudflare.delete_owned_dns_record(
                token,
                zone_id,
                record=record,
            )
        except CloudApiError as exc:
            errors.append(f"{label} 删除失败：{exc}")
            continue
        if removed:
            deleted.append(label)
        elif skipped is not None:
            skipped.append(label)


def converge_cloudfront_distribution(
    container: ServiceContainer,
    token: SecretStr,
    zone_id: str,
    *,
    aws_access_key_id: str,
    aws_secret_access_key: SecretStr,
    origin_domain: str,
    subscription_domain: str,
    certificate_arn: str,
    origin_secret: SecretStr,
    origin_ipv4: str,
    origin_header_name: str,
    confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
) -> CloudFrontDistribution:
    """Point the origin A record and the subscription CNAME at one distribution."""
    container.cloudflare.upsert_dns_record(
        token,
        zone_id,
        record_type="A",
        name=origin_domain,
        content=origin_ipv4,
        proxied=False,
        confirm_takeover=confirm_takeover,
    )
    distribution = container.cloudfront.ensure_distribution(
        aws_access_key_id,
        aws_secret_access_key,
        alias=subscription_domain,
        origin_domain=origin_domain,
        acm_certificate_arn=certificate_arn,
        origin_header_name=origin_header_name,
        origin_header_secret=origin_secret,
    )
    container.cloudflare.upsert_dns_record(
        token,
        zone_id,
        record_type="CNAME",
        name=subscription_domain,
        content=distribution.domain_name,
        proxied=False,
        confirm_takeover=confirm_takeover,
    )
    return distribution


def ensure_probe_log_ready(container: ServiceContainer) -> None:
    """Install the GFW probe LOG rule together with its boot-time unit."""
    container.probe_log.install()
    install_probe_log_unit(container)


def read_camouflage_manifest(
    fs: FileStore, manifest_path: Path
) -> tuple[tuple[str, str | None], ...]:
    """Parse ``(relative_path, expected_sha256)`` pairs from the camouflage manifest."""
    try:
        loaded: object = json.loads(fs.read_text(manifest_path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateError("伪装站受管清单不是合法 JSON") from exc
    entries = loaded.get("files") if isinstance(loaded, Mapping) else None
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        return ()
    parsed: list[tuple[str, str | None]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        relative = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(relative, str) or not relative:
            continue
        sha = expected_sha if isinstance(expected_sha, str) and expected_sha else None
        parsed.append((relative, sha))
    return tuple(parsed)
