"""Stateless cloud purge for deployments that no longer have a local state file."""

from collections.abc import Sequence
from dataclasses import dataclass

from easy_x.domain.constants import CF_MANAGED_COMMENT, CF_MANAGED_TAG_VALUE
from easy_x.domain.errors import CloudApiError, StateError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import matches_domain_scope, validate_fqdn
from easy_x.workflows._common import delete_scoped_dns_records
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore


@dataclass(frozen=True)
class PurgeReport:
    """Records removed, records left alone and the failures worth retrying."""

    deleted: tuple[str, ...]
    skipped: tuple[str, ...]
    errors: tuple[str, ...]


def run_purge_cloud(
    container: ServiceContainer,
    *,
    zone_name: str,
    cf_token: SecretStr,
    target_domains: Sequence[str] = (),
    aws_access_key_id: str | None = None,
    aws_secret_access_key: SecretStr | None = None,
) -> PurgeReport:
    """Delete easy_x owned DNS records and matching CloudFront resources without local state."""
    validated_zone = validate_fqdn(zone_name, field_name="zone_name")
    validated_targets = tuple(
        validate_fqdn(domain, field_name="target_domain") for domain in target_domains
    )
    deleted: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        if store.state_exists():
            raise StateError(
                "已存在 state.json，拒绝执行无状态 purge-cloud，请先使用 easy_x uninstall"
            )
        if store.load_progress() is not None:
            raise StateError(
                f"存在未完成的 {container.paths.install_progress_file}；如确认放弃续装，"
                f"请先删除 {container.paths.install_progress_file} 再重试"
            )
        zone_id = container.cloudflare.verify_token_and_zone(cf_token, validated_zone)
        scope = validated_targets or (validated_zone,)
        delete_scoped_dns_records(
            container,
            cf_token,
            zone_id,
            scope,
            deleted=deleted,
            errors=errors,
            skipped=skipped,
        )
        try:
            deleted.extend(
                container.cloudflare.delete_own_transform_rules(cf_token, zone_id, scope)
            )
        except CloudApiError as exc:
            if "returned http 403" in str(exc):
                # 模式 1 的最小令牌没有 Transform Rules 读权限，没有可清的规则。
                skipped.append("cloudflare:ruleset 未清理（令牌无 Transform Rules 权限）")
            else:
                errors.append(f"cloudflare:ruleset 清理失败：{exc}")
        if aws_access_key_id is not None and aws_secret_access_key is not None:
            aws_key = aws_access_key_id.strip()
            try:
                distributions = container.cloudfront.list_distributions(
                    aws_key, aws_secret_access_key
                )
            except CloudApiError as exc:
                errors.append(f"aws:cloudfront 列举失败：{exc}")
                distributions = ()
            deleted_ids: set[str] = set()
            orphan_arns: list[str] = []
            for distribution in distributions:
                managed = distribution.comment == CF_MANAGED_COMMENT and any(
                    matches_domain_scope(alias, scope) for alias in distribution.aliases
                )
                if not managed:
                    continue
                try:
                    container.cloudfront.delete_distribution(
                        aws_key, aws_secret_access_key, distribution.distribution_id
                    )
                except CloudApiError as exc:
                    errors.append(
                        f"aws:cloudfront:{distribution.distribution_id} 删除失败：{exc}"
                    )
                    continue
                deleted_ids.add(distribution.distribution_id)
                deleted.append(f"aws:cloudfront:{distribution.distribution_id}")
                if distribution.acm_certificate_arn not in orphan_arns:
                    orphan_arns.append(distribution.acm_certificate_arn)
            in_use = {
                distribution.acm_certificate_arn
                for distribution in distributions
                if distribution.distribution_id not in deleted_ids
                and distribution.acm_certificate_arn
            }
            try:
                certificates = container.cloudfront.list_acm_certificates(
                    aws_key, aws_secret_access_key
                )
            except CloudApiError as exc:
                errors.append(f"aws:acm 列举失败：{exc}")
                certificates = ()
            for certificate in certificates:
                tagged = (
                    not certificate.in_use_by
                    and certificate.tags.get(CF_MANAGED_COMMENT) == CF_MANAGED_TAG_VALUE
                    and matches_domain_scope(certificate.domain_name, scope)
                )
                if certificate.arn in in_use:
                    continue
                if certificate.arn not in orphan_arns and not tagged:
                    continue
                try:
                    container.cloudfront.delete_acm_certificate(
                        aws_key, aws_secret_access_key, certificate.arn
                    )
                    deleted.append(f"aws:acm:{certificate.arn}")
                except CloudApiError as exc:
                    errors.append(f"aws:acm:{certificate.arn} 删除失败：{exc}")
        else:
            skipped.append("aws:cloudfront/acm 未清理（缺 AWS 凭据）")
    return PurgeReport(deleted=tuple(deleted), skipped=tuple(skipped), errors=tuple(errors))
