"""Stateless cloud purge for deployments that no longer have a local state file."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CF_MANAGED_TAG_VALUE,
    GCORE_NS_DOMAIN_SUFFIXES,
)
from easy_x.domain.errors import CloudApiError, StateError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import matches_domain_scope, validate_fqdn
from easy_x.ports.cloud import DnsRecord
from easy_x.workflows._common import delete_scoped_dns_records
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore


@dataclass(frozen=True)
class PurgeReport:
    """Records removed, records left alone and the failures worth retrying."""

    deleted: tuple[str, ...]
    skipped: tuple[str, ...]
    errors: tuple[str, ...]


def detect_gcore_dns_traces(
    records: Sequence[DnsRecord], scope: Sequence[str]
) -> tuple[str, ...]:
    """Scope-local NS/CNAME records that prove Gcore managed this zone."""
    traces: list[str] = []
    for record in records:
        if not matches_domain_scope(record.name, scope):
            continue
        content = record.content.rstrip(".").lower()
        is_gcore_ns = (
            record.record_type.upper() == "NS"
            and record.name.startswith("_acme-challenge.")
            # 按后缀判定：账号实际用的 Gcore NS 组合不必等于默认那两条。
            and any(
                content == suffix or content.endswith(f".{suffix}")
                for suffix in GCORE_NS_DOMAIN_SUFFIXES
            )
        )
        is_gcore_cname = (
            record.record_type.upper() == "CNAME" and content.endswith(".gcdn.co")
        )
        if is_gcore_ns or is_gcore_cname:
            traces.append(record.name)
    return tuple(dict.fromkeys(traces))


def purge_gcore_resources(
    container: ServiceContainer,
    token: SecretStr,
    scope: Sequence[str],
    *,
    deleted: list[str],
    errors: list[str],
) -> None:
    """Delete Gcore resources whose user CNAME falls inside ``scope`` (never others)."""
    try:
        resources = container.gcore.list_cdn_resources(token)
    except CloudApiError as exc:
        errors.append(f"gcore:cdn_resources 列举失败：{exc}")
        return
    targets = [entry for entry in resources if matches_domain_scope(entry.user_cname, scope)]
    target_ids = {entry.resource_id for entry in targets}
    remaining = [entry for entry in resources if entry.resource_id not in target_ids]
    shared_certs = {entry.ssl_data for entry in remaining if entry.ssl_data is not None}
    shared_groups = {entry.origin_group_id for entry in remaining}
    for resource in targets:
        label = f"gcore:cdn_resource:{resource.resource_id}"
        try:
            container.gcore.delete_cdn_resource(token, resource.resource_id)
            deleted.append(label)
        except CloudApiError as exc:
            if "404" in str(exc):
                # 资源已在控制台被删掉：证书与源站组仍可能残留，必须照常往下清。
                deleted.append(label)
            else:
                errors.append(f"{label} 删除失败：{exc}")
                continue
        if resource.ssl_data is not None and resource.ssl_data not in shared_certs:
            cert_label = f"gcore:edge_cert:{resource.ssl_data}"
            try:
                container.gcore.delete_edge_certificate(token, resource.ssl_data)
                deleted.append(cert_label)
            except CloudApiError as exc:
                if "404" in str(exc):
                    deleted.append(cert_label)
                else:
                    errors.append(f"{cert_label} 删除失败：{exc}")
        if resource.origin_group_id and resource.origin_group_id not in shared_groups:
            group_label = f"gcore:origin_group:{resource.origin_group_id}"
            try:
                container.gcore.delete_origin_group(token, resource.origin_group_id)
                deleted.append(group_label)
            except CloudApiError as exc:
                if "404" in str(exc):
                    deleted.append(group_label)
                else:
                    errors.append(f"{group_label} 删除失败：{exc}")


def run_purge_cloud(
    container: ServiceContainer,
    *,
    cf_token: SecretStr,
    zone_name: str | None = None,
    all_zones: bool = False,
    target_domains: Sequence[str] = (),
    aws_access_key_id: str | None = None,
    aws_secret_access_key: SecretStr | None = None,
    gcore_api_token: SecretStr | None = None,
    prompt_gcore_token: Callable[[], SecretStr | None] | None = None,
    on_step: Callable[[str], None] | None = None,
) -> PurgeReport:
    """Delete easy_x owned DNS records and matching CloudFront resources without local state.

    ``on_step`` gets one line before and one after every step: deleting a CloudFront
    distribution polls for minutes, and a silent terminal looks like a hang.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    if all_zones == (zone_name is not None):
        raise ValidationError("必须且只能指定 zone_name 或 all_zones 之一")
    if all_zones and target_domains:
        raise ValidationError("清理 Token 可见的所有 Zone 时不能再指定目标域名")
    validated_zone = (
        None if zone_name is None else validate_fqdn(zone_name, field_name="zone_name")
    )
    validated_targets = tuple(
        validate_fqdn(domain, field_name="target_domain") for domain in target_domains
    )
    # None 表示“Token 可见的所有 Zone”：此时不再按域名收敛 CloudFront/ACM。
    aws_scope: tuple[str, ...] | None = (
        None
        if validated_zone is None
        else (validated_targets or (validated_zone,))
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
        if validated_zone is None:
            notify("开始：列出 Token 可见的所有 Zone")
            zones = container.cloudflare.list_active_zones(cf_token)
            notify(f"已完成：Zone 列举（{len(zones)} 个）")
        else:
            zones = (
                (
                    container.cloudflare.verify_token_and_zone(cf_token, validated_zone),
                    validated_zone,
                ),
            )
        gcore_traces: list[str] = []
        for zone_id, zone_name in zones:
            zone = validate_fqdn(zone_name, field_name="zone")
            scope = (zone,) if validated_zone is None else (validated_targets or (zone,))
            try:
                gcore_traces.extend(
                    detect_gcore_dns_traces(
                        container.cloudflare.list_dns_records(cf_token, zone_id), scope
                    )
                )
            except CloudApiError as exc:
                errors.append(f"cloudflare:dns 列举失败（{zone_id}）：{exc}")
            notify(f"开始：清理 Zone {zone} 的 DNS 记录与 Transform Rule")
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
                # 模式 1 与模式 2 的最小令牌没有 Transform Rules 读权限，没有可清的规则。
                denied = "returned http 403" in str(exc)
                (skipped if denied else errors).append(
                    "cloudflare:ruleset 未清理（令牌无 Transform Rules 权限）"
                    if denied
                    else f"cloudflare:ruleset 清理失败（{zone}）：{exc}"
                )
            notify(f"已完成：Zone {zone}")
        gcore_scope = validated_targets or tuple(zone_name for _id, zone_name in zones)
        resolved_gcore_token = gcore_api_token
        if resolved_gcore_token is None and gcore_traces and prompt_gcore_token is not None:
            resolved_gcore_token = prompt_gcore_token()
        if resolved_gcore_token is not None:
            notify("开始：清理作用域内的 Gcore 资源")
            purge_gcore_resources(
                container,
                resolved_gcore_token,
                gcore_scope,
                deleted=deleted,
                errors=errors,
            )
            notify("已完成：Gcore 资源清理")
        elif gcore_traces:
            errors.append(
                "检测到 Gcore 托管 DNS 痕迹（"
                f"{'、'.join(gcore_traces)}）但缺少 Gcore API Token；"
                "请设置 EASY_X_GCORE_API_TOKEN 后重跑 sudo easy_x purge-cloud 以清理 Gcore 资源"
            )
        else:
            skipped.append("gcore 未清理（作用域内无 Gcore 托管痕迹）")
        if aws_access_key_id is not None and aws_secret_access_key is not None:
            aws_key = aws_access_key_id.strip()
            notify("开始：列出 CloudFront 分发")
            try:
                distributions = container.cloudfront.list_distributions(
                    aws_key, aws_secret_access_key
                )
            except CloudApiError as exc:
                errors.append(f"aws:cloudfront 列举失败：{exc}")
                distributions = ()
            notify(f"已完成：CloudFront 分发列举（{len(distributions)} 个）")
            deleted_ids: set[str] = set()
            orphan_arns: list[str] = []
            for distribution in distributions:
                managed = distribution.comment == CF_MANAGED_COMMENT and (
                    aws_scope is None
                    or any(
                        matches_domain_scope(alias, aws_scope)
                        for alias in distribution.aliases
                    )
                )
                if not managed:
                    continue
                notify(
                    f"开始：禁用并删除 CloudFront 分发 {distribution.distribution_id}"
                    "（AWS 侧通常要 5-15 分钟）"
                )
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
                notify(f"已完成：CloudFront 分发 {distribution.distribution_id} 删除")
                if distribution.acm_certificate_arn not in orphan_arns:
                    orphan_arns.append(distribution.acm_certificate_arn)
            in_use = {
                distribution.acm_certificate_arn
                for distribution in distributions
                if distribution.distribution_id not in deleted_ids
                and distribution.acm_certificate_arn
            }
            notify("开始：列出 ACM 证书")
            try:
                certificates = container.cloudfront.list_acm_certificates(
                    aws_key, aws_secret_access_key
                )
            except CloudApiError as exc:
                errors.append(f"aws:acm 列举失败：{exc}")
                certificates = ()
            notify(f"已完成：ACM 证书列举（{len(certificates)} 个）")
            for certificate in certificates:
                tagged = (
                    not certificate.in_use_by
                    and certificate.tags.get(CF_MANAGED_COMMENT) == CF_MANAGED_TAG_VALUE
                    and (
                        aws_scope is None
                        or matches_domain_scope(certificate.domain_name, aws_scope)
                    )
                )
                if certificate.arn in in_use:
                    continue
                if certificate.arn not in orphan_arns and not tagged:
                    continue
                try:
                    notify(f"开始：删除 ACM 证书 {certificate.arn}")
                    container.cloudfront.delete_acm_certificate(
                        aws_key, aws_secret_access_key, certificate.arn
                    )
                    deleted.append(f"aws:acm:{certificate.arn}")
                    notify("已完成：ACM 证书删除")
                except CloudApiError as exc:
                    errors.append(f"aws:acm:{certificate.arn} 删除失败：{exc}")
        else:
            skipped.append("aws:cloudfront/acm 未清理（缺 AWS 凭据）")
            notify("已跳过：缺少 AWS 凭据，未清理 CloudFront 与 ACM")
    return PurgeReport(
        deleted=tuple(deleted),
        skipped=tuple(dict.fromkeys(skipped)),
        errors=tuple(errors),
    )
