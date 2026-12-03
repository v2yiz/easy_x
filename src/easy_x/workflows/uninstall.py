"""Uninstall that cleans the cloud first, then reverts local state in a safe order."""

from collections.abc import Callable
from dataclasses import dataclass

from easy_x.adapters.cloudflare import CF_TRANSFORM_RULESET_PHASE
from easy_x.domain.constants import INSTALL_PROGRESS_SCHEMA_VERSION
from easy_x.domain.errors import CloudApiError, StateError
from easy_x.domain.models import InstallProgress, SecretStr
from easy_x.domain.topology import get_topology
from easy_x.workflows._common import delete_scoped_dns_records
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.journal import APPLICATION_STEP_ORDER, InstallJournal, RollbackReport
from easy_x.workflows.state_store import StateStore


@dataclass(frozen=True)
class UninstallReport:
    """Cloud resources removed, cloud failures kept for retry, and the local rollback."""

    cloud_deleted: tuple[str, ...]
    cloud_errors: tuple[str, ...]
    local_rollback: RollbackReport


def _delete_gcore_owned(
    label: str,
    action: Callable[[], None],
    *,
    deleted: list[str],
    errors: list[str],
) -> None:
    """Run one idempotent Gcore delete; an http 404 counts as already deleted."""
    try:
        action()
        deleted.append(label)
    except CloudApiError as exc:
        if "404" in str(exc):
            deleted.append(label)
        else:
            errors.append(f"{label} 删除失败：{exc}")


def run_uninstall(
    container: ServiceContainer,
    *,
    cf_token: SecretStr | None = None,
    aws_access_key_id: str | None = None,
    aws_secret_access_key: SecretStr | None = None,
    gcore_api_token: SecretStr | None = None,
    on_step: Callable[[str], None] | None = None,
) -> UninstallReport:
    """Delete the owned cloud resources, then revert every local step.

    The cloud phase runs as one straight line: DNS records, the transform rule and the
    CloudFront resources this deployment created are each touched exactly once.
    ``on_step`` gets one line before and one after every step: deleting a CloudFront
    distribution polls for minutes, and a silent terminal looks like a hang.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        spec = get_topology(state.protocol)
        token = cf_token if cf_token is not None else store.load_cf_token()
        deleted: list[str] = []
        errors: list[str] = []
        if spec.cdn_provider in {"cloudfront", "gcore"}:
            names: tuple[str | None, ...] = (
                state.cf_origin_domain,
                state.subscription_domain,
                state.direct_domain,
            )
        elif spec.cdn_provider == "cloudflare":
            names = (state.cf_node_domain, state.direct_domain)
        else:
            names = (state.subscription_domain, state.direct_domain)
        scope: list[str] = []
        for domain in names:
            if domain is not None and domain not in scope:
                scope.append(domain)
        if token is None:
            errors.append("缺少 Cloudflare API Token，跳过 DNS 与 Ruleset 清理")
            notify("已跳过：缺少 Cloudflare API Token，未清理 DNS 与 Ruleset")
        if token is not None:
            notify(f"开始：清理 Cloudflare DNS 记录（{'、'.join(scope)}）")
            delete_scoped_dns_records(
                container,
                token,
                state.cloudflare_zone_id,
                tuple(scope),
                deleted=deleted,
                errors=errors,
            )
            notify("已完成：Cloudflare DNS 清理")
            ruleset_id = state.cloudflare_transform_ruleset_id
            rule_id = state.cloudflare_transform_rule_id
            if (
                spec.cf_rule_kind == "transform_rule_header"
                and ruleset_id is not None
                and rule_id is not None
            ):
                notify(f"开始：删除 Cloudflare Transform Rule（{ruleset_id}）")
                try:
                    container.cloudflare.delete_ruleset_rule(
                        token,
                        state.cloudflare_zone_id,
                        CF_TRANSFORM_RULESET_PHASE,
                        ruleset_id,
                        rule_id,
                    )
                    deleted.append(f"cloudflare:ruleset:{ruleset_id}")
                    notify("已完成：Cloudflare Transform Rule 删除")
                except CloudApiError as exc:
                    errors.append(f"cloudflare:ruleset:{ruleset_id} 删除失败：{exc}")
        if spec.cdn_provider == "gcore":
            if gcore_api_token is None:
                errors.append(
                    "缺少 Gcore API Token，跳过 Gcore 资源清理（"
                    f"resource_id={state.gcore_cdn_resource_id}, "
                    f"cert_id={state.gcore_edge_cert_id}, "
                    f"group_id={state.gcore_origin_group_id}）；"
                    "设置 EASY_X_GCORE_API_TOKEN 后重跑 sudo easy_x uninstall"
                )
                notify("已跳过：缺少 Gcore API Token，未清理 Gcore 资源")
            else:
                notify("开始：删除 Gcore CDN Resource、边缘证书与 Origin Group")
                gcore_token = gcore_api_token
                resource_id = state.gcore_cdn_resource_id
                cert_id = state.gcore_edge_cert_id
                group_id = state.gcore_origin_group_id
                if resource_id is not None:
                    _delete_gcore_owned(
                        f"gcore:cdn_resource:{resource_id}",
                        lambda: container.gcore.delete_cdn_resource(gcore_token, resource_id),
                        deleted=deleted,
                        errors=errors,
                    )
                if cert_id is not None:
                    _delete_gcore_owned(
                        f"gcore:edge_cert:{cert_id}",
                        lambda: container.gcore.delete_edge_certificate(gcore_token, cert_id),
                        deleted=deleted,
                        errors=errors,
                    )
                if group_id is not None:
                    _delete_gcore_owned(
                        f"gcore:origin_group:{group_id}",
                        lambda: container.gcore.delete_origin_group(gcore_token, group_id),
                        deleted=deleted,
                        errors=errors,
                    )
                notify("已完成：Gcore 资源删除")
        aws_key = aws_access_key_id.strip() if aws_access_key_id else None
        credentials = (
            (aws_key, aws_secret_access_key)
            if aws_key is not None and aws_secret_access_key is not None
            else None
        )
        distribution_id = state.aws_cloudfront_distribution_id
        certificate_arn = state.aws_acm_certificate_arn
        if spec.cdn_provider == "cloudfront" and credentials is None:
            errors.append(
                "缺少 AWS 凭据，跳过 CloudFront 分发与 ACM 清理；"
                "设置 EASY_X_AWS_ACCESS_KEY_ID / EASY_X_AWS_SECRET_ACCESS_KEY 后重跑 uninstall"
            )
            notify("已跳过：缺少 AWS 凭据，未清理 CloudFront 与 ACM")
        if (
            spec.cdn_provider == "cloudfront"
            and credentials is not None
            and distribution_id is not None
        ):
            notify(
                f"开始：禁用并删除 CloudFront 分发 {distribution_id}"
                "（先禁用、等部署完再删，AWS 侧通常要 5-15 分钟）"
            )
            try:
                container.cloudfront.delete_distribution(
                    credentials[0], credentials[1], distribution_id
                )
                deleted.append(f"aws:cloudfront:{distribution_id}")
                notify(f"已完成：CloudFront 分发 {distribution_id} 删除")
            except CloudApiError as exc:
                errors.append(f"aws:cloudfront:{distribution_id} 删除失败：{exc}")
        if (
            spec.cdn_provider == "cloudfront"
            and credentials is not None
            and certificate_arn is not None
        ):
            # 分发删失败也照样试证书：真的仍被占用时 AWS 会以 ResourceInUseException 拒绝，
            # 那是可重试的报错；反过来跳过证书就把残留留到下一轮，反而更难收拾。
            notify(f"开始：删除 ACM 证书 {certificate_arn}")
            try:
                container.cloudfront.delete_acm_certificate(
                    credentials[0], credentials[1], certificate_arn
                )
                deleted.append(f"aws:acm:{certificate_arn}")
                notify("已完成：ACM 证书删除")
            except CloudApiError as exc:
                errors.append(f"aws:acm:{certificate_arn} 删除失败：{exc}")
        notify("开始：回滚本机配置、单元与证书")
        progress = InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=state.protocol,
            stage="uninstall",
            completed_local_steps=APPLICATION_STEP_ORDER,
            retained_cloud_inventory=(),
        )
        rollback = InstallJournal(store, container).rollback_local(progress)
        notify(f"已完成：本机回滚（{len(rollback.reverted_steps)} 个步骤）")
        if not errors and not rollback.non_critical_errors:
            # 云端与本机回滚都干净才删状态：任一步失败都会保留 state.json，重跑即可重试。
            store.remove_state()
            store.remove_cf_token()
        return UninstallReport(
            cloud_deleted=tuple(deleted), cloud_errors=tuple(errors), local_rollback=rollback
        )


def run_cleanup_partial(container: ServiceContainer) -> RollbackReport:
    """Revert a half-finished install, refusing outright when a node is already installed."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        if store.state_exists():
            raise StateError("已存在 state.json，拒绝执行 cleanup-partial")
        progress = store.load_progress()
        if progress is None:
            raise StateError(
                f"没有 {container.paths.install_progress_file.name}，无需清理"
            )
        return InstallJournal(store, container).rollback_local(progress)
