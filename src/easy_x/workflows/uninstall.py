"""Uninstall that cleans the cloud first, then reverts local state in a safe order."""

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


def run_uninstall(
    container: ServiceContainer,
    *,
    cf_token: SecretStr | None = None,
    aws_access_key_id: str | None = None,
    aws_secret_access_key: SecretStr | None = None,
) -> UninstallReport:
    """Delete the owned cloud resources, then revert every local step.

    The cloud phase runs as one straight line: DNS records, the transform rule and the
    CloudFront resources this deployment created are each touched exactly once.
    """
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        spec = get_topology(state.protocol)
        token = cf_token if cf_token is not None else store.load_cf_token()
        deleted: list[str] = []
        errors: list[str] = []
        names = (
            (state.cf_origin_domain, state.subscription_domain, state.direct_domain)
            if spec.cdn_provider == "cloudfront"
            else (state.cf_node_domain, state.direct_domain)
        )
        scope: list[str] = []
        for domain in names:
            if domain is not None and domain not in scope:
                scope.append(domain)
        if token is None:
            errors.append("缺少 Cloudflare API Token，跳过 DNS 与 Ruleset 清理")
        if token is not None:
            delete_scoped_dns_records(
                container,
                token,
                state.cloudflare_zone_id,
                tuple(scope),
                deleted=deleted,
                errors=errors,
            )
            ruleset_id = state.cloudflare_transform_ruleset_id
            rule_id = state.cloudflare_transform_rule_id
            if (
                spec.cf_rule_kind == "transform_rule_header"
                and ruleset_id is not None
                and rule_id is not None
            ):
                try:
                    container.cloudflare.delete_ruleset_rule(
                        token,
                        state.cloudflare_zone_id,
                        CF_TRANSFORM_RULESET_PHASE,
                        ruleset_id,
                        rule_id,
                    )
                    deleted.append(f"cloudflare:ruleset:{ruleset_id}")
                except CloudApiError as exc:
                    errors.append(f"cloudflare:ruleset:{ruleset_id} 删除失败：{exc}")
        aws_key = aws_access_key_id.strip() if aws_access_key_id else None
        credentials = (
            (aws_key, aws_secret_access_key)
            if aws_key is not None and aws_secret_access_key is not None
            else None
        )
        distribution_id = state.aws_cloudfront_distribution_id
        certificate_arn = state.aws_acm_certificate_arn
        distribution_deleted = distribution_id is None
        if spec.cdn_provider == "cloudfront" and credentials is None:
            errors.append(
                "缺少 AWS 凭据，跳过 CloudFront 分发与 ACM 清理；"
                "设置 EASY_X_AWS_ACCESS_KEY_ID / EASY_X_AWS_SECRET_ACCESS_KEY 后重跑 uninstall"
            )
        if (
            spec.cdn_provider == "cloudfront"
            and credentials is not None
            and distribution_id is not None
        ):
            try:
                container.cloudfront.delete_distribution(
                    credentials[0], credentials[1], distribution_id
                )
                deleted.append(f"aws:cloudfront:{distribution_id}")
                distribution_deleted = True
            except CloudApiError as exc:
                # The certificate is still in use by the surviving distribution.
                errors.append(f"aws:cloudfront:{distribution_id} 删除失败：{exc}")
        if (
            spec.cdn_provider == "cloudfront"
            and credentials is not None
            and certificate_arn is not None
            and distribution_deleted
        ):
            try:
                container.cloudfront.delete_acm_certificate(
                    credentials[0], credentials[1], certificate_arn
                )
                deleted.append(f"aws:acm:{certificate_arn}")
            except CloudApiError as exc:
                errors.append(f"aws:acm:{certificate_arn} 删除失败：{exc}")
        progress = InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=state.protocol,
            stage="uninstall",
            completed_local_steps=APPLICATION_STEP_ORDER,
            retained_cloud_inventory=(),
        )
        rollback = InstallJournal(store, container).rollback_local(progress)
        if not errors:
            # Local rollback warnings are reported by ``rollback``; only a cloud failure
            # keeps the state file, which is what makes a retry possible.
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
