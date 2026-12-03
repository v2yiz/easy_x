"""Install progress journal plus the reverse-order application compensation engine."""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace

from easy_x.domain.constants import (
    GCORE_ORIGIN_NFT_TABLE,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import EasyXError, StateError, ValidationError
from easy_x.domain.models import InstallProgress
from easy_x.domain.topology import ProtocolId
from easy_x.workflows._common import read_camouflage_manifest
from easy_x.workflows.container import (
    CERT_RENEW_UNITS,
    CORE_UNITS,
    GCORE_UNITS,
    PROBE_LOG_UNIT,
    REBOOT_UNITS,
    TRAFFIC_GUARD_UNITS,
    ServiceContainer,
)
from easy_x.workflows.state_store import StateStore

# Compensation order for one application deployment. Host initialization is never reverted.
APPLICATION_STEP_ORDER: tuple[str, ...] = (
    "ufw_rules",
    "probe_log",
    "mangle",
    "certbot_lineages",
    "camouflage",
    "core_services",
    "maintenance_timers",
    "gcore_nft_table",
)


@dataclass(frozen=True)
class RollbackReport:
    """What a compensation run reverted and failed to clean up locally."""

    reverted_steps: tuple[str, ...]
    retained_cloud_inventory: tuple[str, ...]
    non_critical_errors: tuple[tuple[str, str], ...] = ()


class InstallJournal:
    """Records application install progress and reverts it in reverse order."""

    def __init__(self, store: StateStore, container: ServiceContainer) -> None:
        self._store = store
        self._container = container

    def start_or_resume(self, protocol: ProtocolId, stage: str = "init") -> InstallProgress:
        progress = self._store.load_progress()
        if progress is not None:
            if progress.protocol != protocol:
                raise StateError(
                    f"安装进度属于 {progress.protocol.value}，不能续装 {protocol.value}"
                )
            return progress
        fresh = InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=protocol,
            stage=stage,
            completed_local_steps=(),
            retained_cloud_inventory=(),
        )
        self._store.save_progress(fresh)
        return fresh

    def record_stage(self, progress: InstallProgress, stage: str) -> InstallProgress:
        updated = replace(progress, stage=stage)
        self._store.save_progress(updated)
        return updated

    def record_local_step(self, progress: InstallProgress, step: str) -> InstallProgress:
        if step not in APPLICATION_STEP_ORDER:
            raise ValidationError(f"未知的本地补偿步骤：{step}")
        if step in progress.completed_local_steps:
            return progress
        updated = replace(
            progress, completed_local_steps=(*progress.completed_local_steps, step)
        )
        self._store.save_progress(updated)
        return updated

    def record_cloud_resource(
        self, progress: InstallProgress, resource_desc: str
    ) -> InstallProgress:
        if resource_desc in progress.retained_cloud_inventory:
            return progress
        updated = replace(
            progress,
            retained_cloud_inventory=(*progress.retained_cloud_inventory, resource_desc),
        )
        self._store.save_progress(updated)
        return updated

    def rollback_local(self, progress: InstallProgress) -> RollbackReport:
        """Revert the registered application steps in reverse order, keeping the host.

        Every registered step is attempted: one failure is reported in
        ``non_critical_errors`` and the remaining steps still run, so a single broken
        piece never strands the rest of the teardown.
        """
        registered = set(progress.completed_local_steps)
        reverted: list[str] = []
        errors: list[tuple[str, str]] = []
        for step in reversed(APPLICATION_STEP_ORDER):
            if step not in registered:
                continue
            try:
                warnings = _STEP_HANDLERS[step](self._container, progress.protocol)
            except (EasyXError, OSError) as exc:
                errors.append((step, str(exc)))
                continue
            if warnings:
                errors.extend(warnings)
            reverted.append(step)
        # 失败只记不改流程：调用方拿得到全部报告，状态文件由调用方决定保留还是删除。
        # Identity goes first: cleanup-partial 需要 progress 才能干活，反过来会死锁。
        self._store.remove_identity()
        self._store.remove_progress()
        return RollbackReport(
            reverted_steps=tuple(reverted),
            retained_cloud_inventory=progress.retained_cloud_inventory,
            non_critical_errors=tuple(errors),
        )


def _revert_maintenance_timers(
    container: ServiceContainer, protocol: ProtocolId
) -> tuple[tuple[str, str], ...]:
    warnings: list[tuple[str, str]] = []
    units = (*TRAFFIC_GUARD_UNITS, *REBOOT_UNITS, *CERT_RENEW_UNITS, *GCORE_UNITS, PROBE_LOG_UNIT)
    for unit in units:
        try:
            container.systemd.remove_unit(unit)
        except (EasyXError, OSError) as exc:
            # One failing unit must not skip the remaining ones.
            warnings.append(("maintenance_timers", f"{unit}: {exc}"))
    return tuple(warnings)


def _revert_core_services(
    container: ServiceContainer, protocol: ProtocolId
) -> tuple[tuple[str, str], ...]:
    warnings: list[tuple[str, str]] = []
    for unit in CORE_UNITS:
        try:
            container.systemd.remove_unit(unit)
        except (EasyXError, OSError) as exc:
            # 单个单元失败不能拦住后面的二进制/配置/订阅清理。
            warnings.append(("core_services", f"{unit}: {exc}"))
    paths = container.paths
    for path in (
        paths.xray_bin,
        paths.xray_config,
        paths.caddy_bin,
        paths.caddy_config,
        container.userinfo_file(),
    ):
        container.fs.remove(path)
    container.fs.remove_tree(paths.subscription_dir)
    return tuple(warnings)


def _revert_camouflage(container: ServiceContainer, protocol: ProtocolId) -> None:
    fs = container.fs
    paths = container.paths
    manifest = paths.camouflage_manifest
    if not fs.exists(manifest):
        return
    for relative, expected_sha in read_camouflage_manifest(fs, manifest):
        target = paths.camouflage_dir / relative
        if not fs.exists(target):
            continue
        if expected_sha is not None:
            actual_sha = hashlib.sha256(fs.read_bytes(target)).hexdigest()
            if actual_sha != expected_sha:
                continue
        fs.remove(target)
    fs.remove(manifest)


def _revert_certbot_lineages(container: ServiceContainer, protocol: ProtocolId) -> None:
    for lineage in container.certbot_lineages(protocol):
        if container.certbot.read_cert_info(lineage) is not None:
            container.certbot.delete_lineage(lineage)


def _revert_mangle(container: ServiceContainer, protocol: ProtocolId) -> None:
    container.mangle.remove_rules()


def _revert_probe_log(container: ServiceContainer, protocol: ProtocolId) -> None:
    container.probe_log.remove()


def _revert_application_rule(container: ServiceContainer, protocol: ProtocolId) -> None:
    container.firewall.delete_stale_rules(only_port=PORT_PUBLIC_HTTPS)


def _revert_gcore_nft_table(
    container: ServiceContainer, protocol: ProtocolId
) -> None:
    """Drop the origin allowlist and its persisted inputs, only for the Gcore topology.

    协议门控与 ``_revert_certbot_lineages`` 对称：模式 1/2/3 在卸载时绝不能碰 ``nft``。
    """
    if protocol is not ProtocolId.REALITY_GCORE:
        return None
    container.origin_ip_set.remove_table(GCORE_ORIGIN_NFT_TABLE)
    for path in (
        container.paths.gcore_origin_nft_file,
        container.paths.gcore_origin_ips_file,
        container.paths.gcore_cdn_ips_file,
    ):
        container.fs.remove(path)
    StateStore(container.fs, container.paths).remove_globalping_token()
    return None


_StepHandler = Callable[[ServiceContainer, ProtocolId], tuple[tuple[str, str], ...] | None]

_STEP_HANDLERS: dict[str, _StepHandler] = {
    "maintenance_timers": _revert_maintenance_timers,
    "core_services": _revert_core_services,
    "camouflage": _revert_camouflage,
    "certbot_lineages": _revert_certbot_lineages,
    "mangle": _revert_mangle,
    "probe_log": _revert_probe_log,
    "ufw_rules": _revert_application_rule,
    "gcore_nft_table": _revert_gcore_nft_table,
}
