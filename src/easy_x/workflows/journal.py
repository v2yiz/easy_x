"""Install progress journal plus the reverse-order local compensation engine."""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace

from easy_x.domain.constants import INSTALL_PROGRESS_SCHEMA_VERSION
from easy_x.domain.errors import EasyXError, RollbackError, StateError, ValidationError
from easy_x.domain.models import InstallProgress
from easy_x.domain.topology import ProtocolId
from easy_x.workflows._common import read_camouflage_manifest
from easy_x.workflows.container import (
    CERT_RENEW_UNITS,
    CORE_UNITS,
    PROBE_LOG_UNIT,
    REBOOT_UNITS,
    SKYLINE_SETUP_UNIT,
    TRAFFIC_GUARD_UNITS,
    ServiceContainer,
    remove_skyline_setup_unit,
)
from easy_x.workflows.state_store import StateStore

LOCAL_STEP_ORDER: tuple[str, ...] = (
    "ufw_snapshot",
    "ufw_rules",
    "ipv4_bbr",
    "ssh_port",
    "fail2ban",
    "probe_log",
    "mangle",
    "certbot_lineages",
    "camouflage",
    "core_services",
    "maintenance_timers",
)
_FIREWALL_STEPS: frozenset[str] = frozenset({"ufw_rules", "ufw_snapshot"})
CRITICAL_ROLLBACK_STEPS: frozenset[str] = frozenset(
    {"ssh_port", "ufw_snapshot", "ufw_rules", "mangle", "probe_log"}
)


@dataclass(frozen=True)
class RollbackReport:
    """What a compensation run reverted, kept in the cloud and failed to clean."""

    reverted_steps: tuple[str, ...]
    retained_cloud_inventory: tuple[str, ...]
    non_critical_errors: tuple[tuple[str, str], ...] = ()


class InstallJournal:
    """Records install progress and reverts registered local steps in reverse order."""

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
        if step not in LOCAL_STEP_ORDER:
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

    def rollback_local(
        self, progress: InstallProgress, *, remove_state_on_success: bool = False
    ) -> RollbackReport:
        """Revert registered local steps in reverse order without touching any cloud API."""
        registered = set(progress.completed_local_steps)
        reverted: list[str] = []
        errors: list[tuple[str, str]] = []
        firewall_reverted = False
        for step in reversed(LOCAL_STEP_ORDER):
            if step not in registered:
                continue
            if step in _FIREWALL_STEPS and firewall_reverted:
                reverted.append(step)
                continue
            try:
                warnings = _STEP_HANDLERS[step](self, progress)
            except (EasyXError, OSError) as exc:
                if step in CRITICAL_ROLLBACK_STEPS:
                    raise RollbackError(f"本地补偿步骤 {step} 失败：{exc}") from exc
                errors.append((step, str(exc)))
                continue
            if warnings:
                errors.extend(warnings)
            if step in _FIREWALL_STEPS:
                firewall_reverted = True
            reverted.append(step)
        # Warnings never block teardown; only a critical step (which raises above) aborts
        # the rollback and leaves the progress/identity files for a retry.
        self._store.remove_progress()
        self._store.remove_identity()
        if remove_state_on_success:
            self._store.remove_state()
            self._store.remove_cf_token()
        return RollbackReport(
            reverted_steps=tuple(reverted),
            retained_cloud_inventory=progress.retained_cloud_inventory,
            non_critical_errors=tuple(errors),
        )

    def _revert_maintenance_timers(
        self, progress: InstallProgress
    ) -> tuple[tuple[str, str], ...]:
        warnings: list[tuple[str, str]] = []
        units = (*TRAFFIC_GUARD_UNITS, *REBOOT_UNITS, *CERT_RENEW_UNITS, PROBE_LOG_UNIT)
        for unit in units:
            try:
                self._container.systemd.remove_unit(unit)
            except (EasyXError, OSError) as exc:
                # One failing unit must not skip the remaining ones.
                warnings.append(("maintenance_timers", f"{unit}: {exc}"))
        return tuple(warnings)

    def _revert_core_services(self, progress: InstallProgress) -> None:
        for unit in CORE_UNITS:
            self._container.systemd.remove_unit(unit)
        paths = self._container.paths
        for path in (
            paths.xray_bin,
            paths.xray_config,
            paths.caddy_bin,
            paths.caddy_config,
            paths.traffic_state_file,
            self._container.userinfo_file(),
        ):
            self._container.fs.remove(path)
        self._container.fs.remove_tree(paths.subscription_dir)

    def _revert_camouflage(self, progress: InstallProgress) -> None:
        fs = self._container.fs
        paths = self._container.paths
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

    def _revert_certbot_lineages(self, progress: InstallProgress) -> None:
        container = self._container
        for lineage in container.certbot_lineages(progress.protocol):
            if container.certbot.read_cert_info(lineage) is not None:
                container.certbot.delete_lineage(lineage)

    def _revert_mangle(self, progress: InstallProgress) -> None:
        self._container.mangle.remove_rules()

    def _revert_probe_log(self, progress: InstallProgress) -> None:
        self._container.probe_log.remove()

    def _revert_firewall(self, progress: InstallProgress) -> None:
        snapshot = self._container.paths.ufw_snapshot_file
        if self._container.fs.exists(snapshot):
            self._container.firewall.restore_from_snapshot(snapshot)
            self._container.fs.remove(snapshot)
        else:
            self._container.firewall.delete_stale_rules()

    def _revert_fail2ban(self, progress: InstallProgress) -> None:
        self._container.host_init.remove_fail2ban_config()

    def _revert_ssh_port(self, progress: InstallProgress) -> None:
        self._container.host_init.restore_ssh_port()

    def _revert_ipv4_bbr(
        self, progress: InstallProgress
    ) -> tuple[tuple[str, str], ...]:
        container = self._container
        paths = container.paths
        warnings: list[tuple[str, str]] = []
        has_skyline_trace = (
            container.fs.exists(paths.kernel_reboot_marker)
            or container.fs.exists(paths.skyline_source_dir)
            or container.fs.exists(paths.systemd_dir / SKYLINE_SETUP_UNIT)
        )
        if has_skyline_trace:
            # Skyline cleanup first: its own sysctl restore must not be skipped when the
            # generic sysctl restore below fails (e.g. a broken /etc/sysctl.d drop-in).
            remove_skyline_setup_unit(container)
            warnings.extend(
                ("ipv4_bbr", message) for message in container.skyline.uninstall()
            )
        try:
            container.host_init.restore_ipv4_and_bbr()
        except (EasyXError, OSError) as exc:
            warnings.append(("ipv4_bbr", str(exc)))
        return tuple(warnings)


_StepHandler = Callable[
    [InstallJournal, InstallProgress], tuple[tuple[str, str], ...] | None
]

_STEP_HANDLERS: dict[str, _StepHandler] = {
    "maintenance_timers": InstallJournal._revert_maintenance_timers,
    "core_services": InstallJournal._revert_core_services,
    "camouflage": InstallJournal._revert_camouflage,
    "certbot_lineages": InstallJournal._revert_certbot_lineages,
    "mangle": InstallJournal._revert_mangle,
    "probe_log": InstallJournal._revert_probe_log,
    "ufw_rules": InstallJournal._revert_firewall,
    "ufw_snapshot": InstallJournal._revert_firewall,
    "fail2ban": InstallJournal._revert_fail2ban,
    "ssh_port": InstallJournal._revert_ssh_port,
    "ipv4_bbr": InstallJournal._revert_ipv4_bbr,
}
