"""Host initialization: the baseline that survives every application deployment."""

from dataclasses import dataclass
from typing import Literal

from easy_x.domain.constants import HOST_INIT_SCHEMA_VERSION
from easy_x.domain.errors import ConfigError, ExternalCommandError, StateError, UserInputError
from easy_x.domain.models import HostInitMarker, TcpAcceleration
from easy_x.domain.validators import validate_tcp_acceleration
from easy_x.workflows.container import (
    ServiceContainer,
    install_skyline_setup_unit,
    remove_skyline_setup_unit,
)
from easy_x.workflows.state_store import StateStore

_UNKNOWN_MODE_ERROR = (
    "未显式指定 TCP 加速模式；请显式传入 --tcp-acceleration skyline|bbr|default，"
    "已有 SSH drop-in 时还需同时传入 --ssh-port <当前端口>"
)


@dataclass(frozen=True)
class HostInitResult:
    """Outcome of one `easy_x init` invocation."""

    marker: HostInitMarker
    status: Literal["initialized", "already_initialized"]
    warnings: tuple[str, ...] = ()


def current_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """The ports sshd currently listens on, refusing an unreadable configuration."""
    result = container.runner.run(["sshd", "-T"])
    if result.returncode != 0:
        raise ExternalCommandError(f"无法检测当前 sshd 端口：sshd -T 退出码 {result.returncode}")
    ports: list[int] = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "port" and parts[1].isdigit():
            port = int(parts[1])
            if 1 <= port <= 65535 and port not in ports:
                ports.append(port)
    if not ports:
        raise ExternalCommandError("sshd -T 未返回任何监听端口")
    return tuple(ports)


def require_initialized(container: ServiceContainer) -> HostInitMarker:
    """Load the marker and prove every host invariant still holds before deploying."""
    marker = StateStore(container.fs, container.paths).load_host_init_marker()
    if marker is None:
        path = container.paths.host_init_marker_file
        raise StateError(f"未完成服务器初始化：缺少 {path}；请先执行 sudo easy_x init")
    try:
        _verify_initialized(container, marker)
    except ConfigError as exc:
        if str(exc).startswith("服务器初始化校验失败："):
            raise
        raise ConfigError(
            f"服务器初始化校验失败：{exc}；请执行 sudo easy_x init --force 修复后重试"
        ) from None
    return marker


def _verify_initialized(container: ServiceContainer, marker: HostInitMarker) -> None:
    """Raise the first failed host invariant with its frozen reason text."""
    ssh_ports = current_ssh_ports(container)
    container.host_init.verify_initialized(marker, ssh_ports=ssh_ports)
    container.firewall.verify_initialized(container.paths.ufw_snapshot_file)


def run_init(
    container: ServiceContainer,
    *,
    tcp_acceleration: TcpAcceleration | None = None,
    ssh_port: int | None = None,
    arch: str = "amd64",
    force: bool = False,
) -> HostInitResult:
    """Initialize the host baseline once, replaying it only with ``force``."""
    paths = container.paths
    store = StateStore(container.fs, paths)
    with container.lock.acquire(paths.runtime_write_lock):
        marker: HostInitMarker | None
        marker_broken = False
        try:
            marker = store.load_host_init_marker()
        except (ConfigError, StateError):
            if not force:
                raise
            marker, marker_broken = None, True
        if marker is not None and not force:
            if tcp_acceleration is not None and tcp_acceleration != marker.tcp_acceleration:
                raise UserInputError("初始化标记已固定 TCP 加速模式，不支持通过 init 切换")
            if ssh_port is not None and ssh_port != marker.ssh_port:
                raise UserInputError(
                    "SSH 端口参数与现有标记不一致；确认迁移时请显式使用 --force --ssh-port <port>"
                )
            return HostInitResult(
                marker=require_initialized(container), status="already_initialized"
            )
        if (
            marker is not None
            and tcp_acceleration is not None
            and tcp_acceleration != marker.tcp_acceleration
        ):
            raise UserInputError("初始化标记已固定 TCP 加速模式，不支持通过 init 切换")
        state_broken = False
        try:
            state = store.load_state() if store.state_exists() else None
        except StateError:
            state, state_broken = None, True
        configured = tcp_acceleration or (None if marker is None else marker.tcp_acceleration)
        if configured is None and state is not None:
            configured = state.tcp_acceleration  # type: ignore[assignment]
        if configured is None and (
            marker_broken
            or state_broken
            or store.load_progress() is not None
            or container.fs.exists(paths.ufw_snapshot_file)
        ):
            # 半途失败会留下装前快照但没有标记：没有显式模式时不能静默回落 skyline。
            raise UserInputError(_UNKNOWN_MODE_ERROR)
        mode: TcpAcceleration = configured if configured is not None else "skyline"
        validate_tcp_acceleration(mode)
        if state is not None and marker is None and mode != state.tcp_acceleration:
            raise StateError(
                "初始化模式与 state.json 不一致；请核对 0.1.1 主机原配置，"
                "不支持借 init 切换加速模式"
            )
        if ssh_port is not None and (isinstance(ssh_port, bool) or not 1 <= ssh_port <= 65535):
            raise UserInputError("ssh_port 必须是 1..65535 的整数")
        effective_port = (
            ssh_port if ssh_port is not None else (marker.ssh_port if marker is not None else None)
        )
        drop_in = container.host_init.sshd_dropin_path
        if container.fs.exists(drop_in) and ssh_port is None:
            if marker is not None and marker.ssh_port is not None:
                raise UserInputError(
                    f"检测到 {drop_in}；请显式传入 --ssh-port {marker.ssh_port} 以重放"
                    "（期望端口取自初始化标记）"
                )
            raise UserInputError(
                f"检测到 {drop_in}；请显式传入 --ssh-port <当前端口> 以认领或修复"
            )
        if ssh_port is not None and ssh_port not in current_ssh_ports(container):
            container.host_init.assert_ssh_port_changeable()
        warnings: list[str] = []
        packages = [
            "ca-certificates",
            "curl",
            "openssl",
            "ufw",
            "iptables",
            "iproute2",
            "fail2ban",
        ]
        if mode == "skyline":
            packages.append("gnupg")
        container.host_init.install_apt_packages(tuple(packages))
        snapshot = paths.ufw_snapshot_file
        if not container.fs.exists(snapshot):
            container.firewall.save_preinstall_snapshot(snapshot)
        elif force:
            try:
                original = container.fs.read_bytes(snapshot)
            except OSError:
                raise ConfigError(f"UFW 装前快照缺失或无效：{snapshot}") from None
            try:
                container.firewall.validate_snapshot(snapshot)
            except ConfigError:
                warnings.append(container.firewall.recover_corrupt_snapshot(snapshot, original))
        else:
            try:
                container.firewall.validate_snapshot(snapshot)
            except ConfigError:
                raise ConfigError(
                    f"UFW 装前快照损坏：{snapshot}；请先人工确认后删除该文件再重跑 "
                    "sudo easy_x init，或加 --force 以当前状态重建"
                ) from None
        container.firewall.disable_ipv6()
        container.host_init.ensure_swap()
        if mode == "skyline":
            container.host_init.configure_ipv4_and_bbr(enable_bbr=False)
            if container.skyline.ensure_applied(arch=arch) == "pending_reboot":
                install_skyline_setup_unit(container)
                warnings.append(
                    "已准备 Zabbly 6.12+ 内核与 Skyline 开机续装任务，"
                    "请重启服务器（或手动执行 sudo easy_x tcp-resume）以激活加速"
                )
            else:
                remove_skyline_setup_unit(container)
        else:
            container.host_init.configure_ipv4_and_bbr(enable_bbr=mode == "bbr")
        ssh_ports = current_ssh_ports(container)
        if effective_port is not None:
            container.firewall.allow_tcp_port(effective_port)
            container.host_init.configure_ssh_port(effective_port)
            ssh_ports = current_ssh_ports(container)
        for port in ssh_ports:
            container.firewall.allow_tcp_port(port)
        container.host_init.configure_fail2ban(
            ssh_port=effective_port if effective_port is not None else min(ssh_ports)
        )
        container.firewall.enable()
        updated = HostInitMarker(
            schema_version=HOST_INIT_SCHEMA_VERSION,
            tcp_acceleration=mode,
            ssh_port=effective_port,
        )
        try:
            _verify_initialized(container, updated)
        except ConfigError as exc:
            raise ConfigError(
                f"服务器初始化复核失败：{exc}；请修正后重跑 sudo easy_x init"
            ) from None
        store.save_host_init_marker(updated)
        return HostInitResult(marker=updated, status="initialized", warnings=tuple(warnings))
