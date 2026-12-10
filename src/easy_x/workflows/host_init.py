"""Host initialization: the baseline that survives every application deployment."""

import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from easy_x.domain.constants import (
    HOST_INIT_SCHEMA_VERSION,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError, StateError, UserInputError
from easy_x.domain.models import HostInitMarker, TcpAcceleration
from easy_x.domain.validators import validate_tcp_acceleration
from easy_x.workflows._common import listening_tcp_ports, sshd_listening_ports
from easy_x.workflows.container import (
    ServiceContainer,
    install_skyline_setup_unit,
    remove_skyline_setup_unit,
)
from easy_x.workflows.state_store import StateStore

_DROPIN_PORT_RE = re.compile(r"(?m)^\s*Port\s+(\d+)\s*$", re.IGNORECASE)


@dataclass(frozen=True)
class _DropIn:
    """The easy_x SSH port drop-in as it exists on disk."""

    path: Path
    ports: tuple[int, ...]

    @property
    def port_hint(self) -> str:
        """The port an operator can pass back, or a readable placeholder."""
        return "或".join(str(port) for port in self.ports) or "<当前 sshd 端口>"


@dataclass(frozen=True)
class HostInitResult:
    """Outcome of one `easy_x init` invocation."""

    marker: HostInitMarker
    status: Literal[
        "initialized",
        "already_initialized",
        "ssh_port_changed",
        "ssh_port_repaired",
        "ssh_port_cleared",
    ]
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


def _read_drop_in(container: ServiceContainer) -> _DropIn | None:
    """The SSH port drop-in when easy_x already migrated the port on this host."""
    path = container.host_init.sshd_dropin_path
    if not container.fs.exists(path):
        return None
    try:
        text = container.fs.read_text(path)
    except (OSError, UnicodeDecodeError):
        text = ""
    return _DropIn(
        path=path,
        ports=tuple(dict.fromkeys(int(entry) for entry in _DROPIN_PORT_RE.findall(text))),
    )


def _assert_mode_unchanged(
    marker: HostInitMarker, tcp_acceleration: TcpAcceleration | None
) -> None:
    if tcp_acceleration is not None and tcp_acceleration != marker.tcp_acceleration:
        raise UserInputError("初始化标记已固定 TCP 加速模式，不支持通过 init 切换")


def _assert_ssh_port_unchanged(marker: HostInitMarker, ssh_port: int | None) -> None:
    if ssh_port is not None and ssh_port != marker.ssh_port:
        raise UserInputError("SSH 端口参数与现有标记不一致，不支持直接变更已固定的 SSH 端口")


def _resolve_mode(
    container: ServiceContainer,
    store: StateStore,
    *,
    marker: HostInitMarker | None,
    marker_broken: bool,
    tcp_acceleration: TcpAcceleration | None,
) -> TcpAcceleration:
    """The mode this run will apply, refusing a silent default over leftovers."""
    configured = tcp_acceleration or (None if marker is None else marker.tcp_acceleration)
    if configured is not None:
        return configured
    paths = container.paths
    leftovers = [
        label
        for label, present in (
            (f"初始化标记 {paths.host_init_marker_file.name} 损坏", marker_broken),
            (
                f"安装进度 {paths.install_progress_file.name} 残留",
                store.load_progress() is not None,
            ),
            (
                f"防火墙装前快照 {paths.ufw_snapshot_file.name} 残留",
                container.fs.exists(paths.ufw_snapshot_file),
            ),
        )
        if present
    ]
    if not leftovers:
        return "skyline"
    # 半途失败会留下装前快照但没有标记：没有显式模式时不能静默回落 skyline。
    drop_in = _read_drop_in(container)
    port_note = (
        f"；已存在 {drop_in.path}（当前 Port {drop_in.port_hint}）"
        if drop_in is not None
        else ""
    )
    raise UserInputError(
        "未显式指定 TCP 加速模式：检测到半途中断的初始化残留"
        f"（{'、'.join(leftovers)}），不会默认回落 skyline；"
        "请先运行 sudo easy_x init --force 以当前状态重建基线后再重跑" + port_note
    )


def _assert_port_not_held_by_others(container: ServiceContainer, port: int) -> None:
    """Refuse a port some other service holds; sshd's own stale socket is not another one.

    A migration that failed after writing the drop-in can leave ``sshd -T`` without the old
    port while the running sshd still holds its socket: refusing there would block the very
    repair that brings the configuration back, and blame a service that does not exist.
    """
    if port not in listening_tcp_ports(container) or port in sshd_listening_ports(container):
        return
    raise ConfigError(f"SSH 端口 {port} 已被本机其它服务监听，拒绝迁移")


def has_ssh_port_drift(container: ServiceContainer) -> bool:
    """Whether the marker / drop-in / listeners disagree on the SSH port.

    Only the port part of the baseline can be repaired in place; every other drift still
    needs ``--force``. Callers only need the yes/no answer — the repair target comes from
    the operator's answer or from the marker, never from guessing a drop-in port.
    """
    marker = StateStore(container.fs, container.paths).load_host_init_marker()
    if marker is None:
        return False
    try:
        container.host_init.verify_ssh_port(marker, ssh_ports=current_ssh_ports(container))
    except ConfigError:
        return True
    return False


def base_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """The ports sshd uses once easy_x stops managing the SSH port."""
    return container.host_init.base_ssh_ports()


def drop_in_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """The ports an existing easy_x drop-in asks sshd for (empty when there is none)."""
    drop_in = _read_drop_in(container)
    return () if drop_in is None else drop_in.ports


def assert_init_ready(
    container: ServiceContainer,
    *,
    tcp_acceleration: TcpAcceleration | None = None,
    ssh_port: int | None = None,
) -> HostInitMarker | None:
    """Refuse an unusable host before ``install`` asks for credentials.

    Read-only mirror of what ``run_init`` enforces under the runtime lock: only the
    uncertainties that block the whole run are checked, so the operator is not asked to
    type every answer before being turned away. ``run_init`` stays authoritative.
    Returns the existing marker so ``install`` can skip the one-time port question.
    """
    store = StateStore(container.fs, container.paths)
    marker = store.load_host_init_marker()
    if marker is not None:
        _assert_mode_unchanged(marker, tcp_acceleration)
        _assert_ssh_port_unchanged(marker, ssh_port)
        return require_initialized(container)
    _resolve_mode(
        container,
        store,
        marker=None,
        marker_broken=False,
        tcp_acceleration=tcp_acceleration,
    )
    if ssh_port is not None and ssh_port not in current_ssh_ports(container):
        _assert_port_not_held_by_others(container, ssh_port)
        container.host_init.assert_ssh_port_changeable()
    return None


def run_init(
    container: ServiceContainer,
    *,
    tcp_acceleration: TcpAcceleration | None = None,
    ssh_port: int | None = None,
    arch: str = "amd64",
    force: bool = False,
    choose_grub_pc: Callable[[], str | None] | None = None,
    on_step: Callable[[str], None] | None = None,
) -> HostInitResult:
    """Initialize the host baseline once, replaying it only with ``force``.

    ``on_step`` 在每步开始前收到 ``开始：…``、完成后收到 ``已完成：…``：apt 与 Skyline
    都可能跑上几分钟，没有进度行时操作者分不清在装还是在卡。
    """
    paths = container.paths
    store = StateStore(container.fs, paths)
    notify = (lambda _message: None) if on_step is None else on_step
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
            _assert_mode_unchanged(marker, tcp_acceleration)
            _assert_ssh_port_unchanged(marker, ssh_port)
            return HostInitResult(
                marker=require_initialized(container), status="already_initialized"
            )
        if marker is not None:
            _assert_mode_unchanged(marker, tcp_acceleration)
        mode = _resolve_mode(
            container,
            store,
            marker=marker,
            marker_broken=marker_broken,
            tcp_acceleration=tcp_acceleration,
        )
        validate_tcp_acceleration(mode)
        if ssh_port is not None and (isinstance(ssh_port, bool) or not 1 <= ssh_port <= 65535):
            raise UserInputError("ssh_port 必须是 1..65535 的整数")
        # force 重放没显式给端口时沿用标记里的端口：直接调用本函数的代码不该被
        # 静默撤销已登记的迁移（CLI 总会把“保持现状”解析成具体端口）。
        effective_port = (
            ssh_port
            if ssh_port is not None or marker is None or not force
            else marker.ssh_port
        )
        if effective_port is not None and effective_port not in current_ssh_ports(container):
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
            "vim",
            "sudo",
            "systemd-timesyncd",
        ]
        if mode == "skyline":
            packages.append("gnupg")
        warnings.extend(
            container.host_init.install_apt_packages(
                tuple(packages), choose_grub_pc=choose_grub_pc, on_step=on_step
            )
        )
        notify("开始：配置时区与时间同步")
        container.host_init.configure_timezone_and_time_sync()
        notify("已完成：配置时区与时间同步")
        notify("开始：保存 UFW 装前快照")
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
        notify("已完成：保存 UFW 装前快照")
        notify("开始：关闭 IPv6")
        container.firewall.disable_ipv6()
        notify("已完成：关闭 IPv6")
        notify("开始：配置 swap")
        container.host_init.ensure_swap()
        notify("已完成：配置 swap")
        notify("开始：应用 TCP 调优（sysctl）")
        if mode == "skyline":
            container.host_init.configure_ipv4_and_bbr(enable_bbr=False)
            notify("已完成：应用 TCP 调优（sysctl）")
            if container.skyline.ensure_applied(arch=arch, on_step=on_step) == "pending_reboot":
                notify("开始：准备 Skyline 开机续装任务")
                install_skyline_setup_unit(container)
                notify("已完成：准备 Skyline 开机续装任务")
                warnings.append(
                    "已准备 Zabbly 6.12+ 内核与 Skyline 开机续装任务，"
                    "请重启服务器（或手动执行 sudo easy_x tcp-resume）以激活加速"
                )
            else:
                remove_skyline_setup_unit(container)
        else:
            container.host_init.configure_ipv4_and_bbr(enable_bbr=mode == "bbr")
            notify("已完成：应用 TCP 调优（sysctl）")
        ssh_ports = current_ssh_ports(container)
        if effective_port is not None:
            # 端口被其它服务占着时 sshd 绑定会失败，reload 不一定报错却能把自己锁在外面。
            if effective_port not in ssh_ports:
                _assert_port_not_held_by_others(container, effective_port)
            notify(f"开始：把 SSH 端口迁到 {effective_port}")
            container.firewall.allow_tcp_port(effective_port)
            container.host_init.configure_ssh_port(effective_port)
            ssh_ports = current_ssh_ports(container)
            notify(f"已完成：把 SSH 端口迁到 {effective_port}")
        else:
            # “不迁移”：撤掉 easy_x 的端口托管，回到镜像自带的 Port 行。
            # 与迁移同序：先把回退端口放行，再让 sshd 切过去，避免切换后失联。
            notify("开始：撤销 easy_x 的 SSH 端口托管")
            for port in base_ssh_ports(container):
                container.firewall.allow_tcp_port(port)
            container.host_init.restore_base_ssh_port()
            ssh_ports = current_ssh_ports(container)
            for port in sorted(
                container.firewall.managed_allow_ports()
                - _NON_SSH_MANAGED_PORTS
                - set(ssh_ports)
            ):
                container.firewall.deny_tcp_port(port)
            notify(
                "已完成：撤销 easy_x 的 SSH 端口托管"
                f"（sshd 监听 {'、'.join(map(str, ssh_ports))}）"
            )
        for port in ssh_ports:
            container.firewall.allow_tcp_port(port)
        notify("开始：配置 Fail2ban")
        container.host_init.configure_fail2ban(
            ssh_port=effective_port if effective_port is not None else min(ssh_ports)
        )
        notify("已完成：配置 Fail2ban")
        notify("开始：启用 UFW")
        container.firewall.enable()
        notify("已完成：启用 UFW")
        updated = HostInitMarker(
            schema_version=HOST_INIT_SCHEMA_VERSION,
            tcp_acceleration=mode,
            ssh_port=effective_port,
        )
        try:
            notify("开始：复核主机基线")
            _verify_initialized(container, updated)
            notify("已完成：复核主机基线")
        except ConfigError as exc:
            raise ConfigError(
                f"服务器初始化复核失败：{exc}；请修正后重跑 sudo easy_x init --force"
            ) from None
        store.save_host_init_marker(updated)
        return HostInitResult(marker=updated, status="initialized", warnings=tuple(warnings))


def change_ssh_port(container: ServiceContainer, *, port: int) -> HostInitMarker:
    """Move sshd to ``port`` on an initialized host and record it in the marker.

    The UFW rule goes in before sshd switches, exactly like the first initialization, so a
    failed reload never leaves both the old and the new port unreachable. The marker is
    written as soon as the port is really listening: another invariant that drifted must
    not leave the marker pointing at a port sshd no longer uses, or the next ``install``
    would be blocked by a marker/drop-in mismatch that only ``init`` can repair.
    """
    if isinstance(port, bool) or not 1 <= port <= 65535:
        raise UserInputError("ssh_port 必须是 1..65535 的整数")
    paths = container.paths
    store = StateStore(container.fs, paths)
    with container.lock.acquire(paths.runtime_write_lock):
        marker = store.load_host_init_marker()
        if marker is None:
            raise StateError(
                f"未完成服务器初始化：缺少 {paths.host_init_marker_file}；"
                "请先执行 sudo easy_x init"
            )
        current = current_ssh_ports(container)
        drop_in = _read_drop_in(container)
        # drop-in 丢了但 sshd 还没重启时，端口仍在监听；主配置里还留着未注释的旧 Port 时
        # sshd 会双监听：两者都得当“待修”，否则 install/apply 的前置校验会一直被挡。
        stale_drop_in = drop_in is None or port not in drop_in.ports
        applied = container.host_init.port_configuration_applied(port)
        if port != marker.ssh_port or port not in current or stale_drop_in or not applied:
            if port not in current:
                _assert_port_not_held_by_others(container, port)
                container.host_init.assert_ssh_port_changeable()
            container.firewall.allow_tcp_port(port)
            container.host_init.configure_ssh_port(port)
            for listening in current_ssh_ports(container):
                container.firewall.allow_tcp_port(listening)
            container.host_init.configure_fail2ban(ssh_port=port)
        updated = replace(marker, ssh_port=port)
        store.save_host_init_marker(updated)
        _verify_initialized(container, updated)
        return updated


def clear_ssh_port(container: ServiceContainer) -> HostInitMarker:
    """Stop managing the SSH port on an initialized host: back to the image's Port lines."""
    paths = container.paths
    store = StateStore(container.fs, paths)
    with container.lock.acquire(paths.runtime_write_lock):
        marker = store.load_host_init_marker()
        if marker is None:
            raise StateError(
                f"未完成服务器初始化：缺少 {paths.host_init_marker_file}；"
                "请先执行 sudo easy_x init"
            )
        fallback = base_ssh_ports(container)
        for port in fallback:
            container.firewall.allow_tcp_port(port)
        container.host_init.restore_base_ssh_port()
        for port in sorted(
            container.firewall.managed_allow_ports()
            - _NON_SSH_MANAGED_PORTS
            - set(fallback)
        ):
            container.firewall.deny_tcp_port(port)
        container.host_init.configure_fail2ban(ssh_port=min(current_ssh_ports(container)))
        updated = replace(marker, ssh_port=None)
        store.save_host_init_marker(updated)
        _verify_initialized(container, updated)
        return updated


# easy_x 自己占用的非 SSH 端口：算旧 SSH 端口时永远排除，免得收尾菜单去 deny 443。
_NON_SSH_MANAGED_PORTS = frozenset(
    {PORT_PUBLIC_HTTPS, PORT_LOCAL_CDN_BACKEND, PORT_LOCAL_REALITY_CAMOUFLAGE}
)


def stale_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """Ports still reachable for SSH besides the recorded one.

    sshd-bound ports cover a host that has not reloaded yet; easy_x's UFW ALLOW rules
    cover the same host after the old ``Port`` lines were commented out — otherwise the
    closing menu would never offer to close the port the migration just left behind.
    """
    marker = StateStore(container.fs, container.paths).load_host_init_marker()
    if marker is None or marker.ssh_port is None:
        return ()
    reachable = set(current_ssh_ports(container)) | (
        container.firewall.managed_allow_ports() - _NON_SSH_MANAGED_PORTS
    )
    return tuple(sorted(port for port in reachable if port != marker.ssh_port))


def retire_stale_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """Close the old sshd ports in UFW, but only once the recorded port is proven safe.

    Each old port's ALLOW rule is turned into an easy_x DENY (ufw replaces a rule that
    differs only in its action) and a DENY is appended when nothing matches. It refuses
    unless sshd really listens on the marker port *and* that port already carries an
    easy_x ALLOW rule; afterwards the rules are re-read to prove every old port is no
    longer allowed and the new one was not blocked.
    """
    paths = container.paths
    store = StateStore(container.fs, paths)
    with container.lock.acquire(paths.runtime_write_lock):
        marker = store.load_host_init_marker()
        if marker is None or marker.ssh_port is None:
            return ()
        listening = current_ssh_ports(container)
        if marker.ssh_port not in listening:
            raise ConfigError(f"sshd 未监听标记端口 {marker.ssh_port}，拒绝收旧端口")
        allowed = container.firewall.managed_allow_ports()
        if marker.ssh_port not in allowed:
            raise ConfigError(f"新端口 {marker.ssh_port} 没有 UFW 放行规则，拒绝收旧端口")
        stale = stale_ssh_ports(container)
        for port in stale:
            container.firewall.deny_tcp_port(port)
        still_open = container.firewall.open_ports()
        denied = container.firewall.managed_deny_ports()
        blocked = tuple(port for port in stale if port in still_open or port not in denied)
        if blocked:
            raise ConfigError(
                f"收旧端口后复查失败：旧端口 {'、'.join(str(port) for port in blocked)} "
                "仍有放行规则或缺少受管 deny，请用 sudo ufw status numbered 核对"
            )
        if marker.ssh_port in denied:
            raise ConfigError(
                f"收旧端口后复查失败：新端口 {marker.ssh_port} 带上了受管 deny，"
                "请用 sudo ufw status numbered 核对"
            )
        return stale
