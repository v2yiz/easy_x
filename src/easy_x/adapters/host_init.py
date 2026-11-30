"""Host preparation: swap, apt dependencies, IPv4-only sysctl, ssh port and fail2ban."""

import re
import time
from collections.abc import Sequence
from pathlib import Path

from easy_x.adapters._common import (
    is_systemd_active,
    run_checked,
    validate_port,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.domain.models import HostInitMarker
from easy_x.ports.system import CommandRunner, FileStore

_MEMINFO_FILE = Path("/proc/meminfo")
_SWAPS_FILE = Path("/proc/swaps")
_PORT_LINE_RE = re.compile(r"(?m)^\s*Port\s+(\d+)\s*$", re.IGNORECASE)
_JAIL_PORT_RE = re.compile(r"(?m)^\s*port\s*=\s*(\d+)\s*$")
_SSH_UNIT = "ssh"
_SSH_SOCKET_UNIT = "ssh.socket"
# reload 后给 sshd 足够时间重新绑定（15 × 0.2s）；超时视为迁移失败并回滚。
_LISTEN_POLL_ATTEMPTS = 15
_LISTEN_POLL_SECONDS = 0.2
_FAIL2BAN_UNIT = "fail2ban"
_BBR_SETTINGS = ("net.core.default_qdisc = fq", "net.ipv4.tcp_congestion_control = bbr")
_IPV6_SETTINGS = (
    "net.ipv6.conf.all.disable_ipv6 = 1",
    "net.ipv6.conf.default.disable_ipv6 = 1",
    "net.ipv6.conf.lo.disable_ipv6 = 1",
)
class HostInitializer:
    """Applies the host-level prerequisites easy_x depends on."""

    def __init__(
        self,
        runner: CommandRunner,
        fs: FileStore,
        sysctl_file: Path = Path("/etc/sysctl.d/99-easy_x.conf"),
        sshd_dropin_file: Path = Path("/etc/ssh/sshd_config.d/99-easy_x-port.conf"),
        fstab_file: Path = Path("/etc/fstab"),
        fail2ban_jail_file: Path = Path("/etc/fail2ban/jail.d/99-easy_x-sshd.conf"),
    ) -> None:
        self._runner = runner
        self._fs = fs
        self._sysctl_file = sysctl_file
        self._sshd_dropin_file = sshd_dropin_file
        self._fstab_file = fstab_file
        self._fail2ban_jail_file = fail2ban_jail_file

    def ensure_swap(
        self,
        *,
        max_ram_mb: int = 1024,
        swap_size_mb: int = 1536,
        swap_file: Path = Path("/swapfile"),
    ) -> bool:
        """Add a small swap file on low-memory hosts, replacing a sparse reject.

        ``fallocate`` produces a sparse file that some filesystems refuse to activate;
        the file is then rebuilt with ``dd`` before ``mkswap``/``swapon`` are retried.
        """
        meminfo = self._fs.read_text(_MEMINFO_FILE) if self._fs.exists(_MEMINFO_FILE) else ""
        total_mb: int | None = None
        for line in meminfo.splitlines():
            fields = line.split()
            if line.startswith("MemTotal:") and len(fields) >= 2 and fields[1].isdigit():
                total_mb = int(fields[1]) // 1024
        if total_mb is None or total_mb > max_ram_mb:
            return False
        swaps = self._fs.read_text(_SWAPS_FILE) if self._fs.exists(_SWAPS_FILE) else ""
        created = False
        if len(swaps.splitlines()) <= 1:
            sparse = (
                self._runner.run(["fallocate", "-l", f"{swap_size_mb}M", str(swap_file)]).returncode
                == 0
            )
            if not sparse:
                self._allocate_swap_file(swap_file, swap_size_mb)
            for attempt in range(2):
                self._fs.chmod(swap_file, 0o600)
                run_checked(self._runner, ["mkswap", str(swap_file)])
                try:
                    run_checked(self._runner, ["swapon", str(swap_file)])
                    break
                except ExternalCommandError:
                    if not sparse or attempt:
                        raise
                    self._fs.remove(swap_file)
                    self._allocate_swap_file(swap_file, swap_size_mb)
            created = True
        text = self._fs.read_text(self._fstab_file) if self._fs.exists(self._fstab_file) else ""
        if not any(line.split()[:1] == [str(swap_file)] for line in text.splitlines()):
            separator = "" if not text or text.endswith("\n") else "\n"
            entry = f"{swap_file} none swap sw 0 0\n"
            self._fs.write_atomic(
                self._fstab_file, f"{text}{separator}{entry}".encode(), mode=0o644
            )
        return created

    def install_apt_packages(self, packages: Sequence[str]) -> None:
        if not packages:
            return
        env = {"DEBIAN_FRONTEND": "noninteractive"}
        run_checked(self._runner, ["apt-get", "update"], env=env, timeout=600.0)
        run_checked(
            self._runner,
            ["apt-get", "install", "-y", "--no-install-recommends", *packages],
            env=env,
            timeout=600.0,
        )

    def configure_ipv4_and_bbr(self, *, enable_bbr: bool = True) -> None:
        settings = [*_IPV6_SETTINGS, *_BBR_SETTINGS] if enable_bbr else list(_IPV6_SETTINGS)
        content = "\n".join(settings) + "\n"
        self._fs.write_atomic(self._sysctl_file, content.encode("utf-8"), mode=0o644)
        run_checked(self._runner, ["sysctl", "--system"])

    def verify_initialized(self, marker: HostInitMarker, *, ssh_ports: tuple[int, ...]) -> None:
        """Raise the first missing host invariant the initialization marker promises."""
        meminfo = self._fs.read_text(_MEMINFO_FILE) if self._fs.exists(_MEMINFO_FILE) else ""
        total_mb = 0
        for line in meminfo.splitlines():
            fields = line.split()
            if line.startswith("MemTotal:") and len(fields) >= 2 and fields[1].isdigit():
                total_mb = int(fields[1]) // 1024
        swaps = self._fs.read_text(_SWAPS_FILE) if self._fs.exists(_SWAPS_FILE) else ""
        if total_mb <= 1024 and len(swaps.splitlines()) < 2:
            raise ConfigError("低内存主机没有已激活的 swap")
        tuning = (
            self._fs.read_text(self._sysctl_file) if self._fs.exists(self._sysctl_file) else ""
        )
        expected = {
            "net.ipv6.conf.all.disable_ipv6": "1",
            "net.ipv6.conf.default.disable_ipv6": "1",
            "net.ipv6.conf.lo.disable_ipv6": "1",
        }
        if marker.tcp_acceleration in {"skyline", "bbr"}:
            expected["net.core.default_qdisc"] = "fq"
        if marker.tcp_acceleration == "bbr":
            expected["net.ipv4.tcp_congestion_control"] = "bbr"
        for name, value in expected.items():
            if f"{name} = {value}" not in tuning:
                raise ConfigError(f"sysctl 文件缺少 {name} = {value}")
            actual = self._runner.run(["sysctl", "-n", name]).stdout.strip()
            if actual != value:
                raise ConfigError(f"sysctl 运行值 {name}={actual!r}，期望 {value!r}")
        port = marker.ssh_port if marker.ssh_port is not None else min(ssh_ports)
        if marker.ssh_port is not None and marker.ssh_port not in ssh_ports:
            raise ConfigError(f"sshd 未监听初始化端口 {marker.ssh_port}")
        drop_in = self._fs.read_text(self._sshd_dropin_file) if self._fs.exists(
            self._sshd_dropin_file
        ) else None
        if marker.ssh_port is None and drop_in is not None:
            raise ConfigError(
                f"服务器初始化校验失败：检测到未登记的 SSH 端口配置 {self._sshd_dropin_file}"
            )
        drop_in_ports = {
            int(entry) for entry in _PORT_LINE_RE.findall(drop_in or "")
        }
        missing_drop_in = marker.ssh_port is not None and marker.ssh_port not in drop_in_ports
        if missing_drop_in:
            raise ConfigError(
                f"服务器初始化校验失败：SSH drop-in 缺失或未包含 Port {marker.ssh_port}；"
                f"请执行 sudo easy_x init --force --ssh-port {marker.ssh_port} 重放"
            )
        jail = (
            self._fs.read_text(self._fail2ban_jail_file)
            if self._fs.exists(self._fail2ban_jail_file)
            else ""
        )
        jail_ports = {int(entry) for entry in _JAIL_PORT_RE.findall(jail)}
        if not all(
            setting in jail for setting in ("[sshd]", "enabled = true", "banaction = ufw")
        ) or jail_ports != {port}:
            raise ConfigError("Fail2ban jail 缺失或配置不符")
        enabled = self._runner.run(["systemctl", "is-enabled", "--quiet", _FAIL2BAN_UNIT])
        if not is_systemd_active(self._runner, _FAIL2BAN_UNIT) or enabled.returncode != 0:
            raise ConfigError("Fail2ban 服务未启用或未运行")

    def configure_ssh_port(self, port: int) -> None:
        """Move sshd to a new port and prove it listens before trusting the reload."""
        validate_port(port)
        previous = (
            self._fs.read_bytes(self._sshd_dropin_file)
            if self._fs.exists(self._sshd_dropin_file)
            else None
        )
        self._fs.write_atomic(self._sshd_dropin_file, f"Port {port}\n".encode(), mode=0o644)
        syntax = self._runner.run(["sshd", "-t"])
        effective = self._runner.run(["sshd", "-T"]) if syntax.returncode == 0 else syntax
        ports = {
            fields[1]
            for line in effective.stdout.splitlines()
            for fields in [line.split()]
            if effective.returncode == 0 and line.startswith("port ") and len(fields) > 1
        }
        # Base images may ship an uncommented ``Port 22``; sshd then listens on both.
        if str(port) not in ports:
            self._restore_dropin(previous)
            raise ExternalCommandError(f"sshd rejected the configuration for port {port}")
        try:
            run_checked(self._runner, ["systemctl", "reload", _SSH_UNIT])
        except ExternalCommandError:
            self._restore_dropin(previous)
            raise
        # 配置层通过不等于真的绑上了：sshd reload 时绑定失败会退出，而 systemctl 仍返回 0。
        confirmed = False
        for _ in range(_LISTEN_POLL_ATTEMPTS):
            listing = self._runner.run(["ss", "-ltnH"]).stdout
            if any(
                len(fields) >= 4 and fields[3].rpartition(":")[2] == str(port)
                for fields in (line.split() for line in listing.splitlines())
            ):
                confirmed = True
                break
            time.sleep(_LISTEN_POLL_SECONDS)
        if not confirmed:
            # 回滚 drop-in 再 reload，让旧端口重新可用；恢复失败也要把原始原因报出来。
            self._restore_dropin(previous)
            self._runner.run(["systemctl", "reload", _SSH_UNIT])
            raise ExternalCommandError(
                f"sshd reload 后没有监听 {port}（已回滚配置，旧端口继续可用）；"
                "请检查 sshd 日志或端口占用后重试"
            )

    def _restore_dropin(self, previous: bytes | None) -> None:
        """Put the drop-in back exactly as it was before this attempt."""
        if previous is None:
            self._fs.remove(self._sshd_dropin_file)
        else:
            self._fs.write_atomic(self._sshd_dropin_file, previous, mode=0o644)

    def assert_ssh_port_changeable(self) -> None:
        """Refuse to migrate the SSH port while the socket unit owns the listener."""
        for probe in ("is-active", "is-enabled"):
            if self._runner.run(["systemctl", probe, "--quiet", _SSH_SOCKET_UNIT]).returncode == 0:
                raise ConfigError(
                    "检测到 ssh.socket 套接字激活：端口由 socket 单元决定，--ssh-port 无法生效；"
                    "请先执行 systemctl disable --now ssh.socket && "
                    "systemctl enable --now ssh.service 后再迁移端口"
                )

    @property
    def sshd_dropin_path(self) -> Path:
        """The drop-in easy_x writes when the operator migrates the SSH port."""
        return self._sshd_dropin_file

    def configure_fail2ban(self, *, ssh_port: int) -> None:
        validate_port(ssh_port)
        content = f"[sshd]\nenabled = true\nport = {ssh_port}\nbanaction = ufw\n"
        self._fs.write_atomic(self._fail2ban_jail_file, content.encode("utf-8"), mode=0o644)
        if is_systemd_active(self._runner, _FAIL2BAN_UNIT):
            run_checked(self._runner, ["systemctl", "reload-or-restart", _FAIL2BAN_UNIT])
        else:
            run_checked(self._runner, ["systemctl", "enable", "--now", _FAIL2BAN_UNIT])

    def _allocate_swap_file(self, swap_file: Path, swap_size_mb: int) -> None:
        """Fill the swap file with ``dd`` when ``fallocate`` is unusable."""
        run_checked(
            self._runner,
            [
                "dd",
                "if=/dev/zero",
                f"of={swap_file}",
                "bs=1M",
                f"count={swap_size_mb}",
            ],
            timeout=300.0,
        )
