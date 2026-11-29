"""Host preparation: swap, apt dependencies, IPv4-only sysctl, ssh port and fail2ban."""

from collections.abc import Sequence
from pathlib import Path

from easy_x.adapters._common import (
    is_systemd_active,
    restore_ipv6_sysctls,
    run_checked,
    validate_port,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.ports.system import CommandRunner, FileStore

_MEMINFO_FILE = Path("/proc/meminfo")
_SWAPS_FILE = Path("/proc/swaps")
_SSH_UNIT = "ssh"
_SSH_SOCKET_UNIT = "ssh.socket"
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
        if len(swaps.splitlines()) > 1:
            return False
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
        text = self._fs.read_text(self._fstab_file) if self._fs.exists(self._fstab_file) else ""
        if not any(line.split()[:1] == [str(swap_file)] for line in text.splitlines()):
            separator = "" if not text or text.endswith("\n") else "\n"
            entry = f"{swap_file} none swap sw 0 0\n"
            self._fs.write_atomic(
                self._fstab_file, f"{text}{separator}{entry}".encode(), mode=0o644
            )
        return True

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

    def restore_ipv4_and_bbr(self) -> None:
        self._fs.remove(self._sysctl_file)
        run_checked(self._runner, ["sysctl", "--system"])
        restore_ipv6_sysctls(self._runner)

    def configure_ssh_port(self, port: int) -> None:
        """Move sshd to a new port, verifying it takes effect before reloading."""
        validate_port(port)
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
            self._fs.remove(self._sshd_dropin_file)
            raise ExternalCommandError(f"sshd rejected the configuration for port {port}")
        try:
            run_checked(self._runner, ["systemctl", "reload", _SSH_UNIT])
        except ExternalCommandError:
            self._fs.remove(self._sshd_dropin_file)
            raise

    def assert_ssh_port_changeable(self) -> None:
        """Refuse to migrate the SSH port while the socket unit owns the listener."""
        for probe in ("is-active", "is-enabled"):
            if self._runner.run(["systemctl", probe, "--quiet", _SSH_SOCKET_UNIT]).returncode == 0:
                raise ConfigError(
                    "检测到 ssh.socket 套接字激活：端口由 socket 单元决定，--ssh-port 无法生效；"
                    "请先执行 systemctl disable --now ssh.socket && "
                    "systemctl enable --now ssh.service 后再迁移端口"
                )

    def restore_ssh_port(self) -> None:
        previous = (
            self._fs.read_bytes(self._sshd_dropin_file)
            if self._fs.exists(self._sshd_dropin_file)
            else None
        )
        self._fs.remove(self._sshd_dropin_file)
        try:
            run_checked(self._runner, ["sshd", "-t"])
            run_checked(self._runner, ["systemctl", "reload", _SSH_UNIT])
        except ExternalCommandError:
            if previous is not None:
                self._fs.write_atomic(self._sshd_dropin_file, previous, mode=0o644)
            raise

    def configure_fail2ban(self, *, ssh_port: int) -> None:
        validate_port(ssh_port)
        content = f"[sshd]\nenabled = true\nport = {ssh_port}\nbanaction = ufw\n"
        self._fs.write_atomic(self._fail2ban_jail_file, content.encode("utf-8"), mode=0o644)
        if is_systemd_active(self._runner, _FAIL2BAN_UNIT):
            run_checked(self._runner, ["systemctl", "reload-or-restart", _FAIL2BAN_UNIT])
        else:
            run_checked(self._runner, ["systemctl", "enable", "--now", _FAIL2BAN_UNIT])

    def remove_fail2ban_config(self) -> None:
        self._fs.remove(self._fail2ban_jail_file)
        if is_systemd_active(self._runner, _FAIL2BAN_UNIT):
            run_checked(self._runner, ["systemctl", "reload-or-restart", _FAIL2BAN_UNIT])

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
