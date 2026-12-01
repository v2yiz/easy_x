"""Host preparation: swap, apt dependencies, IPv4-only sysctl, ssh port and fail2ban."""

import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from easy_x.adapters._common import (
    BBR_CONGESTION_SETTING,
    TCP_TUNING_SETTINGS,
    is_systemd_active,
    run_checked,
    validate_port,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.domain.models import HostInitMarker
from easy_x.ports.system import CommandResult, CommandRunner, FileStore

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
_TIMESYNC_UNIT = "systemd-timesyncd"
_TIMEZONE = "Asia/Shanghai"
# 后台 unattended-upgrades 等进程持有 dpkg 锁时，apt 默认会直接失败。
_APT_LOCK_WAIT = "DPkg::Lock::Timeout=300"
# 非交互会话里 dpkg 的 conffile 问答和 needrestart 都会把 apt 卡成失败：改 conffile 保留
# 本地版本（Debian 自动化推荐值），needrestart 仅可通过环境变量跳过。
_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
_APT_CONFFILE_OPTIONS = (
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)
_APT_DETAIL_TAIL = 6
_APT_DETAIL_LIMIT = 500
_GRUB_PC_PACKAGE = "grub-pc"
# grub-pc 的 postinst 在非交互会话里没人回答“装到哪个盘”就直接 exit 1（镜像模板常见）。
# 默认按 debconf 里的“不写引导器”作答（不碰任何磁盘），操作者可改选具体引导盘。
_GRUB_PC_SKIP_PRESEED = b"grub-pc grub-pc/install_devices_empty boolean true\n"
_GRUB_PC_SKIP_WARNING = (
    "grub-pc 无法在非交互会话里确定引导盘：已按你的选择跳过写引导器（不改动磁盘，"
    "内核升级仍会 update-grub）；要补写引导器请执行 sudo dpkg-reconfigure grub-pc"
)
_IPV6_SETTINGS = (
    "net.ipv6.conf.all.disable_ipv6 = 1",
    "net.ipv6.conf.default.disable_ipv6 = 1",
    "net.ipv6.conf.lo.disable_ipv6 = 1",
)


def _apt_detail(result: CommandResult) -> str:
    """The tail of apt output: dpkg names the failing package in its last lines."""
    lines = [line.strip() for line in f"{result.stdout}\n{result.stderr}".splitlines()]
    return " | ".join([line for line in lines if line][-_APT_DETAIL_TAIL:])[:_APT_DETAIL_LIMIT]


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

    def install_apt_packages(
        self,
        packages: Sequence[str],
        *,
        choose_grub_pc: Callable[[], str | None] | None = None,
        on_step: Callable[[str], None] | None = None,
    ) -> tuple[str, ...]:
        """Install the base packages, returning the warnings the operator has to see.

        三条 apt 命令各自报一次开始与完成：装机时最容易长时间没动静的就是这里。
        """
        if not packages:
            return ()
        notify = (lambda _message: None) if on_step is None else on_step
        lock = ["-o", _APT_LOCK_WAIT, *_APT_CONFFILE_OPTIONS]
        warnings: list[str] = []
        notify("开始：apt-get update")
        update_warning = self._apt(
            ["apt-get", *lock, "update"], timeout=600.0, choose_grub_pc=choose_grub_pc
        )
        notify("已完成：apt-get update")
        if update_warning is not None:
            warnings.append(update_warning)
        notify("开始：apt-get upgrade")
        upgrade_warning = self._apt(
            ["apt-get", *lock, "-y", "upgrade"], timeout=1800.0, choose_grub_pc=choose_grub_pc
        )
        notify("已完成：apt-get upgrade")
        if upgrade_warning is not None:
            warnings.append(upgrade_warning)
        install_label = f"安装 {len(packages)} 个软件包"
        notify(f"开始：{install_label}")
        install_warning = self._apt(
            ["apt-get", *lock, "install", "-y", "--no-install-recommends", *packages],
            timeout=600.0,
            choose_grub_pc=choose_grub_pc,
        )
        notify(f"已完成：{install_label}")
        if install_warning is not None:
            warnings.append(install_warning)
        return tuple(warnings)

    def _apt(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        choose_grub_pc: Callable[[], str | None] | None,
    ) -> str | None:
        """Run one apt command, repairing what a fresh image can get wrong.

        ``E: Sub-process /usr/bin/dpkg returned an error code (1)`` 大多来自镜像里没配完
        的包：``dpkg --configure -a`` 修好后重试同一命令即可收敛；grub-pc 另需一个
        debconf 答案，拿不到时由 ``choose_grub_pc`` 问操作者（返回盘路径或 ``None`` 跳过）。
        仍失败则把 dpkg 报的包名带回给操作者。返回需要上报的警告。
        """
        result = self._runner.run(argv, env=_APT_ENV, timeout=timeout)
        if result.returncode == 0:
            return None
        detail = _apt_detail(result)
        repaired = "dpkg" in detail
        grub_pc = _GRUB_PC_PACKAGE in detail
        warning: str | None = None
        if repaired:
            if grub_pc:
                device = None if choose_grub_pc is None else choose_grub_pc()
                preseed = (
                    _GRUB_PC_SKIP_PRESEED
                    if device is None
                    else f"grub-pc grub-pc/install_devices multiselect {device}\n".encode()
                )
                self._runner.run(
                    ["debconf-set-selections"], env=_APT_ENV, input_data=preseed
                )
                warning = _GRUB_PC_SKIP_WARNING if device is None else (
                    f"grub-pc 引导器已按你的选择写入 {device}"
                )
            self._runner.run(["dpkg", "--configure", "-a"], env=_APT_ENV, timeout=timeout)
            result = self._runner.run(argv, env=_APT_ENV, timeout=timeout)
            if result.returncode == 0:
                return warning
            detail = _apt_detail(result)
        raise ExternalCommandError(
            f"{argv[0]} failed with exit code {result.returncode}: {detail}；"
            + (
                "已尝试 sudo dpkg --configure -a 仍未修复，请按上面的包名手工排障后重跑"
                if repaired
                else "请确认网络与 apt 源后重跑"
            )
        )

    def configure_ipv4_and_bbr(self, *, enable_bbr: bool = True) -> None:
        settings = list(TCP_TUNING_SETTINGS)
        if enable_bbr:
            settings.append(BBR_CONGESTION_SETTING)
        content = "\n".join(settings) + "\n"
        self._fs.write_atomic(self._sysctl_file, content.encode("utf-8"), mode=0o644)
        run_checked(self._runner, ["sysctl", "--system"])

    def configure_timezone_and_time_sync(self) -> None:
        """Pin the timezone and enable NTP; Reality rejects skewed clocks beyond 2 minutes."""
        run_checked(self._runner, ["timedatectl", "set-timezone", _TIMEZONE])
        # NTP 在少数精简镜像上不可用，不是致命项；时区与单元启用失败才中止。
        self._runner.run(["timedatectl", "set-ntp", "true"])
        run_checked(self._runner, ["systemctl", "enable", "--now", _TIMESYNC_UNIT])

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
            name: value
            for name, value in (
                line.split(" = ", 1) for line in TCP_TUNING_SETTINGS
            )
        }
        if marker.tcp_acceleration == "bbr":
            expected["net.ipv4.tcp_congestion_control"] = "bbr"
        for name, value in expected.items():
            if f"{name} = {value}" not in tuning:
                raise ConfigError(f"sysctl 文件缺少 {name} = {value}")
            # 内核按制表符打印向量值（如 tcp_rmem），文件里写的是空格：归一化后再比。
            actual = " ".join(self._runner.run(["sysctl", "-n", name]).stdout.split())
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
                f"请执行 sudo easy_x init --force 重放"
            )
        jail = (
            self._fs.read_text(self._fail2ban_jail_file)
            if self._fs.exists(self._fail2ban_jail_file)
            else ""
        )
        jail_settings = {
            key.strip(): value.strip()
            for key, _, value in (line.partition("=") for line in jail.splitlines())
            if key.strip() and not key.strip().startswith("[")
        }
        expected_jail = {
            "enabled": "true",
            "port": str(port),
            "backend": "systemd",
            "usedns": "no",
            "banaction": "ufw",
            "bantime": "3h",
            "findtime": "3m",
            "maxretry": "6",
        }
        if not all(jail_settings.get(key) == value for key, value in expected_jail.items()):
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
        content = (
            "[sshd]\n"
            "enabled = true\n"
            f"port = {ssh_port}\n"
            # 没有 rsyslog 的镜像没有 /var/log/auth.log，不指定 backend 会静默失效。
            "backend = systemd\n"
            "usedns = no\n"
            "banaction = ufw\n"
            "bantime = 3h\n"
            "bantime.increment = true\n"
            "bantime.maxtime = 1w\n"
            "findtime = 3m\n"
            "maxretry = 6\n"
        )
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
