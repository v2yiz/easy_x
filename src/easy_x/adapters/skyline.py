"""Skyline Speeder and Zabbly 6.12+ LTS kernel management, driven only through ports."""

import hashlib
import io
import json
import re
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from easy_x.adapters._common import (
    download_bytes,
    is_systemd_active,
    restore_ipv6_sysctls,
    run_checked,
    safe_archive_path,
)
from easy_x.adapters.zabbly import (
    install_zabbly_kernel,
    minimum_kernel,
    parse_version,
)
from easy_x.domain.constants import (
    SKYLINE_ARTIFACT_SHA256,
    SKYLINE_COMMIT,
    SKYLINE_CONGESTION_CONTROL,
    SKYLINE_PREBUILT_URL,
    SKYLINE_SOURCE_SHA256,
    SKYLINE_SOURCE_URL,
    SKYLINE_VERSION,
    ZABBLY_SUPPORTED_CODENAMES,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult, CommandRunner, FileStore, HttpClient

DAEMON_UNIT = "skyline-speederd.service"
ENABLE_UNIT = "skyline-speeder-enable.service"

_SYSCTL_FILE = Path("etc") / "sysctl.d" / "99-easy_x.conf"
_SECURE_BOOT_VARIABLE = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
_COMMIT_MARKER = ".easy-x-commit"
_INSTALLED_MARKER = ".easy-x-installed"
_REVERSIBLE_QDISC_KINDS = frozenset({"fq", "fq_codel", "pfifo_fast", "mq"})
_PROBE_KINDS = frozenset({"ingress", "clsact"})
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}\Z")
_ZABBLY_PATHS = (
    Path("etc") / "apt" / "sources.list.d" / "zabbly-kernel.sources",
    Path("etc") / "apt" / "keyrings" / "zabbly.asc",
)
_TCP_TUNING: tuple[str, ...] = (
    "net.ipv6.conf.all.disable_ipv6 = 1",
    "net.ipv6.conf.default.disable_ipv6 = 1",
    "net.ipv6.conf.lo.disable_ipv6 = 1",
    "net.core.default_qdisc = fq",
    "net.core.rmem_max = 33554432",
    "net.core.wmem_max = 33554432",
    "net.ipv4.tcp_rmem = 4096 87380 33554432",
    "net.ipv4.tcp_wmem = 4096 65536 33554432",
    "net.ipv4.tcp_notsent_lowat = 32768",
    "net.ipv4.tcp_retries2 = 8",
    "net.ipv4.ip_local_port_range = 13000 60999",
)


@dataclass(frozen=True)
class _QdiscSnapshot:
    """The pre-install root queue of one physical interface."""

    interface: str
    entries: tuple[Mapping[str, object], ...]


def _qdisc_kind(entry: Mapping[str, object]) -> str:
    kind = entry.get("kind")
    return kind if isinstance(kind, str) else ""


def _decode_qdisc_json(text: str, label: str) -> list[dict[str, object]]:
    try:
        loaded: object = json.loads(text if text.strip() else "[]")
    except json.JSONDecodeError as exc:
        raise ExternalCommandError(f"{label} 输出不是合法 JSON：{exc.msg}") from exc
    if not isinstance(loaded, list):
        raise ExternalCommandError(f"{label} 输出不是 JSON 数组")
    entries: list[dict[str, object]] = []
    for item in loaded:
        if not isinstance(item, dict):
            raise ExternalCommandError(f"{label} 输出包含非对象元素")
        entries.append({str(key): value for key, value in item.items()})
    return entries


class SkylineManager:
    """Installs, verifies and removes the Skyline Speeder congestion control stack."""

    def __init__(
        self,
        runner: CommandRunner,
        http: HttpClient,
        fs: FileStore,
        paths: PathLayout,
        host_root: Path = Path("/"),
    ) -> None:
        self._runner = runner
        self._http = http
        self._fs = fs
        self._paths = paths
        self._host_root = host_root

    def running_kernel_supported(self) -> bool:
        """Whether the running kernel is at least the Skyline minimum (6.12)."""
        parsed = parse_version(self._run(["uname", "-r"]).stdout)
        if parsed is None:
            raise ExternalCommandError("uname -r 未返回可解析的内核版本")
        return parsed >= minimum_kernel()

    def check_skyline_requirements(self) -> None:
        """Refuse to install on a kernel or userspace that cannot host Skyline."""
        if not self.running_kernel_supported():
            raise ConfigError("Skyline 需要 6.12 或更新的内核")
        for relative, label in (
            ("sys/kernel/btf/vmlinux", "BTF"),
            ("sys/fs/cgroup/cgroup.controllers", "cgroup v2"),
        ):
            if not self._fs.exists(self._host_root / relative):
                raise ConfigError(f"Skyline 需要 {label} 支持：/{relative}")

    def ensure_zabbly_kernel(self) -> None:
        """Install the Zabbly 6.12+ LTS kernel when the running kernel is older."""
        if self.running_kernel_supported():
            return
        secure_boot = (
            self._host_root / "sys" / "firmware" / "efi" / "efivars" / _SECURE_BOOT_VARIABLE
        )
        if self._fs.exists(secure_boot) and self._fs.read_bytes(secure_boot)[-1:] == b"\x01":
            raise ConfigError("UEFI Secure Boot 已启用，无法安装未签名的 Zabbly 内核")
        release_file = self._host_root / "etc" / "os-release"
        if not self._fs.exists(release_file):
            raise ConfigError("/etc/os-release 缺失，无法识别发行版")
        codename = ""
        for line in self._fs.read_text(release_file).splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "VERSION_CODENAME":
                codename = value.strip().strip("\"'")
        if codename not in ZABBLY_SUPPORTED_CODENAMES:
            raise ConfigError(f"发行版代号 {codename} 不在 Zabbly 支持范围内")
        install_zabbly_kernel(
            self._runner,
            self._http,
            self._fs,
            var_lib_dir=self._paths.var_lib_dir,
            host_root=self._host_root,
            codename=codename,
        )

    def apply_tcp_tuning(self) -> None:
        """Write the single easy_x sysctl file with IPv6 off and a conservative TCP profile."""
        content = "\n".join(_TCP_TUNING) + "\n"
        self._fs.write_atomic(
            self._host_root / _SYSCTL_FILE, content.encode("utf-8"), mode=0o644
        )
        self._run(["sysctl", "--system"])

    def ensure_physical_fq(self) -> None:
        """Replace the default interface root qdisc with fq, rolling back on failure."""
        interface = self._default_interface()
        if interface is None:
            raise ConfigError("无法确定默认出口网卡，拒绝配置物理 fq 队列")
        entries = self._qdisc_entries(interface)
        kinds = {_qdisc_kind(entry) for entry in entries}
        if not kinds <= _REVERSIBLE_QDISC_KINDS:
            raise ConfigError(f"默认出口网卡 {interface} 的队列不可逆替换：{sorted(kinds)}")
        filters = _decode_qdisc_json(
            self._run(["tc", "-j", "filter", "show", "dev", interface]).stdout, "tc -j filter"
        )
        if filters:
            raise ConfigError(f"默认出口网卡 {interface} 存在过滤器，拒绝替换根队列")
        backup = self._paths.skyline_qdisc_backup_dir / f"{interface}.json"
        if not self._fs.exists(backup):
            # Keep the pre-install queue: repeated applies must not overwrite it with fq.
            document = json.dumps(
                {"interface": interface, "qdisc": entries}, ensure_ascii=False, indent=2
            ).encode("utf-8")
            self._fs.write_atomic(backup, document, mode=0o600)
        self._run(["tc", "qdisc", "replace", "dev", interface, "root", "fq"])
        if self._fq_active(interface):
            return
        self._restore_qdisc(interface, entries)
        raise ExternalCommandError(f"{interface} 的根队列未能切换为 fq")

    def ensure_applied(self, arch: str) -> str:
        """Re-attach tuning on an installed host; fall back to an idempotent reinstall."""
        marker = self._paths.skyline_source_dir / _INSTALLED_MARKER
        if not (self._fs.exists(marker) and self.running_kernel_supported()):
            return self.install_and_enable(arch=arch)
        self.check_skyline_requirements()
        self.apply_tcp_tuning()
        if not self.physical_fq_active():
            self.ensure_physical_fq()
        started = all(
            self._runner.run(["systemctl", "enable", "--now", unit]).returncode == 0
            for unit in (DAEMON_UNIT, ENABLE_UNIT)
        )
        if not started or not self._runtime_healthy():
            return self.install_and_enable(arch=arch)
        self._fs.remove(self._paths.kernel_reboot_marker)
        return "active"

    def physical_fq_active(self) -> bool:
        """Whether every physical egress queue of the default interface is fq."""
        interface = self._default_interface()
        return interface is not None and self._fq_active(interface)

    def install_and_enable(self, arch: str) -> str:
        """Install Skyline Speeder, or prepare the kernel upgrade and defer to a reboot."""
        if not self.running_kernel_supported():
            self.ensure_zabbly_kernel()
            self.stop_services()
            self.apply_tcp_tuning()
            self._fs.write_atomic(self._paths.kernel_reboot_marker, b"pending\n", mode=0o644)
            return "pending_reboot"
        self.check_skyline_requirements()
        self.stop_services()
        self.apply_tcp_tuning()
        self.ensure_physical_fq()
        source = self._paths.skyline_source_dir
        marker = source / _COMMIT_MARKER
        if not (self._fs.exists(marker) and self._fs.read_text(marker).strip() == SKYLINE_COMMIT):
            body = self._download(SKYLINE_SOURCE_URL, timeout=180.0)
            if hashlib.sha256(body).hexdigest() != SKYLINE_SOURCE_SHA256:
                raise ExternalCommandError("Skyline Speeder 源码包 SHA256 校验失败")
            self._extract(body, source)
            del body
            run_checked(
                self._runner, ["bash", str(source / "install.sh"), "--check"], timeout=300.0
            )
            self._fs.write_atomic(marker, f"{SKYLINE_COMMIT}\n".encode(), mode=0o644)
        script = str(source / "install.sh")
        libc_probe = self._runner.run(["getconf", "GNU_LIBC_VERSION"])
        glibc = parse_version(libc_probe.stdout) if libc_probe.returncode == 0 else None
        if arch == "amd64" and glibc is not None and glibc >= (2, 38):
            prebuilt = self._download(SKYLINE_PREBUILT_URL, timeout=180.0)
            if hashlib.sha256(prebuilt).hexdigest() != SKYLINE_ARTIFACT_SHA256:
                raise ExternalCommandError("Skyline Speeder 预编译包 SHA256 校验失败")
            self._extract(prebuilt, source)
            del prebuilt
            run_checked(
                self._runner, ["bash", script, "--prebuilt", "--no-enable"], timeout=900.0
            )
        else:
            run_checked(
                self._runner,
                ["bash", script, "--source", "--no-enable"],
                timeout=7200.0,
                env={"CARGO_BUILD_JOBS": "2"},
            )
        version_line = self._run(["skyline-speederd", "--version"]).stdout.strip()
        if version_line != f"skyline-speederd {SKYLINE_VERSION.removeprefix('v')}":
            raise ExternalCommandError("skyline-speederd 版本与固定版本不一致")
        marker = self._paths.skyline_source_dir / _INSTALLED_MARKER
        self._fs.write_atomic(marker, f"{SKYLINE_VERSION}\n".encode(), mode=0o644)
        self._run(["systemctl", "enable", "--now", DAEMON_UNIT])
        self._run(["systemctl", "enable", "--now", ENABLE_UNIT])
        if not self._runtime_healthy():
            self.stop_services()
            self._fs.remove(self._host_root / _SYSCTL_FILE)
            self._run(["sysctl", "--system"])
            restore_ipv6_sysctls(self._runner)
            raise ExternalCommandError("Skyline Speeder 运行态验收未通过，已停用并恢复 sysctl")
        self._fs.remove(self._paths.kernel_reboot_marker)
        return "active"

    def status(self) -> str:
        """One of active, pending_reboot, pending_activation or degraded."""
        if self._fs.exists(self._paths.kernel_reboot_marker):
            return "pending_reboot"
        if not self._fs.exists(self._paths.skyline_source_dir / _INSTALLED_MARKER):
            return "pending_activation"
        return "active" if self._runtime_healthy() else "degraded"

    def stop_services(self) -> None:
        """Stop and disable both Skyline units, tolerating units that do not exist."""
        for unit in (ENABLE_UNIT, DAEMON_UNIT):
            self._runner.run(["systemctl", "disable", "--now", unit])

    def uninstall(self) -> tuple[str, ...]:
        """Stop the units, restore the pre-install queues, then remove every artifact."""
        self.stop_services()
        warnings: list[str] = []
        for snapshot in sorted(self._paths.skyline_qdisc_backup_dir.glob("*.json")):
            loaded: object = None
            try:
                loaded = json.loads(self._fs.read_text(snapshot))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                loaded = None
            candidate = loaded.get("interface") if isinstance(loaded, Mapping) else None
            raw_entries = loaded.get("qdisc") if isinstance(loaded, Mapping) else None
            if (
                not isinstance(candidate, str)
                or _INTERFACE_RE.match(candidate) is None
                or not isinstance(raw_entries, list)
            ):
                warnings.append(f"队列快照 {snapshot.name} 无法解析，已跳过")
                continue
            interface = candidate
            entries = [entry for entry in raw_entries if isinstance(entry, Mapping)]
            if self._runner.run(["ip", "-o", "link", "show", "dev", interface]).returncode != 0:
                continue
            try:
                self._restore_qdisc(interface, entries)
            except ExternalCommandError as exc:
                kind = _reversible_root_kind(entries)
                warnings.append(
                    f"{exc}；可手工执行 tc qdisc replace dev {interface} root {kind}"
                )
        self._fs.remove(self._paths.kernel_reboot_marker)
        for relative in _ZABBLY_PATHS:
            self._fs.remove(self._host_root / relative)
        self._fs.remove_tree(self._paths.skyline_source_dir)
        self._fs.remove_tree(self._paths.skyline_qdisc_backup_dir)
        units = [
            unit
            for unit in (ENABLE_UNIT, DAEMON_UNIT)
            if self._fs.exists(self._paths.systemd_dir / unit)
        ]
        for unit in units:
            self._fs.remove(self._paths.systemd_dir / unit)
        if units:
            self._runner.run(["systemctl", "daemon-reload"])
        self._fs.remove(self._host_root / _SYSCTL_FILE)
        if self._runner.run(["sysctl", "--system"]).returncode != 0:
            warnings.append(
                "`sysctl --system` 未成功：请修复 /etc/sysctl.d 后手动执行或重启以恢复运行态"
            )
        restore_ipv6_sysctls(self._runner)
        return tuple(warnings)

    def _runtime_healthy(self) -> bool:
        if not all(is_systemd_active(self._runner, unit) for unit in (DAEMON_UNIT, ENABLE_UNIT)):
            return False
        if self._sysctl("net.ipv4.tcp_congestion_control") != SKYLINE_CONGESTION_CONTROL:
            return False
        if self._sysctl("net.core.default_qdisc") != "fq":
            return False
        return self.physical_fq_active()

    def _sysctl(self, name: str) -> str | None:
        result = self._runner.run(["sysctl", "-n", name])
        return result.stdout.strip() if result.returncode == 0 else None

    def _default_interface(self) -> str | None:
        try:
            listing = self._run(["ip", "-o", "-4", "route", "show", "to", "default"]).stdout
        except ExternalCommandError:
            return None
        for line in listing.splitlines():
            fields = line.split()
            if "dev" not in fields:
                continue
            position = fields.index("dev") + 1
            if position < len(fields) and _INTERFACE_RE.match(fields[position]):
                return fields[position]
        return None

    def _qdisc_entries(self, interface: str) -> list[dict[str, object]]:
        return _decode_qdisc_json(
            self._run(["tc", "-j", "qdisc", "show", "dev", interface]).stdout, "tc -j qdisc"
        )

    def _fq_active(self, interface: str) -> bool:
        try:
            entries = [
                entry
                for entry in self._qdisc_entries(interface)
                if _qdisc_kind(entry) not in _PROBE_KINDS
            ]
        except ExternalCommandError:
            return False
        has_root = any(
            entry.get("root") is True and _qdisc_kind(entry) in {"fq", "mq"} for entry in entries
        )
        non_mq = [entry for entry in entries if _qdisc_kind(entry) != "mq"]
        return has_root and bool(non_mq) and all(_qdisc_kind(entry) == "fq" for entry in non_mq)

    def _restore_qdisc(self, interface: str, entries: Sequence[Mapping[str, object]]) -> None:
        kind = _reversible_root_kind(entries)
        result = self._runner.run(["tc", "qdisc", "replace", "dev", interface, "root", kind])
        if result.returncode != 0:
            raise ExternalCommandError(f"回滚 {interface} 的根队列失败：{result.stderr.strip()}")

    def _extract(self, archive: bytes, target: Path) -> None:
        """Unpack a pinned archive, stripping a shared top-level directory only."""
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
                listed = bundle.getmembers()
                for member in listed:
                    safe_archive_path(member.name)
                members = [member for member in listed if member.isfile()]
                paths = [safe_archive_path(member.name) for member in members]
                prefixes = {path.parts[0] for path in paths}
                strip = len(prefixes) == 1 and all(len(path.parts) > 1 for path in paths)
                for member, path in zip(members, paths, strict=True):
                    handle = bundle.extractfile(member)
                    if handle is None:
                        raise ExternalCommandError("Skyline Speeder 归档成员不可读")
                    mode = 0o755 if member.mode & 0o111 else 0o644
                    self._fs.write_atomic(
                        target.joinpath(*(path.parts[1:] if strip else path.parts)),
                        handle.read(),
                        mode=mode,
                    )
        except tarfile.TarError as exc:
            raise ExternalCommandError(f"Skyline Speeder 归档无法解压：{exc}") from exc

    def _download(self, url: str, *, timeout: float) -> bytes:
        return download_bytes(self._http, url, timeout=timeout)

    def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        return run_checked(self._runner, argv, timeout=timeout, env=env)


def _reversible_root_kind(entries: Sequence[Mapping[str, object]]) -> str:
    """The qdisc easy_x restores when it must undo its own fq replacement."""
    for entry in entries:
        if entry.get("root") is True:
            kind = _qdisc_kind(entry)
            return kind if kind in _REVERSIBLE_QDISC_KINDS else "pfifo_fast"
    return "pfifo_fast"


