"""CLI contracts: exit codes, privilege gating, secret masking and workflow dispatch."""

import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.host_init import (
    _PORT_LINE_RE,
    comment_foreign_ports,
    restore_managed_ports,
)
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.mangle import TrafficCounters
from easy_x.adapters.probe_log import PROBE_LOG_PREFIX
from easy_x.cli.app import main
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_PUBLIC_HTTPS,
    STATE_SCHEMA_VERSION,
)
from easy_x.domain.errors import CloudApiError, ConfigError
from easy_x.domain.models import (
    InstallProgress,
    SecretStr,
    State,
    SubscriptionConfig,
    VlessXhttpNode,
)
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.paths import PathLayout
from easy_x.ports.cloud import (
    AcmCertificateSummary,
    CertbotCertInfo,
    CloudFrontDistribution,
    DnsRecord,
    ZoneSettingsSnapshot,
)
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_REPO_ROOT = Path(__file__).resolve().parents[2]

# 与 workflows/host_init.py 的 _DROPIN_PORT_RE 同形：多出尾随内容的行不算端口。
_DROP_IN_PORT_LINE = re.compile(r"^\s*Port\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)

_TEMPLATES = _REPO_ROOT / "src" / "easy_x" / "templates"

_CF_TOKEN = "cf-token-abcdefghijklmnopqrst"


_OWNER_TOKEN = "owner-token-1234"

_ALICE_TOKEN = "alice-token-1234"

_AWS_KEY = "AKIAVAPNELVJJ9335XY"

_AWS_SECRET = "aws-secret-value-do-not-persist"

_REALITY_PRIVATE_KEY = "A" * 43

_REALITY_PUBLIC_KEY = "B" * 43

_ORIGIN_SECRET = "origin-secret-qzxef-7"

_VLESS_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"

# 每用户专属 UUID：与 `_VLESS_UUID`（旧共享 UUID）逐字不同，便于断言按户渲染没串号。
_UUID_ALICE = "1d4a1f60-9c2b-4f7a-8e3d-5b6c7d8e9f01"

_UUID_OWNER = "2e5b2a71-ad3c-4b8b-9f4e-6c7d8e9f0a12"

_XRAY_KEYPAIR_STDOUT = f"PrivateKey: {_REALITY_PRIVATE_KEY}\nPassword: {_REALITY_PUBLIC_KEY}\n"

"""CLI contracts: exit codes, privilege gating, secret masking and workflow dispatch."""


class _Calls:
    """Shared call log so privilege gating can assert the container was untouched."""

    def __init__(self) -> None:
        self.entries: list[str] = []

    def add(self, label: str) -> None:
        self.entries.append(label)


class _FakeIO:
    """PromptIO double: scripted answers, isolated environment, no stdin access."""

    def __init__(
        self,
        *,
        tty: bool = False,
        env: Mapping[str, str] | None = None,
        lines: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        self._tty = tty
        self._env = dict(env or {})
        self._lines = list(lines)
        self._secrets = list(secrets)
        self.written: list[str] = []

    def read_line(self, label: str, *, flush_pending: bool = True) -> str:
        self.written.append(label)
        if not self._lines:
            raise AssertionError(f"unexpected text prompt: {label}")
        return self._lines.pop(0)

    def read_secret(self, label: str) -> str:
        self.written.append(label)
        if not self._secrets:
            raise AssertionError(f"unexpected secret prompt: {label}")
        return self._secrets.pop(0)

    def write(self, message: str) -> None:
        self.written.append(message)

    def is_tty(self) -> bool:
        return self._tty

    def get_env(self, name: str) -> str | None:
        return self._env.get(name)

    def assert_all_lines_consumed(self) -> None:
        """Fail when a prompt was removed or reordered and answers went unused."""
        assert not self._lines, f"unused scripted answers: {self._lines}"


class _Store:
    """FileStore over the real filesystem that virtualises kernel pseudo files."""

    def __init__(self, calls: _Calls) -> None:
        self._real = AtomicFileStore()
        self._calls = calls
        self.read_error: BaseException | None = None
        self.virtual: dict[Path, str] = {
            Path("/proc/meminfo"): "MemTotal:       524288 kB\n",
            Path("/proc/swaps"): "Filename Type Size Used Priority\n",
        }

    def read_bytes(self, path: Path) -> bytes:
        self._calls.add(f"fs.read_bytes:{path}")
        return self._real.read_bytes(path)

    def read_text(self, path: Path) -> str:
        self._calls.add(f"fs.read_text:{path}")
        if self.read_error is not None:
            raise self.read_error
        if path in self.virtual:
            return self.virtual[path]
        return self._real.read_text(path)

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None:
        self._calls.add(f"fs.write_atomic:{path}")
        self._real.write_atomic(path, data, mode=mode)

    def exists(self, path: Path) -> bool:
        return path in self.virtual or self._real.exists(path)

    def remove(self, path: Path) -> None:
        self._calls.add(f"fs.remove:{path}")
        self.virtual.pop(path, None)
        self._real.remove(path)

    def remove_tree(self, path: Path) -> None:
        self._real.remove_tree(path)

    def chmod(self, path: Path, mode: int) -> None:
        self._real.chmod(path, mode)

    def list_dir(self, path: Path) -> tuple[str, ...]:
        # 虚拟路径表里的伪文件不在真实磁盘上，枚举时按直接子项一并计入。
        names = set(self._real.list_dir(path))
        names.update(entry.name for entry in self.virtual if entry.parent == path)
        return tuple(sorted(names))


class _Runner:
    """CommandRunner double answering the host commands the CLI reaches."""

    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.listen_ports: set[int] = {443, 9443, 10085, 10086}
        # Xray 单元的 InvocationID：同一进程内不变，重启后换成新值。
        self.invocation_id = "inv-1"
        # `xray api statsquery` 的每用户累计计数器：email → (uplink, downlink)。
        self.user_counters: dict[str, tuple[int, int]] = {}
        # ``ss -ltnpH`` 里属于 sshd 自己的端口；未列出的监听端口算“其它服务”。
        self.sshd_owned_ports: set[int] = set()
        self.sshd_ports: tuple[int, ...] = (22,)
        self.journalctl_returncode = 0
        self.journalctl_stdout = ""
        self.bootstrap_returncode = 0
        self.bootstrap_stdout = ""
        self.bootstrap_stderr = ""
        # 收尾重启：模拟 systemctl reboot -i 的返回码与作业队列（list-jobs）输出。
        self.reboot_returncode = 0
        self.reboot_stderr = ""
        # 置 True 模拟 `systemctl reboot -i` 在启动进程时自己抛 OSError（fork/exec 失败）。
        self.reboot_oserror = False
        # `lsblk -dpno NAME,SIZE` 的替身输出（-p 返回的是绝对路径）。
        self.lsblk_stdout = ""
        # 置 True 模拟重启真的上手：进程就在 systemctl reboot 这一步消失，后续代码不再执行。
        self.reboot_kills_process = False
        self.reboot_jobs = "1234 shutdown.target start waiting\n"
        self.reboot_jobs_returncode = 0

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = (),
    ) -> CommandResult:
        args = tuple(argv)
        self._calls.add("runner:" + " ".join(args))
        if args[:2] in {("ss", "-ltnH"), ("ss", "-ltnpH")}:
            listing = ""
            for port in sorted(self.listen_ports):
                owner = "sshd" if port in self.sshd_owned_ports else "easy-x-xray"
                suffix = f' users:(("{owner}",pid=1,fd=3))' if args[1] == "-ltnpH" else ""
                listing += f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*{suffix}\n"
            return CommandResult(0, listing, "")
        if args[0] == "journalctl":
            return CommandResult(self.journalctl_returncode, self.journalctl_stdout, "")
        if args[0] == "bash":
            return CommandResult(
                self.bootstrap_returncode, self.bootstrap_stdout, self.bootstrap_stderr
            )
        if args[:2] == ("sshd", "-T"):
            return CommandResult(0, "".join(f"port {port}\n" for port in self.sshd_ports), "")
        if args[:2] == ("systemctl", "reboot"):
            if self.reboot_kills_process:
                raise SystemExit(0)
            if self.reboot_oserror:
                raise OSError("exec systemctl: No such file or directory")
            return CommandResult(self.reboot_returncode, "", self.reboot_stderr)
        if args[:2] == ("lsblk", "-dpno"):
            return CommandResult(0, self.lsblk_stdout, "")
        if args[:3] == ("systemctl", "list-jobs", "--no-legend"):
            return CommandResult(self.reboot_jobs_returncode, self.reboot_jobs, "")
        if args[:4] == ("systemctl", "show", "-p", "InvocationID"):
            return CommandResult(0, f"{self.invocation_id}\n", "")
        if args[1:] == ("x25519",):
            return CommandResult(0, _XRAY_KEYPAIR_STDOUT, "")
        if Path(args[0]).name == "xray" and args[1:3] == ("api", "statsquery"):
            return CommandResult(0, self._statsquery_document(), "")
        return CommandResult(0, "", "")

    def _statsquery_document(self) -> str:
        """``xray api statsquery`` 的 JSON：每个用户上下行各一条累计计数器。"""
        stat = [
            {"name": f"user>>>{email}>>>traffic>>>{direction}", "value": str(value)}
            for email, counters in sorted(self.user_counters.items())
            for direction, value in zip(("uplink", "downlink"), counters, strict=True)
        ]
        return json.dumps({"stat": stat})


class _Systemd:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.active = True
        self.units: dict[str, str] = {}

    def render_service_unit(self, *, description: str, exec_start: str, **options: object) -> str:
        return f"[Unit]\nDescription={description}\n[Service]\nExecStart={exec_start}\n"

    def render_timer_unit(self, *, description: str, unit: str, **options: object) -> str:
        return f"[Unit]\nDescription={description}\n[Timer]\nUnit={unit}\n"

    def install_unit(self, name: str, content: str) -> Path:
        return self.install_units(((name, content),))[0]

    def install_units(self, units: Sequence[tuple[str, str]]) -> tuple[Path, ...]:
        targets: list[Path] = []
        for name, content in units:
            self._calls.add(f"systemd.install_unit:{name}")
            self.units[name] = content
            targets.append(Path("/run") / name)
        return tuple(targets)

    def enable_and_start(self, unit: str) -> None:
        self._calls.add(f"systemd.enable:{unit}")

    def enable(self, unit: str) -> None:
        self._calls.add(f"systemd.enable_only:{unit}")

    def reload_or_restart(self, unit: str) -> None:
        self._calls.add(f"systemd.reload:{unit}")

    def is_active(self, unit: str) -> bool:
        return self.active

    def stop_and_disable(self, unit: str) -> None:
        self._calls.add(f"systemd.stop:{unit}")

    def remove_unit(self, unit: str) -> None:
        self._calls.add(f"systemd.remove:{unit}")


class _Firewall:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self._allow_sources: dict[int, set[str]] = {}
        self._deny_sources: dict[int, set[str]] = {}
        self.allowed: set[int] = set()
        self.denied: set[int] = set()
        self.public_ipv4_calls: list[str | None] = []
        self.fail_delete: BaseException | None = None

    def _sync_ports(self) -> None:
        self.allowed = {port for port, sources in self._allow_sources.items() if sources}
        self.denied = {port for port, sources in self._deny_sources.items() if sources}

    def seed_allowed_ports(self, ports: Sequence[int]) -> None:
        """Seed Anywhere-allowed ports through the canonical source map."""
        for port in ports:
            self._allow_sources.setdefault(port, set()).add("Anywhere")
        self._sync_ports()

    def save_preinstall_snapshot(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.save_snapshot")

    def disable_ipv6(self) -> None:
        self._calls.add("firewall.disable_ipv6")

    def allow_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        source = "Anywhere" if from_cidr is None else from_cidr
        self._calls.add(
            f"firewall.allow:{port}" if from_cidr is None else f"firewall.allow:{port}:{source}"
        )
        self._allow_sources.setdefault(port, set()).add(source)
        if port in self._deny_sources:
            self._deny_sources[port].discard(source)
        self._sync_ports()

    def managed_allow_ports(self) -> set[int]:
        return set(self.allowed)

    def allow_sources(self, port: int) -> set[str]:
        return set(self._allow_sources.get(port, ()))

    def managed_deny_ports(self) -> set[int]:
        return set(self.denied)

    def deny_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        source = "Anywhere" if from_cidr is None else from_cidr
        self._calls.add(
            f"firewall.deny:{port}" if from_cidr is None else f"firewall.deny:{port}:{source}"
        )
        # 真实 ufw 会把该端口的放行规则就地换成拒绝。
        if port in self._allow_sources:
            self._allow_sources[port].discard(source)
        self._deny_sources.setdefault(port, set()).add(source)
        self._sync_ports()

    def open_ports(self) -> set[int]:
        """Every port that any rule still keeps open."""
        return set(self.allowed)

    def enable(self) -> None:
        self._calls.add("firewall.enable")

    def validate_snapshot(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.validate_snapshot")

    def verify_initialized(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.verify_initialized")

    def recover_corrupt_snapshot(self, snapshot_path: Path) -> str:
        self._calls.add("firewall.recover_snapshot")
        return "snapshot rebuilt"

    def assert_no_unmanaged_port_allows(
        self,
        port: int,
        *,
        allowed_sources: Sequence[str] = (),
        public_ipv4: str | None = None,
    ) -> None:
        self._calls.add(f"firewall.assert_unmanaged:{port}")
        self.public_ipv4_calls.append(public_ipv4)

    def verify_port_allowlist(
        self, port: int, expected_cidrs: Sequence[str], public_ipv4: str | None = None
    ) -> None:
        self._calls.add(f"firewall.verify_allowlist:{port}")
        self.public_ipv4_calls.append(public_ipv4)

    def delete_stale_rules(
        self,
        *,
        reserved_ports: Sequence[int] = (),
        only_port: int | None = None,
        include_deny: bool = False,
        exclude_sources: Sequence[str] = (),
    ) -> None:
        self._calls.add(f"firewall.delete:{only_port}")
        excluded = set(exclude_sources)
        reserved = set(reserved_ports)
        for port in list(self._allow_sources):
            if port in reserved or (only_port is not None and port != only_port):
                continue
            self._allow_sources[port] = {
                src for src in self._allow_sources[port] if src in excluded
            }
        if include_deny:
            for port in list(self._deny_sources):
                if port in reserved or (only_port is not None and port != only_port):
                    continue
                self._deny_sources[port].clear()
        self._sync_ports()
        if self.fail_delete is not None:
            raise self.fail_delete


class _Skyline:
    """Skyline adapter double: records the applied mode instead of touching the host."""

    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.status = "active"

    def ensure_applied(self, *, arch: str, on_step: Callable[[str], None] | None = None) -> str:
        self._calls.add(f"skyline:{arch}")
        return self.status


class _HostInit:
    def __init__(self, calls: _Calls, drop_in: Path, sshd_config: Path, runner: "_Runner") -> None:
        self._calls = calls
        self.drop_in = drop_in
        self.sshd_config = sshd_config
        self._runner = runner
        # Setting this makes the invariant check fail, the way drifted host state does.
        self.verify_error: str | None = None

    def ensure_swap(self, **options: object) -> bool:
        self._calls.add("host.swap")
        return False

    def install_apt_packages(
        self,
        packages: Sequence[str],
        *,
        choose_grub_pc: Callable[[], str | None] | None = None,
        on_step: Callable[[str], None] | None = None,
    ) -> tuple[str, ...]:
        self._calls.add("host.apt")
        return ()

    def configure_ipv4_and_bbr(self, *, enable_bbr: bool = True) -> None:
        self._calls.add(f"host.sysctl:{enable_bbr}")

    @property
    def sshd_dropin_path(self) -> Path:
        return self.drop_in

    def verify_initialized(self, marker: object, *, ssh_ports: Sequence[int]) -> None:
        self._calls.add("host.verify")
        if self.verify_error is not None:
            raise ConfigError(self.verify_error)
        self._require_ssh_port(marker, ssh_ports=ssh_ports)

    def verify_ssh_port(self, marker: object, *, ssh_ports: Sequence[int]) -> None:
        """Mirror the adapter: the marker port must be in the drop-in and be listened."""
        self._calls.add("host.verify_ssh_port")
        self._require_ssh_port(marker, ssh_ports=ssh_ports)

    def _require_ssh_port(self, marker: object, *, ssh_ports: Sequence[int]) -> None:
        port = getattr(marker, "ssh_port", None)
        drop_in_ports = self._drop_in_ports()
        if port is None:
            # 与适配器同：drop-in 只要存在就算未登记，不看它里面有没有 Port 行。
            if self.drop_in.exists():
                raise ConfigError(
                    f"服务器初始化校验失败：检测到未登记的 SSH 端口配置 {self.drop_in}"
                )
            if self._managed_comments():
                raise ConfigError(
                    "服务器初始化校验失败：主配置里还留着 easy_x 注释掉的 Port 行，"
                    "却没有登记端口；请执行 sudo easy_x init 修复"
                )
            return
        if port not in ssh_ports:
            raise ConfigError(f"sshd 未监听初始化端口 {port}")
        if port not in drop_in_ports:
            raise ConfigError(
                f"服务器初始化校验失败：SSH drop-in 缺失或未包含 Port {port}；"
                "请执行 sudo easy_x init --force 重放"
            )
        stray = sorted(set(self._base_ports()) - {port})
        if stray:
            raise ConfigError(
                "服务器初始化校验失败：主配置里还有未注释的 Port "
                f"{'、'.join(map(str, stray))}，sshd 会继续在旧端口上监听；"
                "请执行 sudo easy_x init 修复"
            )

    def _config_text(self) -> str:
        return self.sshd_config.read_text(encoding="utf-8") if self.sshd_config.exists() else ""

    def _base_ports(self) -> tuple[int, ...]:
        return tuple(int(m.group(1)) for m in _PORT_LINE_RE.finditer(self._config_text()))

    def _managed_comments(self) -> bool:
        return "# easy_x-managed" in self._config_text()

    def base_ssh_ports(self) -> tuple[int, ...]:
        """与适配器同：撤销托管后 sshd 用的端口（没有 Port 行时是 22）。"""
        return self._base_ports() or (22,)

    def port_configuration_applied(self, port: int) -> bool:
        if self._drop_in_ports() != (port,):
            return False
        if set(self._base_ports()) - {port}:
            return False
        return port in self._runner.sshd_ports

    def _drop_in_ports(self) -> tuple[int, ...]:
        if not self.drop_in.exists():
            return ()
        return tuple(
            int(match.group(1))
            for match in _DROP_IN_PORT_LINE.finditer(self.drop_in.read_text(encoding="utf-8"))
        )

    def configure_timezone_and_time_sync(self) -> None:
        self._calls.add("host.time_sync")

    def configure_ssh_port(self, port: int) -> None:
        self._calls.add(f"host.ssh:{port}")
        self.drop_in.parent.mkdir(parents=True, exist_ok=True)
        self.drop_in.write_text(f"Port {port}\n", encoding="utf-8")
        if self.sshd_config.exists():
            # 与适配器同：注释掉主配置里其它未注释的 Port 行，否则 sshd 会双监听。
            updated, _ = comment_foreign_ports(self._config_text(), port)
            self.sshd_config.write_text(updated, encoding="utf-8")
        self._runner.sshd_ports = (port,)
        self._runner.sshd_owned_ports = {port}

    def restore_base_ssh_port(self) -> None:
        self._calls.add("host.ssh:restore")
        if self.drop_in.exists():
            self.drop_in.unlink()
        if self.sshd_config.exists():
            self.sshd_config.write_text(
                restore_managed_ports(self._config_text()), encoding="utf-8"
            )
        self._runner.sshd_ports = self._base_ports() or (22,)
        self._runner.sshd_owned_ports = set(self._runner.sshd_ports)

    def assert_ssh_port_changeable(self) -> None:
        self._calls.add("host.ssh_socket_check")

    def configure_fail2ban(self, *, ssh_port: int) -> None:
        self._calls.add(f"host.fail2ban:{ssh_port}")


class _Cores:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls

    def _result(self, core: CoreName, version: str, arch: str) -> CoreInstallResult:
        resolved: ArchName = "arm64" if arch == "arm64" else "amd64"
        return CoreInstallResult(
            core=core, version=version, binary_path=Path("/fake") / core, arch=resolved
        )

    def install_xray(self, *, arch: str, version: str | None = None) -> CoreInstallResult:
        suffix = "" if version is None else f":{version}"
        self._calls.add(f"cores.xray:{arch}{suffix}")
        resolved = "26.11.9" if version is None else version.removeprefix("v")
        return self._result("xray", resolved, arch)

    def install_caddy(self, *, arch: str) -> CoreInstallResult:
        self._calls.add(f"cores.caddy:{arch}")
        return self._result("caddy", "2.11.9", arch)


class _Mangle:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.uplink_bytes = 1000
        self.downlink_bytes = 2000

    def ensure_rules(self) -> None:
        self._calls.add("mangle.ensure")

    def read_counters(self) -> TrafficCounters:
        return TrafficCounters(uplink_bytes=self.uplink_bytes, downlink_bytes=self.downlink_bytes)

    def remove_rules(self) -> None:
        self._calls.add("mangle.remove")


class _ProbeLog:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls

    def install(self) -> None:
        self._calls.add("probe_log.install")

    def ensure_rule(self) -> None:
        self._calls.add("probe_log.ensure_rule")

    def remove(self) -> None:
        self._calls.add("probe_log.remove")


class _Cloudflare:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.ssl_mode = "strict"
        self.records: tuple[DnsRecord, ...] = ()
        self.fail_verify: BaseException | None = None
        self.foreign: set[str] = set()
        self.zones: tuple[tuple[str, str], ...] = (("zone-1", "example.com"),)
        # 依次读出：模拟操作者在重试提示期间把 SSL 模式改回 strict。
        self.ssl_mode_sequence: list[str] = []

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        self._calls.add("cloudflare.verify")
        if self.fail_verify is not None:
            raise self.fail_verify
        return "zone-1"

    def list_active_zones(self, token: SecretStr) -> tuple[tuple[str, str], ...]:
        self._calls.add("cloudflare.list_zones")
        return self.zones

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot:
        self._calls.add("cloudflare.zone_settings")
        if self.ssl_mode_sequence:
            self.ssl_mode = self.ssl_mode_sequence.pop(0)
        return ZoneSettingsSnapshot(ssl_mode=self.ssl_mode)

    def list_dns_records(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str | None = None,
        record_type: str | None = None,
    ) -> tuple[DnsRecord, ...]:
        self._calls.add("cloudflare.list_dns")
        return self.records

    def delete_own_transform_rules(
        self, token: SecretStr, zone_id: str, scope: Sequence[str]
    ) -> tuple[str, ...]:
        self._calls.add("cloudflare.delete_transform_rules")
        return ()

    def upsert_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record_type: str,
        name: str,
        content: str,
        proxied: bool,
        ttl: int = 1,
        comment: str = "",
        confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    ) -> DnsRecord:
        self._calls.add(f"cloudflare.upsert:{name}")
        if name in self.foreign:
            owned_elsewhere = DnsRecord(
                id=f"rec-{name}",
                record_type=record_type,
                name=name,
                content="192.0.2.9",
                proxied=proxied,
                ttl=ttl,
                comment="third-party-managed",
            )
            if confirm_takeover is None or not confirm_takeover(owned_elsewhere, content):
                raise CloudApiError(f"cloudflare record {name} 不属于 easy_x，拒绝覆盖")
        return DnsRecord(
            id=f"rec-{name}",
            record_type=record_type,
            name=name,
            content=content,
            proxied=proxied,
            ttl=ttl,
        )

    def delete_dns_record(self, token: SecretStr, zone_id: str, record_id: str) -> None:
        self._calls.add(f"cloudflare.delete:{record_id}")

    def delete_owned_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record: DnsRecord,
        expected_comment_prefix: str = "easy_x",
    ) -> bool:
        self._calls.add(f"cloudflare.delete_owned:{record.name}")
        return True

    def ensure_transform_rule_header(
        self, token: SecretStr, zone_id: str, hostname: str, header_secret: SecretStr
    ) -> tuple[str, str]:
        self._calls.add("cloudflare.transform_rule")
        return ("rs-1", "rule-1")

    def delete_ruleset_rule(
        self, token: SecretStr, zone_id: str, phase: str, ruleset_id: str, rule_id: str
    ) -> None:
        self._calls.add(f"cloudflare.delete_rule:{ruleset_id}")


class _CloudFront:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.acm_certificates: tuple[AcmCertificateSummary, ...] = ()
        self.distributions: dict[str, CloudFrontDistribution] = {}
        self.credentials: list[tuple[str, str]] = []
        self.acm_arn = "arn:aws:acm:us-east-1:1:certificate/cert-1"
        self.orphan_web_acls: tuple[str, ...] = ()
        self.orphan_web_acl_errors: tuple[str, ...] = ()
        self.orphan_waf_scopes: list[tuple[str, ...] | None] = []
        self.cli_version_error = False

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        self._calls.add("cloudfront.acm")
        return (
            self.acm_arn,
            ((f"_validate.{domain_name}", "_acme.validation.example"),),
        )

    def wait_acm_issued(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        cert_arn: str,
        *,
        timeout_seconds: float = 300.0,
    ) -> None:
        self._calls.add("cloudfront.wait_acm")

    def delete_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> None:
        self._calls.add(f"cloudfront.delete_acm:{cert_arn}")

    def list_distributions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[CloudFrontDistribution, ...]:
        self._calls.add("cloudfront.list")
        self.credentials.append((access_key_id, secret_access_key.reveal()))
        return tuple(self.distributions.values())

    def list_acm_certificates(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[AcmCertificateSummary, ...]:
        self._calls.add("cloudfront.list_acm")
        self.credentials.append((access_key_id, secret_access_key.reveal()))
        return self.acm_certificates

    def ensure_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        alias: str,
        origin_domain: str,
        acm_certificate_arn: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> CloudFrontDistribution:
        self._calls.add("cloudfront.ensure_distribution")
        return CloudFrontDistribution(
            distribution_id="dist-1",
            domain_name="d111.cloudfront.net",
            status="Deployed",
            enabled=True,
            aliases=(alias,),
            origin_domain=origin_domain,
            acm_certificate_arn=acm_certificate_arn,
            etag="etag-1",
            arn="arn:aws:cloudfront::123456789012:distribution/dist-1",
            web_acl_arn="arn:aws:wafv2:us-east-1:123456789012:global/webacl/easy-x-sub/waf-1",
        )

    def wait_distribution_deployed(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None:
        self._calls.add(f"cloudfront.wait_deployed:{distribution_id}")

    def ensure_cli_version(
        self, *, follow_latest: bool = False, on_step: Callable[[str], None] | None = None
    ) -> str:
        if self.cli_version_error:
            raise CloudApiError("模式 3 需要 AWS CLI v2 >= 2.36.12，当前为 aws-cli/1.29.10")
        self._calls.add("cloudfront.ensure_cli_version")
        if on_step is not None:
            on_step("已完成：AWS CLI v2 就绪（aws-cli/2.36.12）")
        return "aws-cli/2.36.12"

    def ensure_free_plan_subscription(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        distribution_arn: str,
        web_acl_arn: str,
    ) -> None:
        assert distribution_arn and web_acl_arn
        self._calls.add(f"cloudfront.free_plan:{distribution_arn}")

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None:
        self._calls.add(f"cloudfront.delete:{distribution_id}")

    def delete_orphan_web_acls(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        scope: Sequence[str] | None = None,
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        self._calls.add("cloudfront.delete_orphan_web_acls")
        self.orphan_waf_scopes.append(None if scope is None else tuple(scope))
        return self.orphan_web_acls, self.orphan_web_acl_errors


class _Certbot:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.domains: dict[str, tuple[str, ...]] = {}
        self.lineages: dict[str, CertbotCertInfo] = {}

    def issue_or_renew_dns_cf(
        self,
        lineage: str,
        domains: Sequence[str],
        *,
        cf_token: SecretStr,
        staging: bool = False,
    ) -> CertbotCertInfo:
        self._calls.add(f"certbot.issue:{lineage}")
        self.domains[lineage] = tuple(domains)
        return self.lineages.setdefault(
            lineage,
            CertbotCertInfo(
                lineage=lineage,
                cert_path=Path("/fake/fullchain.pem"),
                privkey_path=Path("/fake/privkey.pem"),
                fullchain_path=Path("/fake/fullchain.pem"),
                domains=tuple(domains),
                not_after_utc=datetime(2027, 1, 1, tzinfo=timezone.utc),
                sha256_fingerprint="ab" * 32,
            ),
        )

    def delete_lineage(self, lineage: str) -> None:
        self._calls.add(f"certbot.delete:{lineage}")
        self.lineages.pop(lineage, None)

    def read_cert_info(self, lineage: str) -> CertbotCertInfo | None:
        self._calls.add(f"certbot.read:{lineage}")
        return self.lineages.get(lineage)

    def verify_tls_handshake_fingerprint(
        self,
        host: str,
        port: int,
        *,
        expected_sha256: str,
        resolve_ip: str | None = None,
        timeout: float = 15.0,
    ) -> str:
        self._calls.add(f"certbot.fingerprint:{host}")
        return expected_sha256


class _Http:
    """HttpClient double serving the local acceptance probes the workflows issue."""

    # 与 renderers/caddy.py 渲染出的订阅路由同形：Token → 用户名的小写映射块。
    _SUB_MAP_HEADER = "map {query.token} {easy_x_sub_user} {"

    def __init__(self, paths: PathLayout) -> None:
        self._paths = paths
        self._index = paths.camouflage_dir / "index.html"
        self.public_probe_status = 403
        # 未部署订阅时 /subscribe 与未知路径一样 404，验收探针会据此断言端点已关闭。
        self.subscribe_closed = False

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
        resolve_ip: str | None = None,
        ca_file: Path | None = None,
    ) -> HttpResponse:
        if "subscribe?token=" in url:
            if self.subscribe_closed:
                return HttpResponse(status=404, headers={}, body=b"")
            bundle = self._published_bundle(url)
            if bundle is not None:
                return HttpResponse(
                    status=200,
                    headers={"Content-Type": "application/octet-stream"},
                    body=bundle,
                    final_url=url,
                )
            status = 403 if resolve_ip is not None else self.public_probe_status
            return HttpResponse(status=status, headers={"X-Robots-Tag": "noindex"}, body=b"")
        if "__easy_x_404_check__" in url:
            return HttpResponse(status=404, headers={}, body=b"")
        payload = self._index.read_bytes() if self._index.exists() else b""
        return HttpResponse(status=200, headers={}, body=payload)

    def _published_bundle(self, url: str) -> bytes | None:
        """The per-user bundle the published Caddy `map` routes this query token to."""
        token = parse_qs(urlparse(url).query).get("token", [""])[0]
        username = self._token_usernames().get(token)
        if username is None:
            return None
        bundle = self._paths.user_subscriptions_dir / username / "base64.txt"
        return bundle.read_bytes() if bundle.is_file() else None

    def _token_usernames(self) -> dict[str, str]:
        """``map {query.token} {easy_x_sub_user}`` of the Caddyfile Caddy is serving."""
        caddyfile = self._paths.caddy_config
        if not caddyfile.exists():
            return {}
        lines = caddyfile.read_text(encoding="utf-8").splitlines()
        opened = next(
            (index for index, line in enumerate(lines) if self._SUB_MAP_HEADER in line), None
        )
        if opened is None:
            return {}
        entries: dict[str, str] = {}
        for line in lines[opened + 1 :]:
            fields = line.split()
            if fields == ["}"]:
                break
            if len(fields) == 2 and fields[0] != "default":
                entries[fields[0]] = fields[1]
        return entries


class _Host:
    """One isolated CLI invocation target: tmp paths plus fake ports and managers."""

    def __init__(self, root: Path, *, templates_dir: Path = _TEMPLATES) -> None:
        self.root = root
        self.paths = PathLayout.for_root(root)
        self.calls = _Calls()
        self.fs = _Store(self.calls)
        self.runner = _Runner(self.calls)
        self.systemd = _Systemd(self.calls)
        self.firewall = _Firewall(self.calls)
        self.skyline = _Skyline(self.calls)
        self.host_init = _HostInit(
            self.calls,
            root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf",
            root / "etc" / "ssh" / "sshd_config",
            self.runner,
        )
        self.cores = _Cores(self.calls)
        self.mangle = _Mangle(self.calls)
        self.probe_log = _ProbeLog(self.calls)
        self.cloudflare = _Cloudflare(self.calls)
        self.cloudfront = _CloudFront(self.calls)
        self.certbot = _Certbot(self.calls)
        # 已安装的主机总有证书 lineage：验收会校验指纹，缺失即视为故障。
        for lineage in (CERTBOT_LINEAGE_DIRECT, CERTBOT_LINEAGE_CDN):
            self.certbot.lineages[lineage] = CertbotCertInfo(
                lineage=lineage,
                cert_path=Path(f"/fake/{lineage}/fullchain.pem"),
                privkey_path=Path(f"/fake/{lineage}/privkey.pem"),
                fullchain_path=Path(f"/fake/{lineage}/fullchain.pem"),
                domains=(),
                not_after_utc=datetime(2027, 1, 1, tzinfo=timezone.utc),
                sha256_fingerprint="ab" * 32,
            )
        self.http = _Http(self.paths)
        self.state_store = StateStore(self.fs, self.paths)
        base = ServiceContainer.from_ports(
            paths=self.paths,
            templates_dir=templates_dir,
            fs=self.fs,
            runner=self.runner,
            http=self.http,
            lock=FlockLockProvider(),
            clock=SystemClock(),
            cloudflare=self.cloudflare,
            cloudfront=self.cloudfront,
            certbot=self.certbot,
            host_root=root,
        )
        self.container = replace(
            base,
            systemd=self.systemd,  # type: ignore[arg-type]
            firewall=self.firewall,  # type: ignore[arg-type]
            host_init=self.host_init,  # type: ignore[arg-type]
            skyline=self.skyline,  # type: ignore[arg-type]
            mangle=self.mangle,  # type: ignore[arg-type]
            probe_log=self.probe_log,  # type: ignore[arg-type]
            core_installer=self.cores,  # type: ignore[arg-type]
        )


def _run(
    argv: Sequence[str],
    *,
    host: _Host | None = None,
    is_root: bool = True,
    tty: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str]:
    out = StringIO()
    err = StringIO()
    code = main(
        list(argv),
        container=None if host is None else host.container,
        is_root=lambda: is_root,
        io=_FakeIO(tty=tty, env=env),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def _mihomo_template() -> str:
    return (_TEMPLATES / "mihomo.yaml").read_text(encoding="utf-8")


def _seed_camouflage(host: _Host) -> None:
    """Materialise the camouflage leaf an already-installed node serves locally."""
    host.paths.camouflage_dir.mkdir(parents=True, exist_ok=True)
    (host.paths.camouflage_dir / "index.html").write_bytes(b"<html>installed</html>\n")


def _subscription_config() -> SubscriptionConfig:
    return SubscriptionConfig(
        allowed_tokens={"alice": SecretStr(_ALICE_TOKEN), "owner": SecretStr(_OWNER_TOKEN)},
        nodes=(
            VlessXhttpNode(
                name="extra",
                host="extra.example.com",
                uuid=_VLESS_UUID,
                sni="extra.example.com",
                path="/xhttp",
            ),
        ),
    )


def _user_vless_uuids() -> dict[str, str]:
    """每用户 UUID 表：键集与 `_subscription_config()` 的 allowedTokens 逐字一致。"""
    return {"alice": _UUID_ALICE, "owner": _UUID_OWNER}


def _cloudfront_state() -> State:
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        tcp_acceleration="bbr",
        vps_public_ipv4="203.0.113.10",
        cf_zone="example.com",
        cloudflare_zone_id="zone-1",
        sub_download_name="main",
        owner_token=SecretStr(_OWNER_TOKEN),
        subscription_config=_subscription_config(),
        mihomo_template_snapshot=_mihomo_template(),
        scheduled_reboot_enabled=False,
        cf_node_domain="node.example.com",
        cf_node_prefix="edge",
        vless_uuid=_VLESS_UUID,
        user_vless_uuids=_user_vless_uuids(),
        vless_path="/edge",
        direct_domain="direct.example.com",
        direct_node_name="direct-edge",
        reality_private_key=SecretStr(_REALITY_PRIVATE_KEY),
        reality_public_key=_REALITY_PUBLIC_KEY,
        reality_short_id="ab12cd34",
        subscription_domain="sub.example.com",
        cf_origin_domain="origin.example.com",
        aws_cloudfront_distribution_id="dist-1",
        aws_cloudfront_domain="d111.cloudfront.net",
        aws_acm_certificate_arn="arn:aws:acm:us-east-1:1:certificate/cert-1",
        cdn_traffic_protection_gb=985,
        origin_header_secret=SecretStr(_ORIGIN_SECRET),
    )


def _reality_cloudflare_state() -> State:
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFLARE,
        tcp_acceleration="bbr",
        vps_public_ipv4="203.0.113.10",
        cf_zone="example.com",
        cloudflare_zone_id="zone-1",
        sub_download_name="main",
        owner_token=SecretStr(_OWNER_TOKEN),
        subscription_config=_subscription_config(),
        mihomo_template_snapshot=_mihomo_template(),
        scheduled_reboot_enabled=False,
        cf_node_domain="node.example.com",
        cf_node_prefix="edge",
        vless_uuid=_VLESS_UUID,
        user_vless_uuids=_user_vless_uuids(),
        vless_path="/edge",
        direct_domain="direct.example.com",
        direct_node_name="direct-edge",
        reality_private_key=SecretStr(_REALITY_PRIVATE_KEY),
        reality_public_key=_REALITY_PUBLIC_KEY,
        reality_short_id="ab12cd34",
        origin_header_secret=SecretStr(_ORIGIN_SECRET),
        cloudflare_transform_ruleset_id="rs-1",
        cloudflare_transform_rule_id="rule-1",
    )


def _state_for_protocol(protocol: ProtocolId) -> State:
    """按拓扑给出最小的合法 state：调用方只需要 `load_state()` 通过。"""
    spec = get_topology(protocol)
    payload: dict[str, object] = {
        "schema_version": STATE_SCHEMA_VERSION,
        "protocol": protocol.value,
        "tcp_acceleration": "bbr",
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cloudflare_zone_id": "zone-1",
        "sub_download_name": "main",
        "owner_token": _OWNER_TOKEN,
        "subscription_config": _subscription_config().to_json_dict(),
        "mihomo_template_snapshot": _mihomo_template(),
        "scheduled_reboot_enabled": False,
        "deploy_subscription": True,
        "vless_uuid": _VLESS_UUID,
        "user_vless_uuids": _user_vless_uuids(),
        "vless_path": "/edge",
    }
    if spec.cdn_provider != "none":
        payload["cf_node_domain"] = "node.example.com"
        payload["cf_node_prefix"] = "edge"
    if spec.cdn_provider in {"cloudfront", "none"}:
        payload["subscription_domain"] = "sub.example.com"
    if spec.direct_reality:
        payload["direct_domain"] = "direct.example.com"
        payload["direct_node_name"] = "direct-edge"
        payload["reality_private_key"] = _REALITY_PRIVATE_KEY
        payload["reality_public_key"] = _REALITY_PUBLIC_KEY
        payload["reality_short_id"] = "ab12cd34"
    if spec.cdn_provider == "cloudfront":
        payload["cf_origin_domain"] = "origin.example.com"
        payload["aws_cloudfront_distribution_id"] = "dist-1"
        payload["aws_cloudfront_domain"] = "d111.cloudfront.net"
        payload["aws_acm_certificate_arn"] = "arn:aws:acm:us-east-1:1:certificate/cert-1"
        payload["cdn_traffic_protection_gb"] = 985
    if spec.edge_guard == "origin_secret":
        payload["origin_header_secret"] = _ORIGIN_SECRET
    if spec.cf_rule_kind == "transform_rule_header":
        payload["cloudflare_transform_ruleset_id"] = "rs-1"
        payload["cloudflare_transform_rule_id"] = "rule-1"
    return State.from_json_dict(payload)


def _progress(steps: tuple[str, ...]) -> InstallProgress:
    return InstallProgress(
        schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        stage="local",
        completed_local_steps=steps,
        retained_cloud_inventory=(),
    )


def _probe_log_text() -> str:
    def line(source: str) -> str:
        return (
            f"Jan  1 00:00:00 node kernel: {PROBE_LOG_PREFIX}IN=eth0 OUT= SRC={source} "
            f"DST=203.0.113.10 LEN=60 DPT={PORT_PUBLIC_HTTPS}"
        )

    sources = ("1.1.1.1", "1.1.1.1", "8.8.8.8", "8.8.8.8", "8.8.8.8", "9.9.9.9")
    return "\n".join(line(source) for source in sources) + "\n"


def _init_host(host: _Host, *, mode: str = "bbr", ssh_port: int | None = None) -> None:
    """Run the interactive `init` flow with scripted answers."""
    answers = [{"skyline": "1", "bbr": "2", "default": "3"}[mode]]
    answers += ["3", str(ssh_port)] if ssh_port is not None else ["2"]
    out = StringIO()
    err = StringIO()
    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=True, lines=answers),
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue() or out.getvalue()


def _subscription_document(node_name: str) -> str:
    return json.dumps(
        {
            "allowedTokens": {"alice": _ALICE_TOKEN},
            "nodes": [
                {
                    "type": "vless",
                    "name": node_name,
                    "host": "extra.example.com",
                    "port": 443,
                    "security": "reality",
                    "network": "tcp",
                    "uuid": _VLESS_UUID,
                    "sni": "www.example.org",
                    "pbk": _REALITY_PUBLIC_KEY,
                    "sid": "ab12cd34",
                }
            ],
        }
    )


def _subprocess_completed(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(_REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
    )


def _checkpoint(host: _Host) -> tuple[bool, bool]:
    document = json.loads(host.paths.traffic_state_file.read_text(encoding="utf-8"))
    return bool(document["blocked"]), bool(document["enforced"])


def _xray_tags(host: _Host) -> list[str]:
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    return [str(inbound["tag"]) for inbound in config["inbounds"]]


def _run_capturing_prompts(
    argv: Sequence[str],
    *,
    host: _Host,
    tty: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[int, list[str]]:
    io = _FakeIO(tty=tty, env=env)
    out = StringIO()
    err = StringIO()
    code = main(
        list(argv),
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    return code, io.written
