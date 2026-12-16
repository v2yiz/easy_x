"""Skyline Speeder and Zabbly 6.12+ LTS kernel management, driven only through ports."""

import gzip
import hashlib
import io
import json
import re
import tarfile
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from easy_x.adapters._common import (
    TCP_TUNING_SETTINGS,
    download_bytes,
    is_systemd_active,
    run_checked,
    safe_archive_path,
)
from easy_x.adapters.zabbly import (
    install_zabbly_kernel,
    minimum_kernel,
    parse_version,
)
from easy_x.domain.constants import (
    SKYLINE_CONGESTION_CONTROL,
    SKYLINE_LATEST_RELEASE_URL,
    SKYLINE_MINIMUM_GLIBC,
    SKYLINE_RELEASE_BASE,
    ZABBLY_SUPPORTED_CODENAMES,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult, CommandRunner, FileStore, HttpClient

DAEMON_UNIT = "skyline-speederd.service"
ENABLE_UNIT = "skyline-speeder-enable.service"

_SYSCTL_FILE = Path("etc") / "sysctl.d" / "99-easy_x.conf"
_LEGACY_SYSCTL_CONF = Path("etc") / "sysctl.conf"
_LEGACY_BBR_WARNING = (
    "警告：/etc/sysctl.conf 仍将 net.ipv4.tcp_congestion_control 设为 bbr，"
    "任何 sysctl --system 都会覆盖 skyline_cc，建议注释该行"
)
_SECURE_BOOT_VARIABLE = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
_RELEASE_MARKER = ".easy-x-release"
_INSTALLED_MARKER = ".easy-x-installed"
_PREBUILT_SUFFIX = "x86_64"
_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_REVERSIBLE_QDISC_KINDS = frozenset({"fq", "fq_codel", "pfifo_fast", "mq"})
_PROBE_KINDS = frozenset({"ingress", "clsact"})
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}\Z")
_IPV6_BASELINE: tuple[str, ...] = (
    "net.ipv6.conf.all.disable_ipv6 = 1",
    "net.ipv6.conf.default.disable_ipv6 = 1",
    "net.ipv6.conf.lo.disable_ipv6 = 1",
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


def _release_asset_url(tag: str, suffix: str) -> str:
    """The release asset published for one tag and one build flavour."""
    return f"{SKYLINE_RELEASE_BASE}/{tag}/skyline-speeder-{tag}-{suffix}.tar.gz"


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
        target = self._host_root / _SYSCTL_FILE
        content = "\n".join(TCP_TUNING_SETTINGS) + "\n"
        self._fs.write_atomic(target, content.encode("utf-8"), mode=0o644)
        # 只加载 easy_x 自己的 sysctl 文件，避免 sysctl --system 重放 /etc/sysctl.conf
        # 里残留的 tcp_congestion_control=bbr 把运行中的 skyline_cc 覆盖掉。
        self._run(["sysctl", "-p", str(target)])

    def ensure_physical_fq(self) -> None:
        """Replace the default interface root qdisc with fq, rolling back on failure."""
        interface = self._default_interface()
        if interface is None:
            raise ConfigError("无法确定默认出口网卡，拒绝配置物理 fq 队列")
        entries = self._qdisc_entries(interface)
        kinds = {_qdisc_kind(entry) for entry in entries if _qdisc_kind(entry) not in _PROBE_KINDS}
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
        kind = "pfifo_fast"
        for entry in entries:
            entry_kind = _qdisc_kind(entry)
            if entry.get("root") is True and entry_kind in _REVERSIBLE_QDISC_KINDS:
                kind = entry_kind
                break
        result = self._runner.run(["tc", "qdisc", "replace", "dev", interface, "root", kind])
        if result.returncode != 0:
            raise ExternalCommandError(f"回滚 {interface} 的根队列失败：{result.stderr.strip()}")
        raise ExternalCommandError(f"{interface} 的根队列未能切换为 fq")

    def ensure_applied(self, arch: str, *, on_step: Callable[[str], None] | None = None) -> str:
        """Re-attach tuning on an installed host; fall back to an idempotent reinstall."""
        notify = (lambda _message: None) if on_step is None else on_step
        marker = self._paths.skyline_source_dir / _INSTALLED_MARKER
        if not (self._fs.exists(marker) and self.running_kernel_supported()):
            return self.install_and_enable(arch=arch, on_step=on_step)
        notify("开始：复核已安装的 Skyline Speeder")
        self.check_skyline_requirements()
        self.apply_tcp_tuning()
        if self._legacy_bbr_conflict():
            notify(_LEGACY_BBR_WARNING)
        if not self.physical_fq_active():
            self.ensure_physical_fq()
        started = all(
            self._runner.run(["systemctl", "enable", "--now", unit]).returncode == 0
            for unit in (DAEMON_UNIT, ENABLE_UNIT)
        )
        reasons = () if not started else self._runtime_unhealthy_reasons()
        if not started or reasons:
            detail = "单元启动失败" if not started else "；".join(reasons)
            notify(f"Skyline Speeder 未通过运行态复核（{detail}），改为重装")
            return self.install_and_enable(arch=arch, on_step=on_step)
        self._fs.remove(self._paths.kernel_reboot_marker)
        notify("已完成：复核已安装的 Skyline Speeder")
        return "active"

    def physical_fq_active(self) -> bool:
        """Whether every physical egress queue of the default interface is fq."""
        interface = self._default_interface()
        return interface is not None and self._fq_active(interface)

    def install_and_enable(self, arch: str, *, on_step: Callable[[str], None] | None = None) -> str:
        """Install Skyline Speeder, or prepare the kernel upgrade and defer to a reboot."""
        notify = (lambda _message: None) if on_step is None else on_step
        if not self.running_kernel_supported():
            notify("开始：安装 Zabbly 6.12+ LTS 内核")
            self.ensure_zabbly_kernel()
            notify("已完成：安装 Zabbly 6.12+ LTS 内核")
            notify("开始：停止已存在的 Skyline Speeder 服务")
            self.stop_services()
            notify("已完成：停止已存在的 Skyline Speeder 服务")
            self.apply_tcp_tuning()
            self._fs.write_atomic(self._paths.kernel_reboot_marker, b"pending\n", mode=0o644)
            return "pending_reboot"
        notify("开始：检查 Skyline Speeder 安装要求")
        self.check_skyline_requirements()
        notify("已完成：检查 Skyline Speeder 安装要求")
        notify("开始：停止已存在的 Skyline Speeder 服务")
        self.stop_services()
        notify("已完成：停止已存在的 Skyline Speeder 服务")
        notify("开始：应用 Skyline TCP 调优与 fq qdisc")
        self.apply_tcp_tuning()
        if self._legacy_bbr_conflict():
            notify(_LEGACY_BBR_WARNING)
        self.ensure_physical_fq()
        notify("已完成：应用 Skyline TCP 调优与 fq qdisc")
        notify("开始：准备 Skyline Speeder release（下载、校验、解包）")
        # 与 Xray 一致：始终跟上游 latest，/releases/latest 会重定向到版本标签。
        latest = self._http.request("GET", SKYLINE_LATEST_RELEASE_URL, timeout=30.0)
        tag = latest.final_url.rstrip("/").rsplit("/", 1)[-1]
        if latest.status != 200 or _TAG_RE.fullmatch(tag) is None:
            raise ExternalCommandError(
                f"无法解析 Skyline Speeder 最新 release 版本（HTTP {latest.status}）"
            )
        source = self._paths.skyline_source_dir
        marker = source / _RELEASE_MARKER
        if not (self._fs.exists(marker) and self._fs.read_text(marker).strip() == tag):
            body = self._download_verified(_release_asset_url(tag, "source"))
            self._extract(body, source)
            del body
            run_checked(
                self._runner, ["bash", str(source / "install.sh"), "--check"], timeout=300.0
            )
            self._fs.write_atomic(marker, f"{tag}\n".encode(), mode=0o644)
        script = str(source / "install.sh")
        libc_probe = self._runner.run(["getconf", "GNU_LIBC_VERSION"])
        glibc = parse_version(libc_probe.stdout) if libc_probe.returncode == 0 else None
        if arch == "amd64" and glibc is not None and glibc >= SKYLINE_MINIMUM_GLIBC:
            # 上游 install.sh 自己抓 /releases/latest；把已校验的包交给它，
            # 装上的才是本次解析到的那份字节。
            asset_url = _release_asset_url(tag, _PREBUILT_SUFFIX)
            prebuilt = self._download_verified(asset_url)
            artifact = source / asset_url.rsplit("/", 1)[-1]
            self._fs.write_atomic(artifact, prebuilt, mode=0o644)
            self._fs.write_atomic(
                Path(f"{artifact}.sha256"),
                f"{hashlib.sha256(prebuilt).hexdigest()}  {artifact.name}\n".encode(),
                mode=0o644,
            )
            # v0.6.0 起每个 release 都签名，install.sh 解包前会校验：签名缺失时由它报错。
            signature = self._http.request("GET", f"{asset_url}.sig", timeout=60.0)
            if signature.status == 200:
                self._fs.write_atomic(Path(f"{artifact}.sig"), signature.body, mode=0o644)
            # 解开同一份字节留档到独立子目录：与交给 install.sh 的包一致，且不覆盖源码树。
            self._extract(prebuilt, source / "prebuilt")
            del prebuilt
            notify("已完成：准备 Skyline Speeder release（下载、校验、解包）")
            notify("开始：执行 Skyline install.sh（预编译安装）")
            run_checked(
                self._runner,
                ["bash", script, "--prebuilt", "--no-enable"],
                timeout=900.0,
                env={"SKYLINE_ARTIFACT_URL": str(artifact)},
            )
            notify("已完成：执行 Skyline install.sh（预编译安装）")
        else:
            notify("已完成：准备 Skyline Speeder release（下载、校验、解包）")
            notify("开始：执行 Skyline install.sh（源码编译安装）")
            run_checked(
                self._runner,
                ["bash", script, "--source", "--no-enable"],
                timeout=7200.0,
                env={"CARGO_BUILD_JOBS": "2"},
            )
            notify("已完成：执行 Skyline install.sh（源码编译安装）")
        # 上游版本行、sysctl 向量值都可能用制表符/多空格分隔：归一化后再比。
        version_line = " ".join(self._run(["skyline-speederd", "--version"]).stdout.split())
        expected_version = f"skyline-speederd {tag.removeprefix('v')}"
        if version_line != expected_version:
            raise ExternalCommandError(
                "skyline-speederd 版本与刚安装的 release 不一致："
                f"期望 {expected_version!r}，实际 {version_line!r}"
            )
        marker = self._paths.skyline_source_dir / _INSTALLED_MARKER
        self._fs.write_atomic(marker, f"{tag}\n".encode(), mode=0o644)
        notify("开始：启用并验收 Skyline 单元")
        self._run(["systemctl", "enable", "--now", DAEMON_UNIT])
        self._run(["systemctl", "enable", "--now", ENABLE_UNIT])
        reasons = self._runtime_unhealthy_reasons()
        if reasons:
            self.stop_services()
            # 回滚只撤销本次 TCP 调优：/etc/sysctl.d/99-easy_x.conf 同时承载 init 写入的
            # IPv6 禁用基线，整文件删除会在运行态与重启后重新打开 IPv6。
            self._fs.write_atomic(
                self._host_root / _SYSCTL_FILE,
                ("\n".join(_IPV6_BASELINE) + "\n").encode("utf-8"),
                mode=0o644,
            )
            self._run(["sysctl", "--system"])
            raise ExternalCommandError(
                f"Skyline Speeder 运行态验收未通过（{'；'.join(reasons)}），已停用并恢复 sysctl"
            )
        self._fs.remove(self._paths.kernel_reboot_marker)
        notify("已完成：启用并验收 Skyline 单元")
        return "active"

    def status(self) -> str:
        """One of active, pending_reboot, pending_activation or degraded."""
        if self._fs.exists(self._paths.kernel_reboot_marker):
            return "pending_reboot"
        if not self._fs.exists(self._paths.skyline_source_dir / _INSTALLED_MARKER):
            return "pending_activation"
        return "active" if not self._runtime_unhealthy_reasons() else "degraded"

    def stop_services(self) -> None:
        """Stop and disable both Skyline units, tolerating units that do not exist.

        上游的 ``skyline-speeder-enable.service`` 在 ExecStop 里摘 struct_ops，停用实测要
        60 秒量级（systemd 日志里 Stopping → Deactivated 就是 60 秒）：这里把等待上限放宽到
        300 秒，并忽略单元不存在或已停用时的非零退出码。
        """
        for unit in (ENABLE_UNIT, DAEMON_UNIT):
            self._runner.run(["systemctl", "disable", "--now", unit], timeout=300.0)

    def _runtime_unhealthy_reasons(self) -> tuple[str, ...]:
        reasons: list[str] = []
        for unit in (DAEMON_UNIT, ENABLE_UNIT):
            if not is_systemd_active(self._runner, unit):
                reasons.append(f"{unit} 未运行")
        cc = self._sysctl("net.ipv4.tcp_congestion_control")
        if cc != SKYLINE_CONGESTION_CONTROL:
            reasons.append(f"cc={cc or '未知'}（期望 {SKYLINE_CONGESTION_CONTROL}）")
        qdisc = self._sysctl("net.core.default_qdisc")
        if qdisc != "fq":
            reasons.append(f"default_qdisc={qdisc or '未知'}（期望 fq）")
        if not self.physical_fq_active():
            reasons.append("默认网卡根队列非 fq")
        return tuple(reasons)

    def _legacy_bbr_conflict(self) -> bool:
        """Whether /etc/sysctl.conf still pins bbr: every ``sysctl --system`` replays it."""
        conf = self._host_root / _LEGACY_SYSCTL_CONF
        if not self._fs.exists(conf):
            return False
        for line in self._fs.read_text(conf).splitlines():
            name, _, value = line.partition("=")
            if name.strip() == "net.ipv4.tcp_congestion_control" and value.strip() == "bbr":
                return True
        return False

    def _sysctl(self, name: str) -> str | None:
        result = self._runner.run(["sysctl", "-n", name])
        return " ".join(result.stdout.split()) if result.returncode == 0 else None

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

    def _extract(self, archive: bytes, target: Path) -> None:
        """Unpack a pinned archive, stripping a shared top-level directory only."""
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
                listed = bundle.getmembers()
                for member in listed:
                    safe_archive_path(member.name)
                    if member.issym() or member.islnk():
                        raise ExternalCommandError(
                            f"Skyline Speeder 归档包含链接成员：{member.name}"
                        )
                    if not (member.isfile() or member.isdir()):
                        raise ExternalCommandError(
                            f"Skyline Speeder 归档包含非普通文件成员：{member.name}"
                        )
                members = [member for member in listed if member.isfile()]
                paths = [safe_archive_path(member.name) for member in members]
                prefixes = {path.parts[0] for path in paths}
                strip = len(prefixes) == 1 and all(len(path.parts) > 1 for path in paths)
                if self._fs.exists(target):
                    # 旧版本残留文件不能带进新解包目录：先整体清掉再写入本次成员。
                    self._fs.remove_tree(target)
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
        except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
            # 截断的 gzip 流抛 EOFError / zlib.error / gzip.BadGzipFile（都不是 TarError 子类），
            # 一律归为损坏归档；不收宽泛的 OSError，免得文件系统错误被当成归档损坏。
            raise ExternalCommandError(f"Skyline Speeder 归档无法解压：{exc}") from exc

    def _download(self, url: str, *, timeout: float) -> bytes:
        return download_bytes(self._http, url, timeout=timeout)

    def _download_verified(self, url: str) -> bytes:
        """Fetch one release asset and prove it against the digest published beside it."""
        text = self._download(f"{url}.sha256", timeout=60.0).decode("utf-8", "replace")
        digests = set(_SHA256_RE.findall(text.lower()))
        if len(digests) != 1:
            raise ExternalCommandError(f"发布摘要不含唯一的 sha256：{url}.sha256")
        body = self._download(url, timeout=180.0)
        if hashlib.sha256(body).hexdigest() != digests.pop():
            raise ExternalCommandError(f"Skyline Speeder 下载包与发布摘要不一致：{url}")
        return body

    def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        return run_checked(self._runner, argv, timeout=timeout, env=env)
