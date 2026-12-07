"""Zabbly 6.12+ LTS kernel: pinned key, apt source, package install and boot proof."""

from pathlib import Path

from easy_x.adapters._common import download_bytes, run_checked
from easy_x.domain.constants import (
    SKYLINE_MINIMUM_KERNEL_VERSION,
    ZABBLY_KEY_FINGERPRINT,
    ZABBLY_KEY_URL,
    ZABBLY_REPOSITORY_URL,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.ports.system import CommandRunner, FileStore, HttpClient

_PRIVATE_RECORD_TYPES = frozenset({"sec", "crt", "grp"})
_SUBKEY_RECORD_TYPES = frozenset({"sub", "ssb", "uid", "uat"})
_SOURCES_PATH = Path("etc") / "apt" / "sources.list.d" / "zabbly-kernel.sources"
_KEYRING_PATH = Path("etc") / "apt" / "keyrings" / "zabbly.asc"
_BOOT_DEPENDENCIES = ("usr/sbin/update-grub",)
# 与 host_init / aws_cli 保持同一套非交互 apt 参数：新机刚启动时后台 unattended-upgrades
# 会持有 dpkg 锁，conffile 问答和 needrestart 在非交互会话里也会把 apt 卡成失败。
_APT_OPTIONS = (
    "-o",
    "DPkg::Lock::Timeout=300",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)
_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}


def parse_version(text: str) -> tuple[int, int] | None:
    """The leading ``major.minor`` of a kernel or glibc version string."""
    head = text.strip().removeprefix("glibc").strip()
    major, _, rest = head.partition(".")
    minor = rest.split(".")[0].split("-")[0]
    if not major.isdigit() or not minor.isdigit():
        return None
    return (int(major), int(minor))


def minimum_kernel() -> tuple[int, int]:
    """The lowest kernel version Skyline can load against."""
    parsed = parse_version(SKYLINE_MINIMUM_KERNEL_VERSION)
    if parsed is None:
        raise ConfigError(f"无法解析最低内核版本：{SKYLINE_MINIMUM_KERNEL_VERSION}")
    return parsed


def install_zabbly_kernel(
    runner: CommandRunner,
    http: HttpClient,
    fs: FileStore,
    *,
    var_lib_dir: Path,
    host_root: Path,
    codename: str,
) -> None:
    """Install the Zabbly kernel from the pinned key, rolling the repository back on failure."""
    key = download_bytes(http, ZABBLY_KEY_URL, timeout=60.0)
    key_file = var_lib_dir / "zabbly-key.asc"
    keyring_file = host_root / _KEYRING_PATH
    sources_file = host_root / _SOURCES_PATH
    fs.write_atomic(key_file, key, mode=0o644)
    kernel_installed = False
    try:
        shown = run_checked(
            runner, ["gpg", "--batch", "--show-keys", "--with-colons", str(key_file)]
        )
        fingerprints: set[str] = set()
        in_public_block = False
        for line in shown.stdout.splitlines():
            fields = line.split(":")
            record = fields[0]
            if record in _PRIVATE_RECORD_TYPES:
                fingerprints = set()
                break
            if record == "pub":
                in_public_block = True
                continue
            if record in _SUBKEY_RECORD_TYPES:
                in_public_block = False
                continue
            if record == "fpr" and in_public_block and len(fields) > 9 and fields[9]:
                fingerprints.add(fields[9])
                in_public_block = False
        if fingerprints != {ZABBLY_KEY_FINGERPRINT}:
            raise ExternalCommandError("Zabbly 公钥指纹与固定值不一致")
        fs.write_atomic(keyring_file, key, mode=0o644)
        sources = (
            "Types: deb\n"
            f"URIs: {ZABBLY_REPOSITORY_URL}\n"
            f"Suites: {codename}\n"
            "Components: main\n"
            "Signed-By: /etc/apt/keyrings/zabbly.asc\n"
        )
        fs.write_atomic(sources_file, sources.encode("utf-8"), mode=0o644)
        run_checked(
            runner, ["apt-get", *_APT_OPTIONS, "update"], env=_APT_ENV, timeout=120.0
        )
        run_checked(
            runner,
            [
                "apt-get",
                *_APT_OPTIONS,
                "install",
                "-y",
                "--no-install-recommends",
                "linux-zabbly",
            ],
            env=_APT_ENV,
            timeout=1800.0,
        )
        kernel_installed = True
        boot = host_root / "boot"
        verified = False
        for image in sorted(boot.glob("vmlinuz-*zabbly*")):
            suffix = image.name.split("vmlinuz-", 1)[-1]
            found = parse_version(suffix)
            if found is None or found < minimum_kernel():
                continue
            candidates = (f"initrd.img-{suffix}", f"initramfs-{suffix}")
            if any(fs.exists(boot / name) for name in candidates):
                verified = True
                break
        if not verified:
            raise ExternalCommandError("未找到 >= 6.12 的 Zabbly 内核镜像与对应 initrd")
    except BaseException:
        fs.remove(sources_file)
        fs.remove(keyring_file)
        if kernel_installed:
            # 验收失败时取回本次装上的内核包，不留下无法解释的半升级状态。
            runner.run(
                ["apt-get", *_APT_OPTIONS, "remove", "-y", "linux-zabbly"], env=_APT_ENV
            )
        runner.run(["apt-get", *_APT_OPTIONS, "update"], env=_APT_ENV, timeout=120.0)
        raise
    finally:
        fs.remove(key_file)
    if all(fs.exists(host_root / entry) for entry in _BOOT_DEPENDENCIES):
        run_checked(runner, ["update-grub"])
