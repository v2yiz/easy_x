"""Tests split from test_skyline.py."""

import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    ZABBLY_KEY_FINGERPRINT,
    ZABBLY_KEY_URL,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult
from tests.skyline.support import (
    _GPG_KEY,
    _ZABBLY_PUBLIC_KEY_BUNDLE,
    _archives,
    _artifact_archive,
    _healthy_host,
    _manager,
    _skyline,
    _source_archive,
    _table,
    _zabbly_key_responder,
)

# Zabbly 内核的 apt 调用带一整套非交互选项：断言必须按完整 argv 写。
_APT_OPTIONS = (
    "-o",
    "DPkg::Lock::Timeout=300",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
)
_APT_INSTALL = (
    "apt-get",
    *_APT_OPTIONS,
    "install",
    "-y",
    "--no-install-recommends",
    "linux-zabbly",
)
_APT_UPDATE = ("apt-get", *_APT_OPTIONS, "update")
_APT_REMOVE = ("apt-get", *_APT_OPTIONS, "remove", "-y", "linux-zabbly")


def test_amd64_with_new_glibc_installs_the_prebuilt_package(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    assert skyline.install_and_enable("amd64") == "active"
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    # 上游 install.sh 默认装 /releases/latest：必须把已校验的包指定给它并附上摘要。
    prebuilt_call = runner.issued("bash", script, "--prebuilt", "--no-enable")[0]
    env = runner.envs[runner.calls.index(prebuilt_call)]
    assert env is not None
    artifact = Path(env["SKYLINE_ARTIFACT_URL"])
    assert artifact.read_bytes() == _artifact_archive()
    assert (
        Path(f"{artifact}.sha256").read_text(encoding="utf-8").split()[0]
        == hashlib.sha256(_artifact_archive()).hexdigest()
    )
    assert Path(f"{artifact}.sig").read_bytes() == b"signature\n"
    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") in runner.calls
    assert runner.issued("systemctl", "enable", "--now", "skyline-speederd.service")
    sysctl_file = tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf"
    content = sysctl_file.read_text(encoding="utf-8")
    assert "net.core.default_qdisc = fq" in content
    assert "ip_local_port_range" not in content
    assert "bbr" not in content
    assert not PathLayout.for_root(tmp_path).kernel_reboot_marker.exists()
    assert skyline.status() == "active"


def test_a_daemon_version_other_than_the_release_is_refused_with_both_versions(
    tmp_path: Path,
) -> None:
    skyline, _ = _skyline(tmp_path, _healthy_host(daemon_version="0.5.1"))

    with pytest.raises(
        ExternalCommandError, match="skyline-speederd 版本与刚安装的 release 不一致"
    ):
        skyline.install_and_enable("amd64")

    source = PathLayout.for_root(tmp_path).skyline_source_dir
    assert not (source / ".easy-x-installed").exists()


def test_arm64_compiles_from_source_with_one_cargo_job(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    assert skyline.install_and_enable("arm64") == "active"
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    assert runner.issued("bash", script, "--source", "--no-enable")
    assert {"CARGO_BUILD_JOBS": "2"} in runner.envs


def test_rejects_a_source_archive_with_the_wrong_digest(tmp_path: Path) -> None:
    skyline, runner = _skyline(
        tmp_path, _healthy_host(), archives=_archives(source_digest=b"other")
    )

    with pytest.raises(ExternalCommandError):
        skyline.install_and_enable("amd64")
    assert not runner.issued("bash")


@pytest.mark.parametrize(
    "archive",
    [b"", b"PK\x03\x04not-a-gzip-stream", _source_archive()[:40]],
    ids=["empty", "wrong-format", "truncated"],
)
def test_extract_reports_a_corrupt_archive_as_a_failed_download(
    tmp_path: Path, archive: bytes
) -> None:
    """空包 / 非 gzip / 截断的 gzip 流一律是 `ExternalCommandError`（不是 ConfigError）。"""
    skyline, _, _ = _manager(tmp_path, _healthy_host())
    with pytest.raises(ExternalCommandError, match="归档无法解压"):
        skyline._extract(archive, tmp_path / "unpack")
    assert not (tmp_path / "unpack").exists()


def test_extract_lets_a_filesystem_error_through_instead_of_calling_it_corruption(
    tmp_path: Path,
) -> None:
    """磁盘错误不是归档损坏：errno 必须原样上报，否则重试会去重下一份好包。"""
    skyline, _, _ = _manager(tmp_path, _healthy_host())
    blocked = tmp_path / "not-a-directory"
    blocked.write_bytes(b"x")
    with pytest.raises(OSError):
        skyline._extract(_source_archive(), blocked)


def test_extract_clears_stale_files_and_refuses_link_members(tmp_path: Path) -> None:
    skyline, _, _ = _manager(tmp_path, _healthy_host())
    target = tmp_path / "unpack"
    target.mkdir()
    (target / "stale.txt").write_text("old", encoding="utf-8")
    skyline._extract(_source_archive(), target)
    assert not (target / "stale.txt").exists()
    assert (target / "install.sh").exists()

    for link_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
            link = tarfile.TarInfo("skyline-speeder-v0.1.0/install.sh")
            link.type = link_type
            link.linkname = "/etc/passwd"
            bundle.addfile(link)
        with pytest.raises(ExternalCommandError, match="链接成员"):
            label = "sym" if link_type == tarfile.SYMTYPE else "lnk"
            skyline._extract(buffer.getvalue(), tmp_path / f"links-{label}")


def test_old_kernel_installs_zabbly_and_defers_to_a_reboot(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text(
        'ID=ubuntu\nVERSION_CODENAME="noble"\n', encoding="utf-8"
    )
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    (tmp_path / "usr" / "sbin").mkdir(parents=True)
    (tmp_path / "usr" / "sbin" / "update-grub").write_text("#!/bin/sh\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
        }
    )
    skyline, runner = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})

    assert skyline.install_and_enable("amd64") == "pending_reboot"
    assert _APT_INSTALL in runner.calls
    assert runner.issued("update-grub")
    sources = (tmp_path / "etc" / "apt" / "sources.list.d" / "zabbly-kernel.sources").read_text(
        encoding="utf-8"
    )
    assert "Suites: noble" in sources
    assert (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").read_bytes() == b"key-material"
    assert root.kernel_reboot_marker.exists()
    tuning = (tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf").read_text(encoding="utf-8")
    assert "net.core.default_qdisc = fq" in tuning
    assert "bbr" not in tuning
    assert skyline.status() == "pending_reboot"


def test_secure_boot_refuses_the_zabbly_kernel(tmp_path: Path) -> None:
    efivars = tmp_path / "sys" / "firmware" / "efi" / "efivars"
    efivars.mkdir(parents=True)
    (efivars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(
        b"\x06\x00\x00\x00\x01"
    )
    skyline, runner = _skyline(
        tmp_path,
        _table({("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", "")}),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    with pytest.raises(ConfigError, match="Secure Boot"):
        skyline.install_and_enable("amd64")
    assert not runner.issued("apt-get")


def test_zabbly_kernel_accepts_a_public_key_with_subkeys(tmp_path: Path) -> None:
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    skyline, runner = _skyline(
        tmp_path,
        _zabbly_key_responder(_ZABBLY_PUBLIC_KEY_BUNDLE),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    skyline.ensure_zabbly_kernel()

    assert _APT_INSTALL in runner.calls


@pytest.mark.parametrize(
    "colon_output",
    [
        "\n".join(
            [
                _ZABBLY_PUBLIC_KEY_BUNDLE,
                "pub:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
        "\n".join(
            [
                _ZABBLY_PUBLIC_KEY_BUNDLE,
                "sec:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
        "\n".join(
            [
                "pub:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
    ],
    ids=["attacker-bundle", "secret-key-bundle", "wrong-key"],
)
def test_zabbly_kernel_refuses_a_key_it_did_not_pin(tmp_path: Path, colon_output: str) -> None:
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    skyline, runner = _skyline(
        tmp_path,
        _zabbly_key_responder(colon_output),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    with pytest.raises(ExternalCommandError):
        skyline.ensure_zabbly_kernel()
    assert _APT_INSTALL not in runner.calls
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def test_zabbly_apt_failure_cleans_up_sources_and_uses_timeout(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc" / "os-release").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0,
                f"pub:-:4096:1:82CC8797C838DCFD:1:::\nfpr:::::::::{ZABBLY_KEY_FINGERPRINT}:\n",
                "",
            ),
            _APT_UPDATE: CommandResult(1, "", "timeout"),
        }
    )
    skyline, runner = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})
    with pytest.raises(ExternalCommandError):
        skyline.install_and_enable("amd64")
    update_index = runner.calls.index(_APT_UPDATE)
    assert runner.timeouts[update_index] == 120.0
    assert not (tmp_path / "etc" / "apt" / "sources.list.d" / "zabbly-kernel.sources").exists()
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def test_zabbly_kernel_failure_after_install_rolls_the_package_back(
    tmp_path: Path,
) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    (tmp_path / "boot").mkdir()
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
        }
    )
    skyline, runner = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})

    with pytest.raises(ExternalCommandError, match="Zabbly 内核镜像"):
        skyline.install_and_enable("amd64")

    assert _APT_REMOVE in runner.calls
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def test_zabbly_kernel_surfaces_a_failing_update_grub(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    (tmp_path / "usr" / "sbin").mkdir(parents=True)
    (tmp_path / "usr" / "sbin" / "update-grub").write_text("#!/bin/sh\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
            ("update-grub",): CommandResult(1, "", "grub-mkconfig failed"),
        }
    )
    skyline, _ = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})

    with pytest.raises(ExternalCommandError, match="update-grub"):
        skyline.install_and_enable("amd64")

    assert not root.kernel_reboot_marker.exists()
