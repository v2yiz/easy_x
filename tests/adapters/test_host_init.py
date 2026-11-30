"""Tests split from orig_adapters.py."""

from pathlib import Path

import pytest

from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _LOW_MEMORY,
    _NO_SWAP,
    _SWAPS_HEADER,
    _host_initializer,
    _RecordingRunner,
    _table,
)


def test_host_init_creates_swap_and_persists_fstab(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    swap_file.write_bytes(b"")
    runner = _RecordingRunner()
    initializer = _host_initializer(tmp_path, runner, {**_LOW_MEMORY, **_NO_SWAP})
    (tmp_path / "fstab").write_text("UUID=abc / ext4 defaults 0 1\n", encoding="utf-8")
    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is True
    assert runner.calls == [
        ("fallocate", "-l", "64M", str(swap_file)),
        ("mkswap", str(swap_file)),
        ("swapon", str(swap_file)),
    ]
    assert (tmp_path / "fstab").read_text(encoding="utf-8") == (
        "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n".replace(
            "/swapfile", str(swap_file)
        )
    )
    swapped = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): (
                f"Filename\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
                f"{swap_file}                          file\t\t1024\t\t0\t\t-2\n"
            ),
        },
    )
    assert swapped.ensure_swap(swap_file=swap_file, swap_size_mb=64) is False
    assert (tmp_path / "fstab").read_text(encoding="utf-8").count("none swap sw 0 0") == 1


def test_host_init_falls_back_to_dd_when_fallocate_fails(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    swap_file.write_bytes(b"")

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "fallocate":
            return CommandResult(1, "", "Operation not supported")
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    initializer = _host_initializer(tmp_path, runner, {**_LOW_MEMORY, **_NO_SWAP})
    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is True
    assert runner.calls[1] == (
        "dd",
        "if=/dev/zero",
        f"of={swap_file}",
        "bs=1M",
        "count=64",
    )


def test_host_init_skips_swap_on_large_or_swapped_hosts(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    large = _host_initializer(
        tmp_path, runner, {Path("/proc/meminfo"): "MemTotal:        4096000 kB\n"}
    )
    assert large.ensure_swap(swap_file=tmp_path / "swapfile") is False
    swapped = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): (
                f"{_SWAPS_HEADER}/swapfile                               "
                "file\t\t1024\t\t0\t\t-2\n"
            ),
        },
    )
    assert swapped.ensure_swap(swap_file=tmp_path / "swapfile") is False
    assert runner.calls == []


def test_host_init_installs_apt_packages_after_update(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    _host_initializer(tmp_path, runner).install_apt_packages(["ufw", "fail2ban"])
    lock = (
        "-o",
        "DPkg::Lock::Timeout=300",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    )
    assert runner.calls == [
        ("apt-get", *lock, "update"),
        ("apt-get", *lock, "-y", "upgrade"),
        ("apt-get", *lock, "install", "-y", "--no-install-recommends", "ufw", "fail2ban"),
    ]
    env = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
    assert runner.envs == [env, env, env]


def test_host_init_repairs_a_half_configured_dpkg_then_retries(tmp_path: Path) -> None:
    installs = 0
    dpkg_output = (
        "dpkg: error processing package shim-signed (--configure):\n"
        " installed shim-signed package post-installation script subprocess "
        "returned error exit status 1\n"
    )

    def responder(argv: tuple[str, ...]) -> CommandResult:
        nonlocal installs
        if argv[:1] == ("apt-get",) and "install" in argv:
            installs += 1
            if installs == 1:
                return CommandResult(
                    100, dpkg_output, "E: Sub-process /usr/bin/dpkg returned an error code (1)\n"
                )
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    _host_initializer(tmp_path, runner).install_apt_packages(["ufw"])
    assert [call[0] for call in runner.calls] == [
        "apt-get",
        "apt-get",
        "apt-get",
        "dpkg",
        "apt-get",
    ]
    assert runner.calls[3] == ("dpkg", "--configure", "-a")
    assert not any(call[0] == "debconf-set-selections" for call in runner.calls)


def test_host_init_answers_the_grub_pc_debconf_question_then_retries(tmp_path: Path) -> None:
    upgrades = 0

    def responder(argv: tuple[str, ...]) -> CommandResult:
        nonlocal upgrades
        if argv[:1] == ("apt-get",) and "upgrade" in argv:
            upgrades += 1
            if upgrades == 1:
                return CommandResult(
                    100,
                    "dpkg: error processing package grub-pc (--configure):\n"
                    " installed grub-pc package post-installation script subprocess "
                    "returned error exit status 1\n",
                    "E: Sub-process /usr/bin/dpkg returned an error code (1)\n",
                )
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    warnings = _host_initializer(tmp_path, runner).install_apt_packages(["ufw"])
    assert [call[0] for call in runner.calls] == [
        "apt-get",
        "apt-get",
        "debconf-set-selections",
        "dpkg",
        "apt-get",
        "apt-get",
    ]
    # 不替操作者猜引导盘：只作答“不写引导器”，不碰任何磁盘。
    assert runner.inputs[2] == b"grub-pc grub-pc/install_devices_empty boolean true\n"
    assert len(warnings) == 1
    assert "grub-pc" in warnings[0]
    assert "dpkg-reconfigure grub-pc" in warnings[0]


def test_host_init_installs_grub_pc_on_the_device_the_operator_chose(tmp_path: Path) -> None:
    upgrades = 0

    def responder(argv: tuple[str, ...]) -> CommandResult:
        nonlocal upgrades
        if argv[:1] == ("apt-get",) and "upgrade" in argv:
            upgrades += 1
            if upgrades == 1:
                return CommandResult(
                    100,
                    "dpkg: error processing package grub-pc (--configure):\n",
                    "E: Sub-process /usr/bin/dpkg returned an error code (1)\n",
                )
        return CommandResult(0, "", "")

    asked: list[bool] = []

    def choose() -> str | None:
        asked.append(True)
        return "/dev/vda"

    runner = _RecordingRunner(responder)
    warnings = _host_initializer(tmp_path, runner).install_apt_packages(
        ["ufw"], choose_grub_pc=choose
    )
    assert asked == [True]
    assert runner.inputs[2] == b"grub-pc grub-pc/install_devices multiselect /dev/vda\n"
    assert len(warnings) == 1
    assert "/dev/vda" in warnings[0]


def test_host_init_names_the_package_dpkg_could_not_configure(tmp_path: Path) -> None:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:1] == ("apt-get",) and "upgrade" in argv:
            return CommandResult(
                100,
                "dpkg: error processing package grub-pc (--configure):\n",
                "E: Sub-process /usr/bin/dpkg returned an error code (1)\n",
            )
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    with pytest.raises(ExternalCommandError) as excinfo:
        _host_initializer(tmp_path, runner).install_apt_packages(["ufw"])
    message = str(excinfo.value)
    assert "exit code 100" in message
    assert "grub-pc" in message
    assert "dpkg --configure -a" in message
    # 重试仍失败时不得继续往下装，也不得静默当成成功。
    assert not any(call[:1] == ("apt-get",) and "install" in call for call in runner.calls)


def test_host_init_configures_and_restores_sysctl(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    initializer = _host_initializer(tmp_path, runner)
    initializer.configure_ipv4_and_bbr()
    sysctl_file = tmp_path / "sysctl.d" / "99-easy_x.conf"
    content = sysctl_file.read_text(encoding="utf-8")
    assert "net.ipv6.conf.all.disable_ipv6 = 1" in content
    assert "net.ipv4.tcp_congestion_control = bbr" in content
    assert runner.calls == [("sysctl", "--system")]
    initializer.configure_ipv4_and_bbr(enable_bbr=False)
    assert "bbr" not in sysctl_file.read_text(encoding="utf-8")
    assert runner.calls == [("sysctl", "--system"), ("sysctl", "--system")]


def test_host_init_applies_ssh_port_and_verifies_effective_config(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22222\n", ""),
        ("ss", "-ltnH"): CommandResult(0, "LISTEN 0 128 0.0.0.0:22222 0.0.0.0:*\n", ""),
    }
    runner = _RecordingRunner(_table(entries))
    initializer = _host_initializer(tmp_path, runner)
    initializer.configure_ssh_port(22222)
    dropin = tmp_path / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    # reload 之后必须确认端口真的在监听，不能只看配置层。
    assert runner.calls.index(("systemctl", "reload", "ssh")) < runner.calls.index(
        ("ss", "-ltnH")
    )


def test_host_init_rolls_back_when_sshd_never_listens_after_the_reload(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22222\n", ""),
        ("ss", "-ltnH"): CommandResult(0, "", ""),
    }
    runner = _RecordingRunner(_table(entries))
    initializer = _host_initializer(tmp_path, runner)

    with pytest.raises(ExternalCommandError) as excinfo:
        initializer.configure_ssh_port(22222)

    assert "没有监听 22222" in str(excinfo.value)
    dropin = tmp_path / "sshd_config.d" / "99-easy_x-port.conf"
    assert not dropin.exists()
    # 回滚后又 reload 了一次，让旧端口重新生效。
    assert runner.calls.count(("systemctl", "reload", "ssh")) == 2


@pytest.mark.parametrize("effective_ports", ["port 22\n"])
def test_host_init_rejects_ssh_ports_that_do_not_take_effect(
    tmp_path: Path, effective_ports: str
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, effective_ports, ""),
    }
    runner = _RecordingRunner(_table(entries))
    initializer = _host_initializer(tmp_path, runner)
    with pytest.raises(ExternalCommandError):
        initializer.configure_ssh_port(22222)
    assert not (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").exists()
    assert ("systemctl", "reload", "ssh") not in runner.calls


def test_host_init_accepts_a_base_image_that_also_keeps_port_22(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\nport 22222\n", ""),
        ("ss", "-ltnH"): CommandResult(
            0, "LISTEN 0 128 0.0.0.0:22222 0.0.0.0:*\n", ""
        ),
    }
    runner = _RecordingRunner(_table(entries))
    _host_initializer(tmp_path, runner).configure_ssh_port(22222)
    assert (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").read_text(
        encoding="utf-8"
    ) == "Port 22222\n"
    assert ("systemctl", "reload", "ssh") in runner.calls


def test_host_init_configures_fail2ban(tmp_path: Path) -> None:
    inactive = _RecordingRunner(
        _table(
            {
                ("systemctl", "is-active", "--quiet", "fail2ban"): CommandResult(
                    3, "inactive\n", ""
                ),
            }
        )
    )
    initializer = _host_initializer(tmp_path, inactive)
    initializer.configure_fail2ban(ssh_port=22222)
    jail = tmp_path / "fail2ban" / "99-easy_x-sshd.conf"
    assert jail.read_text(encoding="utf-8") == (
        "[sshd]\n"
        "enabled = true\n"
        "port = 22222\n"
        "backend = systemd\n"
        "usedns = no\n"
        "banaction = ufw\n"
        "bantime = 3h\n"
        "bantime.increment = true\n"
        "bantime.maxtime = 1w\n"
        "findtime = 3m\n"
        "maxretry = 6\n"
    )
    assert inactive.calls[-1] == ("systemctl", "enable", "--now", "fail2ban")

    active = _RecordingRunner(
        _table(
            {
                ("systemctl", "is-active", "--quiet", "fail2ban"): CommandResult(0, "active\n", ""),
            }
        )
    )
    _host_initializer(tmp_path, active).configure_fail2ban(ssh_port=22222)
    assert active.calls[-1] == ("systemctl", "reload-or-restart", "fail2ban")
    assert "port = 22222" in jail.read_text(encoding="utf-8")


@pytest.mark.parametrize("probe", ["is-active", "is-enabled"])
def test_host_init_refuses_to_migrate_while_ssh_socket_owns_the_port(
    tmp_path: Path, probe: str
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("systemctl", probe, "--quiet", "ssh.socket"): CommandResult(0, "", ""),
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\n", ""),
    }
    initializer = _host_initializer(tmp_path, _RecordingRunner(_table(entries)))
    with pytest.raises(ConfigError, match="ssh.socket"):
        initializer.assert_ssh_port_changeable()
    assert not (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").exists()


def test_host_init_allows_a_migration_without_socket_activation(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("systemctl", "is-active", "--quiet", "ssh.socket"): CommandResult(3, "", ""),
        ("systemctl", "is-enabled", "--quiet", "ssh.socket"): CommandResult(1, "", ""),
    }
    _host_initializer(
        tmp_path, _RecordingRunner(_table(entries))
    ).assert_ssh_port_changeable()


def test_host_init_backfills_fstab_for_an_already_active_swap(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    runner = _RecordingRunner()
    initializer = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): f"{_SWAPS_HEADER}{swap_file}  file 1024 0 -2\n",
        },
    )
    fstab = tmp_path / "fstab"
    fstab.write_text("UUID=abc / ext4 defaults 0 1\n", encoding="utf-8")

    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is False

    assert fstab.read_text(encoding="utf-8") == (
        f"UUID=abc / ext4 defaults 0 1\n{swap_file} none swap sw 0 0\n"
    )
    assert runner.calls == []


def test_host_init_restores_an_existing_ssh_dropin_when_the_new_port_fails(
    tmp_path: Path,
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\n", ""),
    }
    initializer = _host_initializer(tmp_path, _RecordingRunner(_table(entries)))
    dropin = tmp_path / "sshd_config.d" / "99-easy_x-port.conf"
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("Port 22\n", encoding="utf-8")

    with pytest.raises(ExternalCommandError):
        initializer.configure_ssh_port(22222)

    assert dropin.read_text(encoding="utf-8") == "Port 22\n"
