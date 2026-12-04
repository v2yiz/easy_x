"""Tests split from test_workflows_e2e.py."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.adapters.host_init import restore_managed_ports
from easy_x.domain.errors import (
    ConfigError,
    UserInputError,
)
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import (
    host_init,
)
from tests.workflows.support import (
    _Host,
    _init,
    _install,
    _Skyline,
)


def test_init_with_skyline_records_the_mode_and_drops_no_setup_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "active", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]

    result = host_init.run_init(host.container, tcp_acceleration="skyline")

    assert result.marker.tcp_acceleration == "skyline"
    assert skyline.applied is True
    assert skyline.archs == ["amd64"]
    assert not (host.paths.systemd_dir / "easy_x-skyline-setup.service").exists()
    tuning = (host.root / "etc" / "sysctl.d" / "99-easy_x.conf").read_text(encoding="utf-8")
    assert "net.ipv6.conf.all.disable_ipv6 = 1" in tuning
    assert "tcp_congestion_control = bbr" not in tuning


def test_init_with_skyline_defers_through_the_setup_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]

    result = host_init.run_init(host.container, tcp_acceleration="skyline")

    assert result.marker.tcp_acceleration == "skyline"
    assert any("重启" in warning and "tcp-resume" in warning for warning in result.warnings)
    unit = host.paths.systemd_dir / "easy_x-skyline-setup.service"
    lines = unit.read_text(encoding="utf-8").splitlines()
    assert f"ConditionPathExists={host.paths.host_init_marker_file}" in lines
    assert f"ConditionPathExists={host.paths.kernel_reboot_marker}" in lines
    assert ("systemctl", "enable", "easy_x-skyline-setup.service") in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-skyline-setup.service") not in host.runner.calls


def test_init_opens_ssh_port_enables_ufw_and_keeps_the_snapshot(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text(
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}',
        encoding="utf-8",
    )
    host.runner.calls.clear()

    _init(host, ssh_port=22222)

    assert ("ufw", "allow", "22222/tcp", "comment", "easy_x-managed") in host.runner.calls
    assert ("ufw", "--force", "enable") in host.runner.calls
    assert ("ufw", "allow", "443/tcp", "comment", "easy_x-managed") not in host.runner.calls
    assert host.paths.ufw_snapshot_file.read_text(encoding="utf-8") == (
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}'
    )

    _install(host, ProtocolId.REALITY_CLOUDFLARE)

    assert ("ufw", "allow", "443/tcp", "comment", "easy_x-managed") in host.runner.calls


def test_init_reports_every_step_before_and_after_it_runs(tmp_path: Path) -> None:
    """A long init must say what it is doing now, not stay silent for minutes."""
    host = _Host(tmp_path)
    lines: list[str] = []

    host_init.run_init(
        host.container,
        tcp_acceleration="bbr",
        ssh_port=22222,
        on_step=lines.append,
    )

    assert lines == [
        "开始：apt-get update",
        "已完成：apt-get update",
        "开始：apt-get upgrade",
        "已完成：apt-get upgrade",
        "开始：安装 10 个软件包",
        "已完成：安装 10 个软件包",
        "开始：配置时区与时间同步",
        "已完成：配置时区与时间同步",
        "开始：保存 UFW 装前快照",
        "已完成：保存 UFW 装前快照",
        "开始：关闭 IPv6",
        "已完成：关闭 IPv6",
        "开始：配置 swap",
        "已完成：配置 swap",
        "开始：应用 TCP 调优（sysctl）",
        "已完成：应用 TCP 调优（sysctl）",
        "开始：把 SSH 端口迁到 22222",
        "已完成：把 SSH 端口迁到 22222",
        "开始：配置 Fail2ban",
        "已完成：配置 Fail2ban",
        "开始：启用 UFW",
        "已完成：启用 UFW",
        "开始：复核主机基线",
        "已完成：复核主机基线",
    ]


def test_init_is_idempotent_and_force_rebuilds_a_missing_drop_in(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    first = host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)
    marker_before = host.paths.host_init_marker_file.read_bytes()
    calls_before = len(host.runner.calls)

    again = host_init.run_init(host.container)

    assert first.status == "initialized"
    assert again.status == "already_initialized"
    assert again.marker == first.marker
    assert host.paths.host_init_marker_file.read_bytes() == marker_before
    assert not any(
        call[:2] == ("apt-get", "update") for call in host.runner.calls[calls_before:]
    )

    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    drop_in.unlink()
    jail.unlink()

    replayed = host_init.run_init(host.container, ssh_port=22222, force=True)

    assert replayed.status == "initialized"
    assert replayed.marker.ssh_port == 22222
    assert drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    assert "port = 22222" in jail.read_text(encoding="utf-8")
    assert host.paths.host_init_marker_file.read_bytes() == marker_before


def test_force_replays_the_sysctl_baseline_after_it_drifted(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)
    tuning = host.root / "etc" / "sysctl.d" / "99-easy_x.conf"
    # 旧版本留在同一个文件里的 Skyline 调优集：键更少、上限 32 MiB。
    tuning.write_text(
        "\n".join(
            (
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
            )
        )
        + "\n",
        encoding="utf-8",
    )
    host.runner.run(["sysctl", "--system"])

    with pytest.raises(ConfigError, match="net.core.rmem_max = 16777216"):
        host_init.require_initialized(host.container)

    # 已初始化主机重放时按显式答案走（CLI 会把“保持现状”解析成标记端口）。
    replayed = host_init.run_init(host.container, ssh_port=22222, force=True)

    assert replayed.status == "initialized"
    assert "net.core.rmem_max = 16777216" in tuning.read_text(encoding="utf-8")
    assert host_init.require_initialized(host.container).ssh_port == 22222


def test_init_refuses_to_switch_the_acceleration_mode_even_with_force(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")

    with pytest.raises(UserInputError, match="不支持通过 init 切换"):
        host_init.run_init(host.container, tcp_acceleration="skyline", force=True)

    assert json.loads(host.paths.host_init_marker_file.read_text(encoding="utf-8"))[
        "tcp_acceleration"
    ] == "bbr"


def test_init_comments_the_image_port_and_jails_the_migrated_one(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    result = host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)

    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    assert result.marker.ssh_port == 22222
    # Port 累加：只写 drop-in 会让 sshd 继续听 22，必须把它注释掉。
    sshd_config = host.root / "etc" / "ssh" / "sshd_config"
    commented = sshd_config.read_text(encoding="utf-8")
    assert "easy_x-managed" in commented and "Port 22" in commented
    assert restore_managed_ports(commented) == "Port 22\n"
    assert host.runner.ufw_rules == [22222]
    assert "port = 22222" in jail.read_text(encoding="utf-8")


def test_init_requires_an_explicit_mode_after_a_half_finished_run(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text("{}", encoding="utf-8")

    with pytest.raises(UserInputError) as excinfo:
        host_init.run_init(host.container)

    message = str(excinfo.value)
    assert message.startswith("未显式指定 TCP 加速模式")
    assert host.paths.ufw_snapshot_file.name in message
    # 模式与端口都改为纯交互，报错只能指向 init 的修复入口，不能提已删除的参数。
    assert "sudo easy_x init --force" in message
    assert "--tcp-acceleration" not in message
    assert "--ssh-port" not in message
    assert not host.paths.host_init_marker_file.exists()


def test_init_clears_a_leftover_drop_in_when_no_port_answer_is_given(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text(
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}',
        encoding="utf-8",
    )

    with pytest.raises(UserInputError) as excinfo:
        host_init.run_init(host.container)
    assert "未显式指定 TCP 加速模式" in str(excinfo.value)
    assert "sudo easy_x init --force" in str(excinfo.value)

    # 显式选了模式但没有端口答案：撤掉 easy_x 的托管，回到镜像自带端口。
    result = host_init.run_init(host.container, tcp_acceleration="bbr")

    assert result.marker.ssh_port is None
    assert not drop_in.exists()
    assert host.runner.run(["sshd", "-T"]).stdout.split() == ["port", "22"]


def test_init_refuses_a_port_another_service_already_listens_on(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text(
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}',
        encoding="utf-8",
    )
    host.runner.listen_ports.add(22222)
    host.runner.calls.clear()

    with pytest.raises(ConfigError) as excinfo:
        host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)

    assert "22222 已被本机其它服务监听" in str(excinfo.value)
    # 放行与切换都不能发生：否则 sshd 绑定失败时可能把自己锁在外面。
    assert ("ufw", "allow", "22222/tcp", "comment", "easy_x-managed") not in host.runner.calls
    assert not host.paths.host_init_marker_file.exists()


def test_keeping_the_current_port_realigns_a_marker_after_an_interrupted_switch(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")  # 标记里 ssh_port 为空
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")

    # 上一轮切完端口但标记没落盘：install/apply 会被这条不一致挡住。
    with pytest.raises(ConfigError):
        host_init.require_initialized(host.container)

    updated = host_init.change_ssh_port(host.container, port=22222)

    assert updated.ssh_port == 22222
    assert host_init.require_initialized(host.container).ssh_port == 22222


def test_change_ssh_port_records_the_new_port_even_when_a_later_check_fails(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")
    host.runner.ufw_active = False

    with pytest.raises(ConfigError) as excinfo:
        host_init.change_ssh_port(host.container, port=22222)

    assert "UFW 未启用" in str(excinfo.value)
    marker = json.loads(host.paths.host_init_marker_file.read_text(encoding="utf-8"))
    assert marker["ssh_port"] == 22222
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert drop_in.read_text(encoding="utf-8") == "Port 22222\n"


def test_retire_stale_ssh_ports_closes_the_old_port_in_ufw(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")
    host_init.change_ssh_port(host.container, port=22222)
    assert host.runner.ufw_rules == [22, 22222]

    retired = host_init.retire_stale_ssh_ports(host.container)

    assert retired == (22,)
    # 旧端口的放行规则被就地换成受管 DENY：`ufw insert 1 deny` 会被 UFW 静默拒绝。
    assert host.runner.ufw_rules == [22222]
    assert host.runner.ufw_denies == [22]
    assert ("ufw", "deny", "22/tcp", "comment", "easy_x-managed") in host.runner.calls


def test_retire_stale_ssh_ports_refuses_while_a_foreign_allow_keeps_it_open(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")
    host_init.change_ssh_port(host.container, port=22222)
    # 带源地址限制的第三方放行规则：`ufw deny 22/tcp` 替换不掉它，端口仍然敞着。
    host.runner.ufw_third_party_allows.add(22)

    with pytest.raises(ConfigError) as excinfo:
        host_init.retire_stale_ssh_ports(host.container)

    assert "收旧端口后复查失败" in str(excinfo.value)
    assert "22" in str(excinfo.value)


def test_retire_stale_ssh_ports_needs_the_new_port_still_allowed(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")
    host_init.change_ssh_port(host.container, port=22222)
    host.runner.ufw_rules = [22]  # 新端口的放行规则不在了

    with pytest.raises(ConfigError) as excinfo:
        host_init.retire_stale_ssh_ports(host.container)

    assert "没有 UFW 放行规则" in str(excinfo.value)
    assert host.runner.ufw_denies == []


def test_retire_stale_ssh_ports_is_a_noop_without_a_migrated_port(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")

    assert host_init.retire_stale_ssh_ports(host.container) == ()
    assert host.runner.ufw_rules == [22]


def test_init_pins_the_timezone_and_enables_time_sync(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    _init(host, tcp_acceleration="bbr")

    assert ("timedatectl", "set-timezone", "Asia/Shanghai") in host.runner.calls
    assert ("timedatectl", "set-ntp", "true") in host.runner.calls
    assert ("systemctl", "enable", "--now", "systemd-timesyncd") in host.runner.calls


def test_has_ssh_port_drift_and_force_replay_socket_check(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr", ssh_port=22222)
    assert host_init.has_ssh_port_drift(host.container) is False

    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.unlink()
    assert host_init.has_ssh_port_drift(host.container) is True

    # ssh.socket 接管端口时，--force 重放标记端口也必须被拒。
    host.runner.active.add("ssh.socket")
    with pytest.raises(ConfigError, match="ssh.socket"):
        host_init.run_init(host.container, ssh_port=22222, force=True)


def test_has_ssh_port_drift_covers_unregistered_drop_in_shapes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")  # marker.ssh_port is None
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)

    # 未登记 drop-in、多端口 drop-in、以及“没有 drop-in 但主配置留着托管注释”
    # 都是端口侧漂移：调用方按布尔用，不能因为“猜不出一个端口”就报 False。
    drop_in.write_text("Port 22222\n", encoding="utf-8")
    assert host_init.has_ssh_port_drift(host.container) is True

    drop_in.write_text("Port 22222\nPort 22223\n", encoding="utf-8")
    assert host_init.has_ssh_port_drift(host.container) is True

    drop_in.unlink()
    sshd_config = host.root / "etc" / "ssh" / "sshd_config"
    sshd_config.write_text("#Port 22  # easy_x-managed\n", encoding="utf-8")
    assert host_init.has_ssh_port_drift(host.container) is True


def test_clear_ssh_port_goes_back_to_the_image_port_and_closes_the_old_one(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr", ssh_port=22222)
    assert host.runner.ufw_rules == [22222]
    # 迁移后 UFW 只放行了 22222：撤销托管时必须先把 22 放行，否则重连即失联。
    marker = host_init.clear_ssh_port(host.container)

    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    sshd_config = host.root / "etc" / "ssh" / "sshd_config"
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert marker.ssh_port is None
    assert sshd_config.read_text(encoding="utf-8") == "Port 22\n"
    assert not drop_in.exists()
    assert host.runner.run(["sshd", "-T"]).stdout.split() == ["port", "22"]
    assert host.runner.ufw_rules == [22]
    assert host.runner.ufw_denies == [22222]
    assert "port = 22" in jail.read_text(encoding="utf-8")
    assert host_init.require_initialized(host.container).ssh_port is None


def test_stale_ssh_ports_notices_a_port_only_ufw_still_allows(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr", ssh_port=22222)
    # 旧版本的 init 曾给 22 放过行：sshd 已不监听，但 UFW 规则还在。
    host.runner.ufw_rules.append(22)
    assert host.runner.run(["sshd", "-T"]).stdout.split() == ["port", "22222"]

    assert host_init.stale_ssh_ports(host.container) == (22,)
    # 443 这类 easy_x 自己的端口不能被当成旧 SSH 端口。
    host.runner.ufw_rules.append(443)
    assert host_init.stale_ssh_ports(host.container) == (22,)


def test_force_replay_without_a_port_answer_keeps_the_recorded_port(tmp_path: Path) -> None:
    """直接调用 run_init(force=True) 不能把已登记的迁移静默撤销回 22。"""
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr", ssh_port=22222)
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.unlink()

    replayed = host_init.run_init(host.container, force=True)

    assert replayed.marker.ssh_port == 22222
    assert drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    assert host.runner.run(["sshd", "-T"]).stdout.split() == ["port", "22222"]


def test_run_init_cancelling_the_port_also_closes_the_old_ufw_rule(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, tcp_acceleration="bbr")  # 标记里没有端口
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")
    host.runner.ufw_rules.append(22222)  # 上一轮已经放行过新端口

    result = host_init.run_init(host.container, force=True)

    assert result.marker.ssh_port is None
    assert not drop_in.exists()
    assert 22222 in host.runner.ufw_denies
    assert 22222 not in host.runner.ufw_rules
