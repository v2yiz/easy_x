"""Tests split from orig_adapters.py."""

from pathlib import Path

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.systemd import SystemdManager
from easy_x.domain.errors import (
    ExternalCommandError,
    ValidationError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _mode,
    _RecordingRunner,
    _table,
)


def test_systemd_renders_complete_units(tmp_path: Path) -> None:
    manager = SystemdManager(_RecordingRunner(), AtomicFileStore(), tmp_path)
    service = manager.render_service_unit(
        description="easy_x cdn",
        exec_start="/usr/bin/caddy run --config /etc/easy_x/caddy/Caddyfile",
        exec_reload="/usr/bin/caddy reload --config /etc/easy_x/caddy/Caddyfile",
    )
    assert "[Unit]" in service
    assert "Description=easy_x cdn" in service
    assert "After=network-online.target" in service
    assert "Type=simple" in service
    assert "Restart=on-failure" in service
    assert "RestartSec=3" in service
    assert "TimeoutStopSec" not in service
    assert "TimeoutStopSec=15" in manager.render_service_unit(
        description="easy_x caddy",
        exec_start="/usr/bin/caddy run",
        timeout_stop_sec=15,
    )
    hardened = manager.render_service_unit(
        description="easy_x caddy",
        exec_start="/usr/bin/caddy run",
        timeout_stop_sec=15,
        hardened=True,
    )
    assert "LimitNOFILE=65535" in hardened
    assert "NoNewPrivileges=yes" in hardened
    assert "PrivateTmp=yes" in hardened
    assert "LimitNOFILE" not in service
    # 0 在 systemd 里是「无限等待」，负数无意义：一律在边界拒掉。
    for invalid in (0, -5):
        with pytest.raises(ValidationError):
            manager.render_service_unit(
                description="easy_x caddy",
                exec_start="/usr/bin/caddy run",
                timeout_stop_sec=invalid,
            )
    assert "[Install]" in service
    assert "WantedBy=multi-user.target" in service
    timer = manager.render_timer_unit(
        description="easy_x traffic sync",
        unit="easy_x-cdn-sync.service",
        on_unit_active_sec="15s",
        on_boot_sec="15s",
        accuracy_sec="1s",
    )
    assert "OnUnitActiveSec=15s" in timer
    assert "OnBootSec=15s" in timer
    assert "AccuracySec=1s" in timer
    assert "Unit=easy_x-cdn-sync.service" in timer
    assert "WantedBy=timers.target" in timer
    with pytest.raises(ValidationError):
        manager.render_timer_unit(description="broken timer", unit="easy_x-broken.service")
    with pytest.raises(ValidationError):
        manager.render_timer_unit(
            description="broken timer",
            unit="easy_x-broken.service",
            on_unit_active_sec="15s",
            accuracy_sec="1s\nExecStart=/bin/true",
        )


def test_systemd_install_unit_writes_file_and_reloads(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    manager = SystemdManager(runner, AtomicFileStore(), tmp_path)
    with pytest.raises(ValidationError):
        manager.install_unit("../evil.service", "[Unit]\n")
    with pytest.raises(ValidationError):
        manager.install_unit("easy_x-cdn.conf", "[Unit]\n")
    target = manager.install_unit("easy_x-cdn.service", "[Unit]\nDescription=easy_x cdn")
    assert target == tmp_path / "easy_x-cdn.service"
    assert target.read_text(encoding="utf-8") == "[Unit]\nDescription=easy_x cdn\n"
    assert _mode(target) == 0o644
    assert runner.calls == [("systemctl", "daemon-reload")]
    manager.enable_and_start("easy_x-cdn.service")
    manager.reload_or_restart("easy_x-cdn.service")
    assert runner.calls[1:] == [
        ("systemctl", "enable", "--now", "easy_x-cdn.service"),
        ("systemctl", "reload-or-restart", "easy_x-cdn.service"),
    ]
    # 重启同样要等停 job（无 ExecReload 的单元就是真停）：不能沿用 runner 的 60 秒默认值。
    assert runner.timeouts[2] is not None and runner.timeouts[2] > 90


def test_systemd_stop_and_disable_distinguishes_missing_units(tmp_path: Path) -> None:
    missing = _RecordingRunner(
        _table(
            {
                ("systemctl", "show", "-p", "LoadState", "--value", "gone.service"): CommandResult(
                    0, "not-found\n", ""
                )
            }
        )
    )
    SystemdManager(missing, AtomicFileStore(), tmp_path).stop_and_disable("gone.service")
    assert missing.calls == [("systemctl", "show", "-p", "LoadState", "--value", "gone.service")]

    failing = _RecordingRunner(
        _table(
            {
                ("systemctl", "show", "-p", "LoadState", "--value", "live.service"): CommandResult(
                    0, "loaded\n", ""
                ),
                ("systemctl", "disable", "--now", "live.service"): CommandResult(
                    1, "", "Job failed"
                ),
            }
        )
    )
    with pytest.raises(ExternalCommandError):
        SystemdManager(failing, AtomicFileStore(), tmp_path).stop_and_disable("live.service")


def test_systemd_failure_names_the_exact_command_and_unit(tmp_path: Path) -> None:
    runner = _RecordingRunner(
        _table(
            {
                ("systemctl", "reload-or-restart", "easy_x-caddy.service"): CommandResult(
                    1, "", "Job for easy_x-caddy.service failed"
                )
            }
        )
    )
    manager = SystemdManager(runner, AtomicFileStore(), tmp_path)
    with pytest.raises(ExternalCommandError) as failure:
        manager.reload_or_restart("easy_x-caddy.service")
    message = str(failure.value)
    assert "systemctl reload-or-restart easy_x-caddy.service" in message
    assert "Job for easy_x-caddy.service failed" in message


def test_systemd_remove_unit_stops_then_deletes(tmp_path: Path) -> None:
    unit_file = tmp_path / "easy_x-cdn.service"
    unit_file.write_text("[Unit]\n", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                (
                    "systemctl",
                    "show",
                    "-p",
                    "LoadState",
                    "--value",
                    "easy_x-cdn.service",
                ): CommandResult(0, "loaded\n", "")
            }
        )
    )
    SystemdManager(runner, AtomicFileStore(), tmp_path).remove_unit("easy_x-cdn.service")
    assert not unit_file.exists()
    assert runner.calls == [
        ("systemctl", "show", "-p", "LoadState", "--value", "easy_x-cdn.service"),
        ("systemctl", "disable", "--now", "easy_x-cdn.service"),
        ("systemctl", "daemon-reload"),
    ]
    # 停用要等 systemd 的 DefaultTimeoutStopSec=90s（单元自行 SIGKILL 才算停下）：
    # 用 runner 默认的 60 秒会先杀掉 systemctl，回滚就会误报超时。
    assert runner.timeouts[0] is None
    assert runner.timeouts[1] is not None and runner.timeouts[1] > 90


def test_systemd_batch_install_and_remove_reload_once(tmp_path: Path) -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), tmp_path)
    systemd.install_units((("easy_x-a.service", "[Unit]\n"), ("easy_x-b.timer", "[Timer]\n")))
    assert (tmp_path / "easy_x-a.service").exists()
    assert (tmp_path / "easy_x-b.timer").exists()
    systemd.remove_units(("easy_x-a.service", "easy_x-b.timer"))
    assert not (tmp_path / "easy_x-a.service").exists()


def test_systemd_rejects_a_unit_name_outside_the_allowlist() -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), Path("/run"))
    for name in ("../evil.service", "easy_x.service\n", "easy_x"):
        with pytest.raises(ValidationError):
            systemd.install_unit(name, "[Unit]\n")


def test_systemd_refuses_a_directive_that_injects_lines() -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), Path("/run"))
    with pytest.raises(ValidationError):
        systemd.render_service_unit(description="easy_x\nUser=root", exec_start="/usr/bin/true")


def test_systemd_timer_renders_the_optional_randomized_delay(tmp_path: Path) -> None:
    manager = SystemdManager(_RecordingRunner(), AtomicFileStore(), tmp_path)
    timer = manager.render_timer_unit(
        description="easy_x preferred ip refresh",
        unit="easy_x-cloudflare-ip-refresh.service",
        on_unit_active_sec="2h",
        randomized_delay_sec="10m",
    )
    assert "RandomizedDelaySec=10m" in timer
    plain = manager.render_timer_unit(
        description="easy_x preferred ip refresh",
        unit="easy_x-cloudflare-ip-refresh.service",
        on_unit_active_sec="2h",
    )
    assert "RandomizedDelaySec" not in plain
    with pytest.raises(ValidationError):
        manager.render_timer_unit(
            description="broken timer",
            unit="easy_x-cloudflare-ip-refresh.service",
            on_unit_active_sec="2h",
            randomized_delay_sec="10m\nExecStart=/bin/true",
        )
