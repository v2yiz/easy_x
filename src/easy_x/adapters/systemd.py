"""systemd unit rendering plus enable, restart and teardown operations."""

import re
from collections.abc import Sequence
from pathlib import Path

from easy_x.adapters._common import is_systemd_active
from easy_x.domain.errors import ExternalCommandError, ValidationError
from easy_x.ports.system import CommandResult, CommandRunner, FileStore

_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9._@-]+\.(service|timer)\Z")

# systemd 默认 DefaultTimeoutStopSec=90s：`systemctl disable --now` 会一直等到单元真正停下
# 才返回，优雅关闭等长连接的服务（Caddy 的 ws/xhttp 流）要走满 90 秒 SIGKILL。runner 默认
# 60 秒会先把 systemctl 自己掐掉，回滚于是报超时、单元文件还留在盘上。停用等待必须长于
# systemd 的上限，真正的停用时长交给单元自己的 TimeoutStopSec 收敛。
_STOP_TIMEOUT = 300.0


def _single_line(value: str, label: str) -> str:
    """Refuse a unit directive value that would inject extra lines."""
    if "\n" in value or "\r" in value:
        raise ValidationError(f"systemd {label} must be a single line")
    return value


class SystemdManager:
    """Manages rendered units below one systemd directory."""

    def __init__(self, runner: CommandRunner, fs: FileStore, systemd_dir: Path) -> None:
        self._runner = runner
        self._fs = fs
        self._systemd_dir = systemd_dir

    def render_service_unit(
        self,
        *,
        description: str,
        exec_start: str,
        exec_reload: str | None = None,
        after: Sequence[str] = ("network-online.target",),
        restart: str = "on-failure",
        restart_sec: int = 3,
        unit_type: str = "simple",
        wanted_by: str = "multi-user.target",
        condition_path_exists: Sequence[str] | str | None = None,
        runtime_directory: str | None = None,
        timeout_stop_sec: int | None = None,
        hardened: bool = False,
    ) -> str:
        lines = ["[Unit]", f"Description={_single_line(description, 'Description')}"]
        conditions = (
            (condition_path_exists,)
            if isinstance(condition_path_exists, str)
            else (() if condition_path_exists is None else condition_path_exists)
        )
        lines += [
            f"ConditionPathExists={_single_line(path, 'ConditionPathExists')}"
            for path in conditions
        ]
        dependencies = [_single_line(entry, "After") for entry in after if entry]
        if dependencies:
            lines.append(f"After={' '.join(dependencies)}")
        lines += ["", "[Service]", f"Type={_single_line(unit_type, 'Type')}"]
        lines.append(f"ExecStart={_single_line(exec_start, 'ExecStart')}")
        if runtime_directory is not None:
            lines.append(f"RuntimeDirectory={_single_line(runtime_directory, 'RuntimeDirectory')}")
        if exec_reload is not None:
            lines.append(f"ExecReload={_single_line(exec_reload, 'ExecReload')}")
        lines += [
            f"Restart={_single_line(restart, 'Restart')}",
            f"RestartSec={restart_sec}",
        ]
        if timeout_stop_sec is not None:
            if timeout_stop_sec <= 0:
                raise ValidationError("systemd TimeoutStopSec must be positive")
            lines.append(f"TimeoutStopSec={timeout_stop_sec}")
        if hardened:
            lines += [
                "LimitNOFILE=65535",
                "NoNewPrivileges=yes",
                "PrivateTmp=yes",
            ]
        lines += [
            "",
            "[Install]",
            f"WantedBy={_single_line(wanted_by, 'WantedBy')}",
            "",
        ]
        return "\n".join(lines)

    def render_timer_unit(
        self,
        *,
        description: str,
        unit: str,
        on_calendar: str | None = None,
        on_unit_active_sec: str | None = None,
        on_boot_sec: str | None = None,
        on_active_sec: str | None = None,
        accuracy_sec: str | None = None,
        randomized_delay_sec: str | None = None,
        wanted_by: str = "timers.target",
    ) -> str:
        if not on_calendar and not on_unit_active_sec:
            raise ValidationError("timer unit requires on_calendar or on_unit_active_sec")
        lines = ["[Unit]", f"Description={_single_line(description, 'Description')}", "", "[Timer]"]
        if on_calendar:
            lines.append(f"OnCalendar={_single_line(on_calendar, 'OnCalendar')}")
        if on_unit_active_sec:
            lines.append(f"OnUnitActiveSec={_single_line(on_unit_active_sec, 'OnUnitActiveSec')}")
        if on_boot_sec:
            lines.append(f"OnBootSec={_single_line(on_boot_sec, 'OnBootSec')}")
        if on_active_sec:
            lines.append(f"OnActiveSec={_single_line(on_active_sec, 'OnActiveSec')}")
        if accuracy_sec:
            lines.append(f"AccuracySec={_single_line(accuracy_sec, 'AccuracySec')}")
        if randomized_delay_sec:
            lines.append(
                f"RandomizedDelaySec={_single_line(randomized_delay_sec, 'RandomizedDelaySec')}"
            )
        lines += [
            f"Unit={_single_line(unit, 'Unit')}",
            "",
            "[Install]",
            f"WantedBy={_single_line(wanted_by, 'WantedBy')}",
            "",
        ]
        return "\n".join(lines)

    def install_unit(self, name: str, content: str) -> Path:
        """Write one unit and reload systemd once."""
        return self.install_units(((name, content),))[0]

    def install_units(self, units: Sequence[tuple[str, str]]) -> tuple[Path, ...]:
        """Write a batch of units and reload systemd exactly once afterwards."""
        targets: list[Path] = []
        for name, content in units:
            if _UNIT_NAME_RE.match(name) is None:
                raise ValidationError(f"invalid systemd unit name: {name}")
            target = self._systemd_dir / name
            payload = (content.rstrip("\n") + "\n").encode("utf-8")
            self._fs.write_atomic(target, payload, mode=0o644)
            targets.append(target)
        if targets:
            self._systemctl("daemon-reload")
        return tuple(targets)

    def enable(self, unit: str) -> None:
        self._systemctl("enable", unit)

    def enable_and_start(self, unit: str) -> None:
        self._systemctl("enable", "--now", unit)

    def reload_or_restart(self, unit: str) -> None:
        # 无 ExecReload 的单元（Caddy）会真的停下再启动，同属停用等待。
        self._systemctl("reload-or-restart", unit, timeout=_STOP_TIMEOUT)

    def is_active(self, unit: str) -> bool:
        return is_systemd_active(self._runner, unit)

    def stop_and_disable(self, unit: str, *, stop_first: bool = True) -> None:
        if _UNIT_NAME_RE.match(unit) is None:
            raise ValidationError(f"invalid systemd unit name: {unit}")
        state = self._systemctl("show", "-p", "LoadState", "--value", unit)
        if state.stdout.strip() == "not-found":
            return
        if stop_first:
            self._systemctl("disable", "--now", unit, timeout=_STOP_TIMEOUT)
        else:
            self._systemctl("disable", unit)

    def remove_unit(self, unit: str, *, stop_first: bool = True) -> None:
        self.remove_units((unit,), stop_first=stop_first)

    def remove_units(self, units: Sequence[str], *, stop_first: bool = True) -> None:
        """Stop and delete a batch of units, reloading systemd exactly once afterwards."""
        removed = False
        for unit in units:
            if _UNIT_NAME_RE.match(unit) is None:
                raise ValidationError(f"invalid systemd unit name: {unit}")
            self.stop_and_disable(unit, stop_first=stop_first)
            self._fs.remove(self._systemd_dir / unit)
            removed = True
        if removed:
            self._systemctl("daemon-reload")

    def _systemctl(self, *args: str, timeout: float | None = None) -> CommandResult:
        """Run one systemctl command: a non-zero exit names the exact command and unit.

        超时消息由 runner 自己带上完整命令行，这里不再重复拼接，只在非零退出时补上
        ``run_checked`` 不带的组件（systemctl 的 stderr 不一定点出 unit）。
        """
        result = self._runner.run(["systemctl", *args], timeout=timeout)
        if result.returncode != 0:
            raise ExternalCommandError(
                f"systemctl {' '.join(args)} failed with exit code "
                f"{result.returncode}: {result.stderr.strip()}"
            )
        return result
