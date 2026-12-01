"""Tests split from test_skyline.py."""

import json
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    SKYLINE_LATEST_RELEASE_URL,
)
from easy_x.domain.errors import ExternalCommandError
from easy_x.domain.models import State
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult
from easy_x.workflows.state_store import StateStore
from tests.skyline.support import (
    _RELEASE_TAG,
    _container,
    _healthy_host,
    _installed_marker,
    _manager,
    _run_cli,
    _state,
)


def test_status_reports_the_skyline_state(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(_state())
    assert host.skyline.install_and_enable("amd64") == "active"

    code, out, err = _run_cli(["status", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "active"


def test_status_omits_skyline_for_a_bbr_deployment(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(
        State.from_json_dict({**_state().to_json_dict(), "tcp_acceleration": "bbr"})
    )

    code, out, err = _run_cli(["status", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] is None


def test_ensure_applied_reuses_a_healthy_install_without_any_download(tmp_path: Path) -> None:
    skyline, runner, http = _manager(tmp_path, _healthy_host())
    _installed_marker(tmp_path)

    assert skyline.ensure_applied("amd64") == "active"
    assert http.urls == []
    assert runner.issued("bash") == []
    assert runner.issued("apt-get") == []
    assert ("systemctl", "enable", "--now", "skyline-speederd.service") in runner.calls


def test_ensure_applied_falls_back_to_a_reinstall_when_the_daemon_is_unhealthy(
    tmp_path: Path,
) -> None:
    healthy = _healthy_host()

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:4] == ("systemctl", "is-active", "--quiet", "skyline-speederd.service"):
            return CommandResult(1, "", "")
        return healthy(argv)

    skyline, runner, http = _manager(tmp_path, responder)
    _installed_marker(tmp_path)

    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64")
    assert SKYLINE_LATEST_RELEASE_URL in http.urls
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    assert any(call[:2] == ("bash", script) for call in runner.calls)


def test_ensure_applied_falls_back_when_the_units_fail_to_start(tmp_path: Path) -> None:
    healthy = _healthy_host()
    source = PathLayout.for_root(tmp_path).skyline_source_dir
    script = str(source / "install.sh")
    state = {"fallback": False}

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("systemctl", "disable"):
            state["fallback"] = True
            return CommandResult(0, "", "")
        if argv[:3] == ("systemctl", "enable", "--now"):
            # Only the first re-attach attempt fails; the fallback install may enable both.
            if state["fallback"]:
                return CommandResult(0, "", "")
            return CommandResult(1, "", "unit failed")
        if argv[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(3, "", "")
        return healthy(argv)

    skyline, runner, _ = _manager(tmp_path, responder)
    _installed_marker(tmp_path)
    (source / ".easy-x-release").write_text(f"{_RELEASE_TAG}\n", encoding="utf-8")

    steps: list[str] = []
    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64", on_step=steps.append)
    assert steps[:2] == [
        "开始：复核已安装的 Skyline Speeder",
        "Skyline Speeder 未通过运行态复核，改为重装",
    ]
    stop = steps.index("开始：停止已存在的 Skyline Speeder 服务")
    assert steps[stop + 1] == "已完成：停止已存在的 Skyline Speeder 服务"
    assert "开始：准备 Skyline Speeder release（下载、校验、解包）" in steps
    assert "开始：执行 Skyline install.sh（预编译安装）" in steps
    # 验收失败就停在这里：没有对应的「已完成」行。
    assert steps[-1] == "开始：启用并验收 Skyline 单元"
    assert any(call[:2] == ("bash", script) for call in runner.calls)
    assert ("systemctl", "disable", "--now", "skyline-speederd.service") in runner.calls
