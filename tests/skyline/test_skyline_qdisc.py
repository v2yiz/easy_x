"""Tests split from test_skyline.py."""

import json
from pathlib import Path

import pytest

from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult
from tests.skyline.support import (
    _PFIFO_QDISC,
    _healthy_host,
    _installed_marker,
    _manager,
    _skyline,
)


def test_replaces_a_classless_root_qdisc_with_fq_and_keeps_a_snapshot(
    tmp_path: Path,
) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    skyline.ensure_physical_fq()

    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") in runner.calls
    snapshot = PathLayout.for_root(tmp_path).skyline_qdisc_backup_dir / "eth0.json"
    assert json.loads(snapshot.read_text(encoding="utf-8"))["qdisc"][0]["kind"] == "fq"


def test_rolls_back_when_the_root_qdisc_stays_pfifo_fast(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host(qdisc=_PFIFO_QDISC))

    with pytest.raises(ExternalCommandError, match="未能切换为 fq"):
        skyline.ensure_physical_fq()

    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "pfifo_fast") in runner.calls
    assert skyline.physical_fq_active() is False


def test_refuses_a_physical_interface_carrying_tc_filters(tmp_path: Path) -> None:
    filters = json.dumps([{"kind": "u32", "chain": 0}])
    skyline, runner = _skyline(tmp_path, _healthy_host(filters=filters))

    with pytest.raises(ConfigError, match="过滤器"):
        skyline.ensure_physical_fq()
    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") not in runner.calls


def test_ensure_physical_fq_keeps_the_pre_install_snapshot(tmp_path: Path) -> None:
    skyline, _, _ = _manager(tmp_path, _healthy_host())
    snapshot = PathLayout.for_root(tmp_path).skyline_qdisc_backup_dir / "eth0.json"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(
        json.dumps({"interface": "eth0", "qdisc": [{"kind": "fq_codel", "root": True}]}),
        encoding="utf-8",
    )

    skyline.ensure_physical_fq()

    assert json.loads(snapshot.read_text(encoding="utf-8"))["qdisc"][0]["kind"] == "fq_codel"


def test_health_check_rollback_keeps_the_ipv6_baseline(tmp_path: Path) -> None:
    healthy = _healthy_host()

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(3, "", "")
        return healthy(argv)

    skyline, runner, _ = _manager(tmp_path, responder)
    _installed_marker(tmp_path)
    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64")
    tuning = tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf"
    content = tuning.read_text(encoding="utf-8")
    for key in (
        "net.ipv6.conf.all.disable_ipv6 = 1",
        "net.ipv6.conf.default.disable_ipv6 = 1",
        "net.ipv6.conf.lo.disable_ipv6 = 1",
    ):
        assert key in content
    assert not any(call[:2] == ("sysctl", "-w") for call in runner.calls)
    # 验收失败回滚仍用 sysctl --system 以还原宿主机默认配置（同时保留 IPv6 禁用基线）。
    assert ("sysctl", "--system") in runner.calls
