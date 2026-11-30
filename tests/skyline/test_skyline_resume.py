"""Tests split from test_skyline.py."""

import json
from pathlib import Path

from easy_x.workflows.container import SKYLINE_SETUP_UNIT
from easy_x.workflows.state_store import StateStore
from tests.skyline.support import (
    _container,
    _healthy_host,
    _run_cli,
    _save_init_marker,
    _state,
)


def test_tcp_resume_finishes_the_install_and_drops_the_setup_unit(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    _save_init_marker(host, "skyline")
    host.fs.write_atomic(host.paths.kernel_reboot_marker, b"pending\n", mode=0o644)
    host.fs.write_atomic(
        host.paths.systemd_dir / SKYLINE_SETUP_UNIT, b"[Unit]\n", mode=0o644
    )

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "active"
    assert not (host.paths.systemd_dir / SKYLINE_SETUP_UNIT).exists()
    assert not host.paths.kernel_reboot_marker.exists()


def test_tcp_resume_refuses_to_upgrade_the_kernel_twice(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host(kernel="6.8.0-40-generic"))
    _save_init_marker(host, "skyline")
    host.fs.write_atomic(host.paths.kernel_reboot_marker, b"pending\n", mode=0o644)

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 4
    assert "6.12" in json.loads(out)["error"]
    assert err == ""


def test_tcp_resume_skips_when_the_kernel_marker_is_gone(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    _save_init_marker(host, "skyline")

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "skipped"


def test_tcp_resume_refuses_without_a_host_init_marker(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(_state())

    code, out, _ = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 4
    assert "sudo easy_x init" in json.loads(out)["error"]
