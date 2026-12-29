"""Tests split from orig_cli.py."""

import json
import os
import re
import sys
from io import StringIO
from pathlib import Path

import pytest

from easy_x.cli.app import main
from easy_x.domain.errors import CloudApiError, ExternalCommandError
from tests.cli.support import (
    _CF_TOKEN,
    _cloudfront_state,
    _FakeIO,
    _Host,
    _probe_log_text,
    _progress,
    _run,
    _subprocess_completed,
)


@pytest.mark.parametrize("argv", [["--help"], ["--version"], ["hellogfw", "-h"]])
def test_module_entrypoint_answers_without_root(argv: list[str]) -> None:
    completed = _subprocess_completed([sys.executable, "-m", "easy_x", *argv])
    assert completed.returncode == 0, completed.stderr


def test_module_entrypoint_prints_the_version_banner() -> None:
    completed = _subprocess_completed([sys.executable, "-m", "easy_x", "--version"])
    assert completed.returncode == 0
    assert completed.stdout.startswith("easy_x ")


def test_release_version_is_consistent_across_metadata_files() -> None:
    """A release must bump pyproject, DEFAULT_VERSION, uv.lock and the upgrade example."""
    root = Path(__file__).resolve().parents[2]
    declared = re.search(
        r'^version = "([^"]+)"',
        (root / "pyproject.toml").read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert declared is not None
    version = declared.group(1)
    app = (root / "src" / "easy_x" / "cli" / "app.py").read_text(encoding="utf-8")
    lock = (root / "uv.lock").read_text(encoding="utf-8")
    assert f'DEFAULT_VERSION = "{version}"' in app
    assert f'name = "easy-x"\nversion = "{version}"' in lock
    # 运维手册的 upgrade 示例也要跟着发版走，否则用户按文档会装回上一个 tag。
    guide = (root / "docs" / "operations-guide.md").read_text(encoding="utf-8")
    assert f"easy_x upgrade --ref v{version}" in guide


def test_bootstrap_script_syntax_and_help_are_rootless() -> None:
    syntax = _subprocess_completed(["bash", "-n", "bootstrap.sh"])
    assert syntax.returncode == 0, syntax.stderr
    listing = _subprocess_completed(["bash", "bootstrap.sh", "--help"])
    assert listing.returncode == 0, listing.stderr
    assert "用法" in listing.stdout
    bad_repo = _subprocess_completed(["bash", "bootstrap.sh", "--repo", "-bad"])
    assert bad_repo.returncode == 2
    unknown_flag = _subprocess_completed(["bash", "bootstrap.sh", "--unknown"])
    assert unknown_flag.returncode == 2
    if os.geteuid() != 0:
        non_root = _subprocess_completed(["bash", "bootstrap.sh"])
        assert non_root.returncode == 3
        assert "root" in non_root.stderr


@pytest.mark.parametrize(
    "argv",
    [
        ["status"],
        ["install"],
        ["apply"],
        ["users-traffic"],
        ["user-traffic-sync"],
        ["uninstall", "--yes"],
        ["hellogfw"],
        ["subscription"],
    ],
)
def test_root_required_commands_refuse_without_root(tmp_path: Path, argv: list[str]) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(argv, host=host, is_root=False)
    assert code == 3
    assert out == ""
    assert "root" in err
    assert host.calls.entries == []


@pytest.mark.parametrize("inject_container", [True, False])
def test_hellogfw_reads_a_log_file_without_root(tmp_path: Path, inject_container: bool) -> None:
    log_file = tmp_path / "kern.log"
    log_file.write_text(_probe_log_text(), encoding="utf-8")
    host = _Host(tmp_path / "root") if inject_container else None
    code, out, err = _run(
        ["hellogfw", "--log-file", str(log_file), "--my-ip", "1.1.1.1", "--json"],
        host=host,
        is_root=False,
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["total_events"] == 4
    assert payload["unique_ips"] == 2
    assert payload["top_sources"] == [["8.8.8.8", 3], ["9.9.9.9", 1]]
    assert payload["excluded_ips"] == ["1.1.1.1"]


def test_hellogfw_rejects_a_missing_log_file(tmp_path: Path) -> None:
    missing = tmp_path / "absent.log"
    code, out, err = _run(["hellogfw", "--log-file", str(missing)], is_root=False)
    assert code == 2
    assert out == ""
    assert "无法读取" in err


def test_state_error_maps_to_exit_code_four(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, _, err = _run(["status"], host=host)
    assert code == 4
    assert "state.json" in err


def test_config_error_maps_to_exit_code_four(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root", templates_dir=tmp_path / "absent-templates")
    host.state_store.save_state(_cloudfront_state())
    code, _, err = _run(["apply"], host=host)
    assert code == 4
    assert "模板" in err


def test_validation_error_maps_to_exit_code_two(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    config = tmp_path / "subscription.json"
    config.write_text("{not json", encoding="utf-8")
    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)
    assert code == 2
    assert "JSON" in err


def test_external_command_error_maps_to_exit_code_five(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.runner.journalctl_returncode = 1
    code, _, err = _run(["hellogfw"], host=host)
    assert code == 5
    assert "journalctl" in err


def test_cloud_api_error_maps_to_exit_code_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.fail_verify = CloudApiError("zone 校验失败")
    io = _FakeIO(tty=True, lines=[""], env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out_stream, err_stream = StringIO(), StringIO()
    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out_stream,
        stderr=err_stream,
    )
    out = out_stream.getvalue()
    assert code == 6
    assert "zone 校验失败" in json.loads(out)["error"]


def test_json_failures_are_structured_documents(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 4
    assert err == ""
    assert "state.json" in json.loads(out)["error"]


def test_verification_error_maps_to_exit_code_seven(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    host.systemd.active = False
    code, _, err = _run(["apply"], host=host)
    assert code == 7
    assert "验收" in err


def test_a_failed_rollback_step_maps_to_exit_code_eight(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(_progress(("ufw_rules",)))
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, out, _ = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 8
    assert "ufw" in out


def test_unexpected_error_maps_to_exit_code_one_without_leaking_details(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.fs.read_error = RuntimeError(_CF_TOKEN)
    code, _, err = _run(["status"], host=host)
    assert code == 1
    assert "RuntimeError" in err
    assert _CF_TOKEN not in err


@pytest.mark.parametrize(
    "argv",
    [
        ["uninstall"],
        ["purge-cloud", "--zone", "example.com"],
        ["cleanup-partial"],
    ],
)
def test_destructive_commands_refuse_without_confirmation(tmp_path: Path, argv: list[str]) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(argv, host=host)
    assert code == 2
    assert out == ""
    assert "需要在终端中确认" in err
    assert host.calls.entries == []
