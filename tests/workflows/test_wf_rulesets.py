"""Tests for the server-hosted Mihomo rule-set mirror and its refresh command."""

import json
from io import StringIO

from easy_x.cli.app import main
from easy_x.domain.rulesets import REMOTE_RULESETS, ruleset_mirror_segment
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import lifecycle, rulesets
from tests.workflows.support import _Host, _install

_MAGIC = b"\x28\xb5\x2f\xfd"


def test_install_mirrors_rule_sets_and_enables_daily_refresh(tmp_path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY)

    directory = host.paths.subscription_dir / "ruleset"
    for ruleset in REMOTE_RULESETS:
        assert (directory / f"{ruleset.name}.mrs").read_bytes().startswith(_MAGIC)
    assert not any("规则集镜像" in warning for warning in result.warnings)
    assert (directory, 0o755) in host.store.chmod_calls

    mihomo = (host.paths.subscription_dir / "mihomo.yaml").read_text(encoding="utf-8")
    state = host.state_store.load_state()
    segment = ruleset_mirror_segment(state.owner_token.reveal())
    assert f"https://sub.example.com/ruleset/{segment}/geosite-cn.mrs" in mihomo
    assert "meta-rules-dat" not in mihomo

    service = (host.paths.systemd_dir / "easy_x-ruleset-refresh.service").read_text(
        encoding="utf-8"
    )
    assert "refresh-rulesets" in service
    timer = (host.paths.systemd_dir / "easy_x-ruleset-refresh.timer").read_text(
        encoding="utf-8"
    )
    assert "OnCalendar=daily" in timer
    assert "OnBootSec=2min" in timer
    assert "RandomizedDelaySec=1h" in timer


def test_refresh_rule_sets_keeps_previous_snapshot_on_failure(tmp_path) -> None:
    host = _Host(tmp_path)
    directory = host.paths.subscription_dir / "ruleset"
    directory.mkdir(parents=True)
    sentinel = b"previous-good-snapshot"
    (directory / "geosite-cn.mrs").write_bytes(sentinel)

    host.http.override = {"geosite/cn.mrs": 500}
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == tuple(r.name for r in REMOTE_RULESETS if r.name != "geosite-cn")
    assert [name for name, _ in result.failed] == ["geosite-cn"]
    assert (directory / "geosite-cn.mrs").read_bytes() == sentinel

    host.http.override = None
    host.http.ruleset_body = b"<html>not an mrs</html>"
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == ()
    assert {name for name, _ in result.failed} == {r.name for r in REMOTE_RULESETS}
    assert (directory / "geosite-cn.mrs").read_bytes() == sentinel


def test_install_reports_a_rule_set_mirror_failure_as_a_warning(tmp_path) -> None:
    host = _Host(tmp_path)
    host.http.ruleset_body = b"<html>not an mrs</html>"
    result = _install(host, ProtocolId.REALITY)
    assert any("规则集镜像刷新失败" in warning for warning in result.warnings)
    assert not (host.paths.subscription_dir / "ruleset" / "geosite-cn.mrs").exists()


def test_apply_restores_missing_mirror_files_and_refresh_timer(tmp_path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    directory = host.paths.subscription_dir / "ruleset"
    for path in directory.iterdir():
        path.unlink()
    timer = host.paths.systemd_dir / "easy_x-ruleset-refresh.timer"
    timer.unlink()

    lifecycle.apply_local(host.container)

    assert len(list(directory.iterdir())) == len(REMOTE_RULESETS)
    assert timer.exists()


def test_refresh_rulesets_cli_reports_success_and_failure(tmp_path) -> None:
    host = _Host(tmp_path)
    out, err = StringIO(), StringIO()
    code = main(
        ["refresh-rulesets", "--json"],
        container=host.container,
        is_root=lambda: True,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue()
    assert json.loads(out.getvalue()) == {
        "updated": [r.name for r in REMOTE_RULESETS],
        "failed": [],
    }

    host.http.override = {"meta-rules-dat": 500}
    out, err = StringIO(), StringIO()
    code = main(
        ["refresh-rulesets", "--json"],
        container=host.container,
        is_root=lambda: True,
        stdout=out,
        stderr=err,
    )
    assert code == 5
    payload = json.loads(out.getvalue())
    assert payload["updated"] == []
    assert {entry["name"] for entry in payload["failed"]} == {
        r.name for r in REMOTE_RULESETS
    }
