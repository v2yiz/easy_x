"""Tests for the server-hosted Mihomo rule-set mirror and its refresh command."""

import json
import re
from io import StringIO
from pathlib import Path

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

    # 订阅产物按户落在 users/<username_lower>/ 下，规则集镜像目录与它正交。
    mihomo = (host.paths.user_subscriptions_dir / "alice" / "mihomo.yaml").read_text(
        encoding="utf-8"
    )
    state = host.state_store.load_state()
    segment = ruleset_mirror_segment(state.owner_token.reveal())
    assert f"https://sub.example.com/ruleset/{segment}/geosite-cn.mrs" in mihomo
    assert "meta-rules-dat" not in mihomo
    assert "anti-ad.net" not in mihomo
    assert f"https://sub.example.com/ruleset/{segment}/ads-antiad.mrs" in mihomo

    service = (host.paths.systemd_dir / "easy_x-ruleset-refresh.service").read_text(
        encoding="utf-8"
    )
    assert "refresh-rulesets" in service
    timer = (host.paths.systemd_dir / "easy_x-ruleset-refresh.timer").read_text(encoding="utf-8")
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

    host.http.override = {"meta-rules-dat": 500, "anti-ad.net": 500}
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
    assert {entry["name"] for entry in payload["failed"]} == {r.name for r in REMOTE_RULESETS}


def test_remote_rulesets_size_limits_match_mihomo_template() -> None:
    template_path = (
        Path(__file__).resolve().parents[2] / "src" / "easy_x" / "templates" / "mihomo.yaml"
    )
    text = template_path.read_text(encoding="utf-8")
    in_providers = False
    current: str | None = None
    template_limits: dict[str, int] = {}
    for raw in text.splitlines():
        if re.match(r"^rule-providers:\s*$", raw):
            in_providers = True
            continue
        if not in_providers:
            continue
        if raw and not raw[0].isspace() and not raw.startswith("#"):
            break
        provider_match = re.match(r"^\s{2,4}([a-z0-9-]+):\s*$", raw)
        if provider_match:
            current = provider_match.group(1)
            continue
        limit_match = re.match(r"^\s+size-limit:\s*(\d+)", raw)
        if current and limit_match:
            template_limits[current] = int(limit_match.group(1))

    for ruleset in REMOTE_RULESETS:
        assert ruleset.name in template_limits, f"missing size-limit for {ruleset.name}"
        assert ruleset.size_limit == template_limits[ruleset.name], (
            f"{ruleset.name}: REMOTE_RULESETS.size_limit={ruleset.size_limit} "
            f"!= mihomo.yaml size-limit={template_limits[ruleset.name]}"
        )


def test_refresh_rule_sets_rejects_oversize_payload(tmp_path) -> None:
    host = _Host(tmp_path)
    oversize = max(r.size_limit for r in REMOTE_RULESETS) + 1
    host.http.ruleset_body = _MAGIC + b"x" * (oversize - len(_MAGIC))
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == ()
    assert {name for name, _ in result.failed} == {r.name for r in REMOTE_RULESETS}


def test_refresh_rule_sets_enforces_per_set_size_limit(tmp_path) -> None:
    host = _Host(tmp_path)
    # 总长 1 MiB + 1：1 MiB 上限的规则集必须拒绝，8 MiB 的 geosite-cn 与
    # ads-antiad 通过。
    one_mib_plus_one = 1048576 + 1
    host.http.ruleset_body = _MAGIC + b"x" * (one_mib_plus_one - len(_MAGIC))
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == (
        "geosite-cn",
        "ads-antiad",
    )
    assert {name for name, _ in result.failed} == {
        r.name for r in REMOTE_RULESETS if r.size_limit <= one_mib_plus_one
    }
    assert all("超过模板 size-limit" in reason for _, reason in result.failed)

    # 最小上限仍是 1 MiB，恰好 1 MiB 的载荷必须全部接受（边界值本身接受）。
    assert min(r.size_limit for r in REMOTE_RULESETS) >= 1048576
    host.http.ruleset_body = _MAGIC + b"x" * (1048576 - len(_MAGIC))
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == tuple(r.name for r in REMOTE_RULESETS)
    assert result.failed == ()

    # 8 MiB 恰好是 geosite-cn 与 ads-antiad 的上界，必须接受。
    eight_mib = 8 * 1048576
    host.http.ruleset_body = _MAGIC + b"x" * (eight_mib - len(_MAGIC))
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == tuple(r.name for r in REMOTE_RULESETS if r.size_limit >= eight_mib)
    assert {name for name, _ in result.failed} == {
        r.name for r in REMOTE_RULESETS if r.size_limit < eight_mib
    }

    # 8 MiB + 1：两个 8 MiB 规则集都超限（FlClash/Concord 的 MRS 解压窗口也是这个上限）。
    host.http.ruleset_body = _MAGIC + b"x" * (eight_mib + 1 - len(_MAGIC))
    result = rulesets.refresh_rule_sets(host.container)
    assert result.updated == ()
    assert {name for name, _ in result.failed} == {r.name for r in REMOTE_RULESETS}


def test_ads_antiad_size_limit_covers_upstream_mrs_zstd_window() -> None:
    # FlClash/Concord 同时把 size-limit 用作 MRS 解压窗口上限；anti-AD 上游帧窗口
    # 为 8 MiB（与 geosite-cn 相同），不能按 0.85 MiB 的压缩体积收紧到 2 MiB。
    limits = {r.name: r.size_limit for r in REMOTE_RULESETS}
    assert limits["ads-antiad"] == limits["geosite-cn"] == 8 * 1048576
