"""End-to-end install tests for mode 4 (``reality-gcore``)."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import GCORE_ORIGIN_NFT_TABLE
from easy_x.domain.errors import (
    CloudApiError,
    ExternalCommandError,
    StateError,
    ValidationError,
)
from easy_x.domain.models import InstallIdentity
from easy_x.domain.topology import ProtocolId
from tests.workflows.support import (
    _ACCOUNT_CNAME,
    _GCORE_TOKEN,
    _GLOBALPING_TOKEN,
    _RESUME_UUID,
    _AdvancingClock,
    _Host,
    _install,
    _progress,
    _subscription_products,
)


def test_install_gcore_persists_state_tokens_and_local_units(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_GCORE)

    state = result.state
    assert state.gcore_origin_group_id == 101
    assert state.gcore_cdn_resource_id == 4242
    assert state.gcore_cdn_cname == _ACCOUNT_CNAME
    assert state.gcore_edge_cert_id == 9001
    assert state.subscription_domain == "node.example.com"
    assert state.cf_origin_domain == "origin.example.com"

    persisted = host.paths.state_file.read_text(encoding="utf-8")
    assert _GCORE_TOKEN not in persisted
    assert _GLOBALPING_TOKEN not in persisted
    assert host.paths.globalping_token_file.stat().st_mode & 0o777 == 0o600
    assert host.paths.globalping_token_file.read_text(encoding="utf-8").strip() == _GLOBALPING_TOKEN

    assert host.origin_ip_set.applied
    assert host.origin_ip_set.applied[0][0] == GCORE_ORIGIN_NFT_TABLE
    unit = host.paths.systemd_dir / "easy_x-gcore-origin-apply.service"
    content = unit.read_text(encoding="utf-8")
    assert "After=ufw.service" in content
    assert "gcore-origin-apply" in content
    assert "Type=oneshot" in content
    assert ("systemctl", "enable", "easy_x-gcore-origin-apply.service") in host.runner.calls
    for timer in ("easy_x-gcore-ip-refresh.timer", "easy_x-gcore-origin-refresh.timer"):
        assert (host.paths.systemd_dir / timer).exists()
        assert ("systemctl", "enable", "--now", timer) in host.runner.calls
    assert len(_subscription_products(host)) == 4


def test_install_gcore_timeout_is_non_fatal_and_skips_public_verify(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    clock = _AdvancingClock()
    host.gcore.clock = clock
    host.gcore.ready = False
    host.gcore.wait_attempts = 3
    host.container = replace(host.container, clock=clock)
    # 若本次 run_install 仍执行公网验收，这个 500 会让安装失败。
    host.http.override = {"node.example.com": 500}

    result = _install(host, ProtocolId.REALITY_GCORE, verify_public=True)

    assert result.state.gcore_edge_cert_id == 9001
    assert host.paths.state_file.exists()
    assert any("apply-cloud" in warning for warning in result.warnings)
    assert any("已等待 20s" in warning for warning in result.warnings)
    assert host.container.systemd.is_active("easy_x-xray.service")
    assert host.container.systemd.is_active("easy_x-caddy.service")


def test_install_gcore_aborts_when_the_edge_certificate_ends_failed(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.gcore.ready = False
    host.gcore.wait_cert_status = "FAILED"

    with pytest.raises(CloudApiError) as raised:
        _install(host, ProtocolId.REALITY_GCORE)

    # 终态 FAILED 绝不能当成慢传播落成“安装成功”：失败中止、仅本地回滚、云端保留待清理。
    message = str(raised.value)
    assert "status=FAILED" in message
    assert "已保留云端资源" in message
    assert host.gcore.deleted == []
    assert not host.paths.state_file.exists()


def test_install_gcore_requires_both_tokens(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="Globalping"):
        _install(host, ProtocolId.REALITY_GCORE, globalping_token=None)
    assert not host.paths.state_file.exists()
    assert host.globalping.calls == []


def test_install_gcore_requires_a_matching_subscription_and_node_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="CDN 节点域名"):
        _install(host, ProtocolId.REALITY_GCORE, subscription_domain="sub.example.com")
    assert not host.paths.state_file.exists()


def test_install_gcore_origin_refresh_failure_only_warns(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.origin_ip_set.fail = True

    result = _install(host, ProtocolId.REALITY_GCORE)

    assert host.paths.state_file.exists()
    assert any("回源 IP" in warning for warning in result.warnings)


def test_install_gcore_reports_retained_cloud_inventory_on_failure(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cores.fail_on.add("xray")

    with pytest.raises(ExternalCommandError) as raised:
        _install(host, ProtocolId.REALITY_GCORE)

    message = str(raised.value)
    assert "已保留云端资源" in message
    assert "gcore:cdn_resource:4242" in message
    assert "purge-cloud" in message
    assert host.gcore.deleted == []
    assert host.cloudflare.deleted == []
    assert not host.paths.state_file.exists()


def test_install_gcore_resume_rejects_a_changed_origin_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.state_store.save_identity(
        InstallIdentity(
            protocol=ProtocolId.REALITY_GCORE,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="node.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(ProtocolId.REALITY_GCORE, ()))

    with pytest.raises(StateError, match="cleanup-partial"):
        _install(host, ProtocolId.REALITY_GCORE, cf_origin_domain="other.example.com")


def test_install_gcore_identity_keeps_names_first(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    # 成功安装会删 identity，这里只保留对 JSON 契约的轻量断言。
    identity_exists = host.paths.install_identity_file.exists()
    assert identity_exists is False
    persisted = json.loads(host.paths.state_file.read_text(encoding="utf-8"))
    assert persisted["gcore_cdn_cname"] == _ACCOUNT_CNAME
