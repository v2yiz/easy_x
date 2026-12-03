"""Uninstall tests for mode 4."""

from pathlib import Path

from easy_x.domain.models import SecretStr
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import uninstall
from tests.workflows.support import _GCORE_TOKEN, _Host, _install


def test_uninstall_gcore_cleans_cloud_and_local(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)

    report = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert report.cloud_errors == ()
    for label in (
        "gcore:cdn_resource:4242",
        "gcore:edge_cert:9001",
        "gcore:origin_group:101",
        "cloudflare:dns:origin.example.com",
        "cloudflare:dns:node.example.com",
        "cloudflare:dns:_acme-challenge.node.example.com",
    ):
        assert label in report.cloud_deleted
    assert host.gcore.deleted
    assert not host.paths.globalping_token_file.exists()
    assert not host.paths.gcore_cdn_ips_file.exists()
    assert not host.paths.state_file.exists()
    assert not (host.paths.etc_dir / "cloudflare.token").exists()
    assert not (host.paths.systemd_dir / "easy_x-gcore-ip-refresh.timer").exists()


def test_uninstall_gcore_survives_a_second_run_with_cloud_404(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.cloudflare.failures.add("delete_owned")
    first = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )
    assert first.cloud_errors
    assert host.paths.state_file.exists()

    host.cloudflare.failures.clear()
    second = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert second.cloud_errors == ()
    # 资源已在第一次删掉：第二次拿到 404，按已删处理。
    assert "gcore:cdn_resource:4242" in second.cloud_deleted
    assert not host.paths.state_file.exists()


def test_uninstall_gcore_without_a_token_keeps_state_for_retry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)

    report = uninstall.run_uninstall(host.container)

    assert any("EASY_X_GCORE_API_TOKEN" in error for error in report.cloud_errors)
    assert any("4242" in error for error in report.cloud_errors)
    assert host.gcore.deleted == []
    assert host.paths.state_file.exists()
    # 本地回滚仍必须执行：Globalping Token 已经删掉。
    assert not host.paths.globalping_token_file.exists()
