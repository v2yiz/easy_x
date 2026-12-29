"""Tests split from test_workflows_e2e.py."""

from pathlib import Path

from easy_x.domain.models import (
    SecretStr,
)
from easy_x.domain.topology import ProtocolId
from easy_x.ports.cloud import (
    DnsRecord,
)
from easy_x.workflows import (
    uninstall,
)
from tests.workflows.support import (
    _AWS_KEY,
    _AWS_SECRET,
    _Host,
    _install,
)


def test_uninstall_cleans_cloud_then_local(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert (host.paths.systemd_dir / "easy_x-user-traffic-sync.timer").exists()
    assert (host.paths.systemd_dir / "easy_x-user-traffic-sync.service").exists()
    host.cloudfront.calls.clear()
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    # uninstall 只保下限：不跟随最新，CLI 准备先于任何 AWS 业务调用。
    assert host.cloudfront.calls[0] == "ensure_cli_version:False"
    assert report.cloud_errors == ()
    assert any(entry.startswith("cloudflare:dns:") for entry in report.cloud_deleted)
    assert any(entry.startswith("aws:cloudfront:") for entry in report.cloud_deleted)
    assert not host.paths.state_file.exists()
    assert not (host.paths.etc_dir / "cloudflare.token").exists()
    assert not (host.paths.systemd_dir / "easy_x-caddy.service").exists()
    assert not (host.paths.systemd_dir / "easy_x-user-traffic-sync.timer").exists()
    assert not (host.paths.systemd_dir / "easy_x-user-traffic-sync.service").exists()
    assert host.certbot.lineages == {}
    # Caddy 停用等的是它的优雅关闭：1 分钟不够（见单元的 TimeoutStopSec）。
    stop_timeout = host.runner.timeout_for("systemctl", "disable", "--now", "easy_x-caddy.service")
    assert stop_timeout is not None and stop_timeout > 90


def test_uninstall_keeps_state_when_cloud_cleanup_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudflare.failures.add("delete_owned")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.cloud_errors
    assert host.paths.state_file.exists()
    assert (host.paths.etc_dir / "cloudflare.token").exists()


def test_uninstall_still_deletes_the_certificate_when_the_distribution_fails(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudfront.failures.add("distribution")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert any(entry.startswith("aws:cloudfront:") for entry in report.cloud_errors)
    assert any(entry.startswith("aws:acm:") for entry in report.cloud_deleted)
    assert host.paths.state_file.exists()


def test_uninstall_keeps_reverting_after_a_rollback_step_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.runner.fail_matches.append("iptables -t mangle")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert [step for step, _ in report.local_rollback.non_critical_errors] == ["mangle"]
    # mangle 之后的步骤照样跑完：probe-log 单元与 443 规则都被清掉。
    assert "probe_log" in report.local_rollback.reverted_steps
    assert "ufw_rules" in report.local_rollback.reverted_steps
    assert not (host.paths.systemd_dir / "easy_x-probe-log.service").exists()
    assert 443 not in host.runner.ufw_rules
    # 有步骤失败就保留状态文件，修好后重跑即可重试。
    assert host.paths.state_file.exists()
    assert host.paths.host_init_marker_file.exists()


def test_uninstall_deletes_the_direct_domain_record(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert "direct.example.com" in host.cloudflare.records
    report = uninstall.run_uninstall(host.container)
    assert report.cloud_errors == ()
    assert "cloudflare:dns:direct.example.com" in report.cloud_deleted
    assert "direct.example.com" not in host.cloudflare.records


def test_uninstall_cloudfront_keeps_the_unused_node_domain_records(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    for name in ("node.example.com", "app.node.example.com"):
        host.cloudflare.records[name] = DnsRecord(
            id=f"rec-{name}",
            record_type="A",
            name=name,
            content="203.0.113.77",
            proxied=False,
            ttl=1,
            comment="easy_x",
        )
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.cloud_errors == ()
    assert "cloudflare:dns:origin.example.com" in report.cloud_deleted
    assert "cloudflare:dns:node.example.com" not in report.cloud_deleted
    assert "cloudflare:dns:app.node.example.com" not in report.cloud_deleted


def test_uninstall_reality_cloudflare_still_deletes_the_node_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    report = uninstall.run_uninstall(host.container)
    assert report.cloud_errors == ()
    assert "cloudflare:dns:node.example.com" in report.cloud_deleted


def test_uninstall_keeps_every_host_initialization_artifact(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)
    tuning = host.root / "etc" / "sysctl.d" / "99-easy_x.conf"
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    marker_before = host.paths.host_init_marker_file.read_bytes()
    snapshot_before = host.paths.ufw_snapshot_file.read_bytes()
    assert tuning.exists() and jail.exists() and drop_in.exists()

    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert report.cloud_errors == ()
    assert not host.paths.state_file.exists()
    assert tuning.exists() and jail.exists() and drop_in.exists()
    assert host.paths.host_init_marker_file.read_bytes() == marker_before
    assert host.paths.ufw_snapshot_file.read_bytes() == snapshot_before
    assert 443 not in host.runner.ufw_rules
    assert 22222 in host.runner.ufw_rules
    assert "port = 22222" in jail.read_text(encoding="utf-8")


def test_uninstall_keeps_removing_units_after_one_removal_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    probe_unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    host.runner.fail_matches.append("disable --now easy_x-cdn-traffic-guard.timer")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert [step for step, _ in report.local_rollback.non_critical_errors] == ["maintenance_timers"]
    assert not probe_unit.exists()
    # 有步骤失败就保留状态文件：修好后重跑仍能重试剩下的清理。
    assert host.paths.state_file.exists()


def test_uninstall_keeps_the_cdn_traffic_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":123,'
        '"last_uplink":0,"last_downlink":0,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )

    uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert host.paths.traffic_state_file.exists()


def test_uninstall_keeps_the_user_traffic_ledger(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    ledger = (
        '{"period":"2026-05","schema_version":1,"updated_at":"2026-05-01T00:00:00Z",'
        '"users":{},"xray_invocation_id":"invocation-1"}\n'
    )
    host.paths.user_traffic_file.write_text(ledger, encoding="utf-8")

    report = uninstall.run_uninstall(host.container)

    assert report.cloud_errors == ()
    assert not host.paths.state_file.exists()
    assert host.paths.user_traffic_file.read_text(encoding="utf-8") == ledger


def test_uninstall_pure_reality_scopes_dns_and_lineages(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    report = uninstall.run_uninstall(host.container)
    assert report.cloud_errors == ()
    assert sorted(report.cloud_deleted) == [
        "cloudflare:dns:direct.example.com",
        "cloudflare:dns:sub.example.com",
    ]
    assert not any(entry.startswith("cloudflare:ruleset") for entry in report.cloud_deleted)
    assert host.certbot.lineages == {}
    assert not host.paths.state_file.exists()


def test_uninstall_cloudflare_removes_origin_allowlist_and_managed_deny_keeping_ssh(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.CLOUDFLARE, ssh_port=22222)
    host.runner.ufw_scoped_rules.append((443, "DENY", "198.51.100.0/24", "easy_x-managed"))

    report = uninstall.run_uninstall(host.container)

    assert report.cloud_errors == ()
    assert host.runner.ufw_scoped_rules == []
    assert 22222 in host.runner.ufw_rules
