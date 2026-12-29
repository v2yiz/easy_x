"""Tests split from test_workflows_e2e.py."""

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.domain.constants import (
    CERTBOT_LINEAGE_DIRECT,
    CLOUDFLARE_ORIGIN_IPV4_CIDRS,
    ORIGIN_KEY_HEADER,
)
from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
    StateError,
    UserInputError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.models import (
    InstallIdentity,
    SecretStr,
    State,
    SubscriptionConfig,
    VlessXhttpNode,
)
from easy_x.domain.topology import ProtocolId, get_topology, required_listen_ports
from easy_x.workflows import (
    host_init,
    install,
    lifecycle,
    traffic_guard,
    uninstall,
)
from easy_x.workflows.journal import APPLICATION_STEP_ORDER
from easy_x.workflows.subscription_txn import publish_subscription_transaction
from tests.workflows.support import (
    _AWS_KEY,
    _AWS_SECRET,
    _CAMOUFLAGE_BYTES,
    _RESUME_UUID,
    _caddy_is_blocked,
    _Host,
    _init,
    _install,
    _progress,
    _request,
    _Skyline,
    _subscription_products,
    _xray_tags,
)


@pytest.mark.parametrize("protocol", list(ProtocolId))
def test_install_every_topology_end_to_end(tmp_path: Path, protocol: ProtocolId) -> None:
    host = _Host(tmp_path)
    result = _install(host, protocol)

    assert result.state.protocol is protocol
    assert result.state.tcp_acceleration == "bbr"
    persisted = json.loads(host.paths.state_file.read_text(encoding="utf-8"))
    assert persisted["protocol"] == protocol.value
    # 单用户（含未部署订阅的单 owner）沿用旧共享 UUID 不轮换，装完即为已迁移态。
    assert persisted["user_vless_uuids"] == {"alice": result.state.vless_uuid}
    assert State.from_json_dict(persisted).protocol is protocol
    assert host.paths.state_file.stat().st_mode & 0o777 == 0o600

    assert host.paths.caddy_config.exists()
    assert host.container.proxy_config_path(result.state).exists()
    assert _subscription_products(host) == [
        "users/alice/base64-all.txt",
        "users/alice/base64.txt",
        "users/alice/mihomo-all.yaml",
        "users/alice/mihomo.yaml",
    ]
    assert (host.paths.systemd_dir / "easy_x-caddy.service").exists()
    assert (host.paths.systemd_dir / host.container.proxy_unit(result.state)).exists()
    # 按用户计量的 60s 同步单元全拓扑安装并启用，漏装等于账本静默停摆。
    for unit in ("easy_x-user-traffic-sync.service", "easy_x-user-traffic-sync.timer"):
        assert (host.paths.systemd_dir / unit).exists()
    assert ("systemctl", "enable", "--now", "easy_x-user-traffic-sync.timer") in host.runner.calls
    if protocol is ProtocolId.REALITY_CLOUDFRONT:
        # 首次触发靠 OnBootSec；只有 OnUnitActiveSec 时该 timer 永不同期（service 从未激活）。
        guard_timer = (host.paths.systemd_dir / "easy_x-cdn-traffic-guard.timer").read_text(
            encoding="utf-8"
        )
        assert "OnBootSec=15s" in guard_timer
        assert "OnUnitActiveSec=15s" in guard_timer
        assert "AccuracySec=1s" in guard_timer

    apt_install = [
        call for call in host.runner.calls if call[:1] == ("apt-get",) and "install" in call
    ]
    assert len(apt_install) == 2
    baseline, application = apt_install
    assert {"curl", "openssl", "ufw", "iptables", "iproute2", "fail2ban"} <= set(baseline)
    assert "certbot" in application
    assert "openvpn" not in application
    assert "awscli" not in application
    if protocol is ProtocolId.REALITY_CLOUDFRONT:
        # 自动安装 AWS CLI v2 要用 gnupg 验签、unzip 解包（curl 已在基线清单内）。
        assert {"gnupg", "unzip"} <= set(application)
        assert {"gnupg", "unzip"}.isdisjoint(baseline)
    if protocol is ProtocolId.REALITY_CLOUDFRONT:
        calls = host.cloudfront.calls
        assert calls[0] == "ensure_cli_version:True"
        wait_idx = next(i for i, item in enumerate(calls) if item.startswith("wait_deployed:"))
        plan_idx = next(i for i, item in enumerate(calls) if item.startswith("free_plan:"))
        assert wait_idx < plan_idx
        assert any(item.startswith("aws:wafv2:") for item in result.retained_cloud_inventory)
    assert host.paths.host_init_marker_file.exists()

    fstab = (host.paths.etc_dir.parent / "fstab").read_text(encoding="utf-8")
    assert "/swapfile none swap sw 0 0" in fstab
    assert host.store.chmod_calls
    assert not host.paths.install_progress_file.exists()
    assert not host.paths.install_identity_file.exists()
    assert host.paths.ufw_snapshot_file.exists()

    written = b"".join(path.read_bytes() for path in host.root.rglob("*") if path.is_file())
    assert _AWS_SECRET.encode() not in written

    if get_topology(protocol).edge_guard == "origin_secret":
        probes = host.http.sub_probe_headers()
        assert probes
        for headers in probes:
            assert headers is not None and ORIGIN_KEY_HEADER in headers


def test_install_inherits_the_current_period_traffic_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":1050000000000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)

    # 卸载保留计量，同月重装必须直接落在熔断态，不能运行放行、订阅头却写满额。
    assert _caddy_is_blocked(host)
    assert any("熔断态发布" in warning for warning in result.warnings)
    assert any("已用 977.89 GB，上限 100 GB" in warning for warning in result.warnings)
    fields = dict(
        part.split("=", 1)
        for part in host.container.userinfo_file().read_text(encoding="utf-8").strip().split("; ")
    )
    assert int(fields["download"]) / int(fields["total"]) > 0.9


def test_install_blocks_an_over_limit_checkpoint_without_the_flag(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    # 半途中断或手工编辑会留下"已超额但 blocked 还没翻转"的检查点。
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":1060000000000,'
        '"last_uplink":0,"last_downlink":0,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)

    assert _caddy_is_blocked(host)
    assert any("熔断态发布" in warning for warning in result.warnings)


def test_install_fails_closed_on_a_corrupt_traffic_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)

    # 损坏的检查点必须立即隔离并按熔断态安装，不能留给 15 秒后的采样去补救。
    quarantined = host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid")
    assert quarantined.read_text(encoding="utf-8") == "{truncated"
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and not usage.enforced
    assert _caddy_is_blocked(host)
    assert _xray_tags(host) == ["vless-reality-in"]
    assert any("流量检查点已损坏" in warning for warning in result.warnings)


def test_install_ignores_a_traffic_checkpoint_from_another_month(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-04","used_bytes":1050000000000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)

    # 跨月的计量已失效：新装按未熔断发布，归零由 cdn-traffic-sync 负责。
    assert not _caddy_is_blocked(host)
    assert not any("熔断态发布" in warning for warning in result.warnings)
    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    assert "download=0;" in userinfo


def test_install_pure_reality_writes_only_its_own_surfaces(tmp_path: Path) -> None:
    host = _Host(tmp_path / "pure-reality")
    result = _install(host, ProtocolId.REALITY)

    state = result.state
    assert state.cf_node_domain is None
    assert state.cf_node_prefix is None
    assert state.origin_header_secret is None
    assert state.cf_origin_domain is None
    assert state.aws_cloudfront_distribution_id is None
    assert state.cdn_traffic_protection_gb is None
    assert state.cloudflare_transform_ruleset_id is None
    assert state.subscription_domain == "sub.example.com"
    assert state.subscription_config.cdn_edge_address is None

    assert host.cloudflare.calls.count("settings") == 0
    assert not any(call.startswith("transform_rule") for call in host.cloudflare.calls)
    assert not any(call.startswith("distribution") for call in host.cloudflare.calls)
    assert host.certbot.lineages["easy_x"].domains == ("direct.example.com",)
    assert host.certbot.lineages["easy_x-cdn"].domains == ("sub.example.com",)

    proxy_config = json.loads(host.container.proxy_config_path(state).read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in proxy_config["inbounds"]] == ["vless-reality-in"]

    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "https://direct.example.com:9443" in caddyfile
    assert "https://sub.example.com:9443" in caddyfile
    assert "X-Easy-X-Origin-Key" not in caddyfile
    assert "reverse_proxy" not in caddyfile
    assert caddyfile.count("bind 127.0.0.1") == 2
    probes = host.http.sub_probe_headers()
    assert probes
    assert all(headers is None for headers in probes)


def test_install_derives_edge_rules_per_topology(tmp_path: Path) -> None:
    host = _Host(tmp_path / "origin-rule")
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert host.cloudflare.calls.count("settings") == 1
    assert "transform_rule:node.example.com" in host.cloudflare.calls
    state = host.state_store.load_state()
    assert state.cloudflare_transform_ruleset_id == "ruleset-transform"
    assert state.cloudflare_transform_rule_id == "rule-transform"
    assert state.origin_header_secret is not None


def test_install_rejects_unsafe_cloudflare_preflight(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudflare.ssl_mode = "full"
    with pytest.raises(ConfigError):
        _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert not host.paths.state_file.exists()


def test_install_rolls_back_local_steps_without_touching_the_cloud(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cores.fail_on.add("xray")
    with pytest.raises(ExternalCommandError):
        _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert not host.paths.state_file.exists()
    assert not host.paths.install_progress_file.exists()
    assert not host.paths.install_identity_file.exists()
    assert host.certbot.deleted == [CERTBOT_LINEAGE_DIRECT]
    assert host.cloudflare.deleted == []
    assert host.cloudfront.deleted == []
    assert not host.paths.caddy_bin.exists()
    assert host.runner.count("sysctl", "-p") >= 1


def test_cleanup_partial_refuses_installed_nodes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ("ufw_snapshot",)))
    with pytest.raises(StateError):
        uninstall.run_cleanup_partial(host.container)


def test_cleanup_partial_reverts_only_the_interrupted_steps(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.camouflage_dir.mkdir(parents=True)
    (host.paths.camouflage_dir / "index.html").write_bytes(_CAMOUFLAGE_BYTES)
    (host.paths.camouflage_dir / "user-page.html").write_bytes(b"mine")
    manifest = {
        "schema_version": 1,
        "archetype": "studio",
        "files": [
            {
                "path": "index.html",
                "sha256": hashlib.sha256(_CAMOUFLAGE_BYTES).hexdigest(),
            }
        ],
    }
    host.store.write_atomic(
        host.paths.camouflage_manifest, json.dumps(manifest).encode("utf-8"), mode=0o600
    )
    host.store.write_atomic(host.paths.caddy_bin, b"binary", mode=0o755)
    steps = ("ufw_snapshot", "ipv4_bbr", "core_services", "camouflage")
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, steps))

    report = uninstall.run_cleanup_partial(host.container)

    assert report.reverted_steps == tuple(
        step for step in reversed(APPLICATION_STEP_ORDER) if step in steps
    )
    assert not (host.paths.camouflage_dir / "index.html").exists()
    assert (host.paths.camouflage_dir / "user-page.html").exists()
    assert not host.paths.caddy_bin.exists()
    assert not host.paths.install_progress_file.exists()


def test_install_repairs_incomplete_managed_camouflage_and_keeps_custom_site(
    tmp_path: Path,
) -> None:
    partial_host = _Host(tmp_path / "partial")
    partial_host.paths.camouflage_dir.mkdir(parents=True)
    (partial_host.paths.camouflage_dir / "index.html").write_bytes(b"<html>stale</html>\n")
    partial_manifest = {
        "schema_version": 1,
        "archetype": "studio",
        "files": [
            {"path": "index.html", "sha256": hashlib.sha256(b"<html>stale</html>\n").hexdigest()},
            {"path": "assets/site.css", "sha256": "deadbeef"},
        ],
    }
    partial_host.store.write_atomic(
        partial_host.paths.camouflage_manifest,
        json.dumps(partial_manifest).encode("utf-8"),
        mode=0o600,
    )

    _install(partial_host, ProtocolId.REALITY_CLOUDFLARE)

    for rel in ("index.html", "assets/site.css", "favicon.svg"):
        assert (partial_host.paths.camouflage_dir / rel).exists()

    custom_host = _Host(tmp_path / "custom")
    custom_host.paths.camouflage_dir.mkdir(parents=True)
    custom_index = b"<html>user custom site</html>\n"
    (custom_host.paths.camouflage_dir / "index.html").write_bytes(custom_index)

    _install(custom_host, ProtocolId.REALITY_CLOUDFLARE)

    assert (custom_host.paths.camouflage_dir / "index.html").read_bytes() == custom_index
    assert not custom_host.paths.camouflage_manifest.exists()


def test_install_resumes_a_crashed_identity(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="sub.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    result = _install(host, protocol)
    assert result.state.vless_uuid == _RESUME_UUID
    assert result.state.vless_path == "/resumed"


def test_cleanup_partial_reports_non_critical_failures(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.store.write_atomic(host.paths.caddy_bin, b"binary", mode=0o755)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ("core_services",)))
    host.runner.fail_matches.append("systemctl show -p LoadState")
    report = uninstall.run_cleanup_partial(host.container)
    assert report.reverted_steps == ("core_services",)
    assert {step for step, _ in report.non_critical_errors} == {"core_services"}
    assert not host.paths.caddy_bin.exists()


def test_install_enables_caddy_with_runtime_directory(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    _install(host, ProtocolId.REALITY_CLOUDFLARE)

    caddy_unit = (host.paths.systemd_dir / "easy_x-caddy.service").read_text(encoding="utf-8")
    assert "RuntimeDirectory=easy_x-caddy" in caddy_unit
    # 优雅关闭等长流，不设上限就只能等 systemd 的 90 秒 SIGKILL。
    assert "TimeoutStopSec=15" in caddy_unit
    assert ("systemctl", "enable", "--now", "easy_x-xray.service") in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-caddy.service") in host.runner.calls


@pytest.mark.parametrize("field", ["cf_origin_domain", "direct_domain"])
def test_install_cloudfront_rejects_subscription_domain_collisions(
    tmp_path: Path, field: str
) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="订阅域名"):
        _install(host, ProtocolId.REALITY_CLOUDFRONT, **{field: "sub.example.com"})
    assert host.cloudflare.calls == []
    assert not host.paths.install_progress_file.exists()


def test_install_rejects_a_subscription_domain_when_nothing_serves_it(
    tmp_path: Path,
) -> None:
    """入口就拒绝：否则会先签第二张证书，到写 state.json 时才回滚。"""
    host = _Host(tmp_path)
    _init(host)
    with pytest.raises(ValidationError, match="未部署订阅"):
        install.run_install(
            host.container,
            _request(
                ProtocolId.REALITY,
                deploy_subscription=False,
                subscription_domain="sub.example.com",
            ),
        )
    assert host.cloudflare.calls == []
    assert not host.paths.install_progress_file.exists()


def test_install_cloudfront_allows_direct_equal_to_origin(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFRONT, direct_domain="origin.example.com")
    assert result.state.direct_domain == "origin.example.com"
    assert result.state.cf_origin_domain == "origin.example.com"
    converged = lifecycle.apply_cloud(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert converged.subscription_domain == "sub.example.com"


def test_install_resume_rejects_changed_used_domains(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="sub.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    with pytest.raises(StateError, match="cleanup-partial"):
        _install(host, protocol, subscription_domain="other.example.com")


def test_install_resume_allows_a_cloudfront_node_domain_change(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="sub.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    result = _install(host, protocol, cf_node_domain="other-node.example.com")
    assert result.state.vless_uuid == _RESUME_UUID


def test_install_resume_rejects_enabling_the_subscription_halfway(tmp_path: Path) -> None:
    """首次选「不部署订阅」中断后续装改选部署：域名不在 identity 里，不算一致。"""
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))

    with pytest.raises(StateError, match="cleanup-partial"):
        _install(host, protocol)
    assert host.cloudflare.calls == []


def test_install_registers_and_uninstall_removes_the_probe_log_unit(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    content = unit.read_text(encoding="utf-8")
    assert "probe-log-apply" in content
    assert "After=ufw.service" in content
    assert ("systemctl", "enable", "easy_x-probe-log.service") in host.runner.calls

    uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert not unit.exists()


def test_install_rejects_an_ssh_port_migration_before_any_cloud_call(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.runner.enabled.add("ssh.socket")
    with pytest.raises(ConfigError, match="ssh.socket"):
        _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)
    assert host.cloudflare.calls == []
    assert not host.paths.install_progress_file.exists()


def test_install_migrates_a_non_socket_ssh_port(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)

    dropin = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    assert ("sshd", "-T") in host.runner.calls
    assert ("ufw", "allow", "22222/tcp", "comment", "easy_x-managed") in host.runner.calls
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    assert "port = 22222" in jail.read_text(encoding="utf-8")
    assert host.state_store.load_state().protocol is result.state.protocol
    assert host.paths.state_file.exists()


def test_install_rollback_keeps_the_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, ssh_port=22222)
    host.cores.fail_on.add("xray")

    with pytest.raises(ExternalCommandError):
        _install(host, ProtocolId.REALITY_CLOUDFRONT)

    dropin = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.exists()
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    assert host.runner.effective_ssh_port() == 22222
    assert host.paths.host_init_marker_file.exists()
    assert not host.paths.state_file.exists()
    assert not host.paths.install_progress_file.exists()


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"camouflage_seed": 0}, "camouflage_seed"),
        ({"scheduled_reboot_enabled": True, "scheduled_reboot_hour": 24}, "小时"),
        ({"aws_access_key_id": "   "}, "AWS"),
    ],
    ids=["camouflage-seed", "reboot-hour", "blank-aws-key"],
)
def test_install_rejects_invalid_static_arguments_before_touching_apt(
    tmp_path: Path, kwargs: dict[str, object], message: str
) -> None:
    host = _Host(tmp_path)

    with pytest.raises(ValidationError, match=message):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFRONT, **kwargs))

    assert not any(call[:1] == ("apt-get",) for call in host.runner.calls)


def test_install_rejects_an_undecodable_marker_and_force_can_rebuild_it(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.store.write_atomic(host.paths.host_init_marker_file, b"\xff\xfe{}", mode=0o600)

    with pytest.raises(StateError, match="初始化标记无效"):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    rebuilt = host_init.run_init(host.container, tcp_acceleration="bbr", force=True)

    assert rebuilt.status == "initialized"
    assert json.loads(host.paths.host_init_marker_file.read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "tcp_acceleration": "bbr",
        "ssh_port": None,
    }


def test_install_refuses_to_overwrite_an_installed_node(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    before = host.paths.state_file.read_bytes()

    with pytest.raises(StateError, match="已存在 state.json"):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    assert host.paths.state_file.read_bytes() == before


def test_install_refuses_a_sysctl_value_that_never_reached_the_runtime(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    host.runner.sysctl_runtime["net.ipv4.tcp_congestion_control"] = "cubic"

    with pytest.raises(ConfigError, match="sysctl 运行值 net.ipv4.tcp_congestion_control='cubic'"):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    assert not host.paths.state_file.exists()


def test_install_refuses_a_zone_apex_node_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="Zone 顶点"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, cf_node_domain="example.com"),
        )


def test_install_refuses_a_zone_apex_direct_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="Zone 顶点"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFRONT, direct_domain="example.com"),
        )


def test_install_auto_initializes_uninitialized_host_and_surfaces_skyline_warning(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]
    host.runner.listen_ports = set(required_listen_ports(ProtocolId.REALITY_CLOUDFLARE))

    result = install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "skyline"
    assert any("重启" in warning and "tcp-resume" in warning for warning in result.warnings)
    assert result.state.tcp_acceleration == "skyline"
    assert host.paths.state_file.exists()


def test_install_rejects_conflicting_init_options_on_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")

    with pytest.raises(UserInputError, match="已固定 TCP 加速模式"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, tcp_acceleration="skyline"),
        )

    with pytest.raises(UserInputError, match="SSH 端口参数与现有标记不一致") as excinfo:
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, ssh_port=22222),
        )

    assert "--force" not in str(excinfo.value)
    assert not host.paths.state_file.exists()


def test_install_reality_cloudflare_xray_wires_unit_caddy_check(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    sub_cfg = SubscriptionConfig(
        allowed_tokens={"alice": SecretStr("alice-token-1234")},
        nodes=(
            VlessXhttpNode(
                name="ext-xhttp",
                host="x.example.com",
                uuid=_RESUME_UUID,
                sni="x.example.com",
                path="/xhttp",
            ),
        ),
    )
    _install(
        host,
        ProtocolId.REALITY_CLOUDFLARE,
        subscription_config=sub_cfg,
    )

    unit_file = host.paths.systemd_dir / "easy_x-xray.service"
    assert unit_file.exists()
    unit_text = unit_file.read_text(encoding="utf-8")
    assert f"{host.paths.xray_bin} run -c {host.paths.xray_config}" in unit_text
    assert _subscription_products(host) == [
        "users/alice/base64-all.txt",
        "users/alice/base64.txt",
        "users/alice/mihomo-all.yaml",
        "users/alice/mihomo.yaml",
    ]
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "/singbox.json" not in caddyfile
    assert "/singbox-all.json" not in caddyfile
    assert "reverse_proxy h2c://127.0.0.1:10086" in caddyfile
    # 外部聚合节点照旧下发：sing-box 订阅下线不影响它进 Base64/Mihomo。
    alice_dir = host.paths.user_subscriptions_dir / "alice"
    base64_text = base64.b64decode((alice_dir / "base64.txt").read_bytes()).decode()
    assert "#ext-xhttp" in base64_text
    assert '- name: "ext-xhttp"' in (alice_dir / "mihomo.yaml").read_text(encoding="utf-8")
    check_calls = [
        call
        for call in host.runner.calls
        if Path(call[0]).name == "xray" and call[1:3] == ("run", "-test")
    ]
    # 服务端配置 1 次；订阅 0 次（sing-box 订阅与它的客户端校验已下线）。
    assert len(check_calls) == 1


def test_install_reality_cloudflare_xray_check_failure_aborts_and_rolls_back(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.runner.fail_matches.append("xray run -test")

    with pytest.raises(ConfigError, match="xray run -test"):
        _install(host, ProtocolId.REALITY_CLOUDFLARE)

    assert not host.paths.state_file.exists()
    assert not host.paths.xray_config.exists()
    assert not host.paths.xray_bin.exists()


def test_write_proxy_config_names_the_label_and_the_failing_command(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY)
    published = host.paths.xray_config.read_bytes()
    host.runner.fail_matches.append("xray run -test")

    with pytest.raises(ConfigError, match="Xray 服务端配置未通过 xray run -test 校验"):
        host.container.write_proxy_config(result.state)

    # dry-run 失败后不得发布未通过校验的配置。
    assert host.paths.xray_config.read_bytes() == published


def test_apply_local_removes_legacy_singbox_subscription_files(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    # 旧版本机残留：两份 sing-box 订阅与旧内核单元（单元只由卸载/回滚清理）。
    for name in ("singbox.json", "singbox-all.json"):
        (host.paths.subscription_dir / name).write_text("{}\n", encoding="utf-8")
    legacy_unit = host.paths.systemd_dir / "easy_x-singbox.service"
    legacy_unit.write_text("[Unit]\nDescription=legacy sing-box\n", encoding="utf-8")

    lifecycle.apply_local(host.container)

    assert _subscription_products(host) == [
        "users/alice/base64-all.txt",
        "users/alice/base64.txt",
        "users/alice/mihomo-all.yaml",
        "users/alice/mihomo.yaml",
    ]
    assert not (host.paths.subscription_dir / "singbox.json").exists()
    assert not (host.paths.subscription_dir / "singbox-all.json").exists()
    assert legacy_unit.exists()


def test_uninstall_removes_the_legacy_singbox_unit_and_binary_tree(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    legacy_unit = host.paths.systemd_dir / "easy_x-singbox.service"
    legacy_unit.write_text("[Unit]\nDescription=legacy sing-box\n", encoding="utf-8")
    legacy_dir = host.paths.etc_dir / "sing-box"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "sing-box").write_bytes(b"binary")

    uninstall.run_uninstall(host.container)

    assert not legacy_unit.exists()
    assert not legacy_dir.exists()


@pytest.mark.parametrize(
    ("protocol", "kwargs", "message"),
    [
        (ProtocolId.CLOUDFLARE, {"direct_domain": "direct.example.com"}, "直连域名"),
        (ProtocolId.CLOUDFLARE, {"direct_node_name": "direct-node"}, "直连节点名"),
        (ProtocolId.CLOUDFLARE, {"subscription_domain": "sub.example.com"}, "独立订阅域名"),
        (ProtocolId.CLOUDFLARE, {"cf_origin_domain": "origin.example.com"}, "回源域名"),
        (
            ProtocolId.REALITY_CLOUDFLARE,
            {"subscription_domain": "sub.example.com"},
            "独立订阅域名",
        ),
        (
            ProtocolId.REALITY_CLOUDFLARE,
            {"cf_origin_domain": "origin.example.com"},
            "回源域名",
        ),
    ],
)
def test_install_rejects_unexpected_topology_fields_before_host_init(
    tmp_path: Path, protocol: ProtocolId, kwargs: dict[str, object], message: str
) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match=message):
        install.run_install(host.container, _request(protocol, **kwargs))
    assert not host.paths.host_init_marker_file.exists()
    assert host.cloudflare.calls == []


def test_direct_lineage_domains_requires_cf_node_domain_for_pure_cloudflare() -> None:
    with pytest.raises(ValidationError, match="CDN 节点域名"):
        install.direct_lineage_domains(ProtocolId.CLOUDFLARE, None, None, cf_node_domain=None)
    assert install.direct_lineage_domains(
        ProtocolId.CLOUDFLARE, None, None, cf_node_domain="node.example.com"
    ) == ("node.example.com",)


def test_install_reloads_already_active_units_on_resume(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host)
    host.runner.active.update({"easy_x-xray.service", "easy_x-caddy.service"})
    host.runner.calls.clear()

    _install(host, ProtocolId.CLOUDFLARE)

    assert ("systemctl", "enable", "easy_x-xray.service") in host.runner.calls
    assert ("systemctl", "reload-or-restart", "easy_x-xray.service") in host.runner.calls
    assert ("systemctl", "enable", "easy_x-caddy.service") in host.runner.calls
    assert ("systemctl", "reload-or-restart", "easy_x-caddy.service") in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-xray.service") not in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-caddy.service") not in host.runner.calls


def test_first_publish_rollback_restores_the_files_and_leaves_caddy_alone(
    tmp_path: Path,
) -> None:
    """`reload_caddyfile=False` 的回滚不得补偿式 reload：此刻 Caddy 还从没起来过。

    `reload_caddy` 遇到未激活的 Caddy 会 `enable --now`，那就把“撤销一次发布”变成
    “启动一个跑旧配置的服务”。回滚只恢复文件。
    """
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    state = host.state_store.load_state()
    products_before = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    caddy_before = host.paths.caddy_config.read_bytes()
    reloads_before = host.runner.count(str(host.paths.caddy_bin), "reload")
    starts_before = host.runner.count("systemctl", "enable", "--now", "easy_x-caddy.service")
    # 验收看不到监听端口：产物与 Caddyfile 都已写入，失败点落在事务区内的验收。
    host.runner.listen_ports.clear()

    with pytest.raises(VerificationError):
        publish_subscription_transaction(host.container, state, reload_caddyfile=False)

    assert host.paths.caddy_config.read_bytes() == caddy_before
    assert products_before
    assert {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    } == products_before
    assert host.runner.count(str(host.paths.caddy_bin), "reload") == reloads_before
    assert (
        host.runner.count("systemctl", "enable", "--now", "easy_x-caddy.service") == starts_before
    )


def test_install_cloudfront_prepares_the_cli_after_host_init_and_surfaces_free_plan_error(
    tmp_path: Path,
) -> None:
    from easy_x.domain.errors import CloudApiError

    cli_host = _Host(tmp_path / "stale")
    cli_host.cloudfront.failures.add("cli_version")
    with pytest.raises(CloudApiError, match="cli version"):
        _install(cli_host, ProtocolId.REALITY_CLOUDFRONT)
    # 自动安装要改 apt 与 /usr/local，只能放在主机初始化之后、任何云端动作之前。
    assert cli_host.paths.host_init_marker_file.exists()
    assert any(call[:1] == ("apt-get",) for call in cli_host.runner.calls)
    assert not cli_host.paths.state_file.exists()

    plan_host = _Host(tmp_path / "plan")
    plan_host.cloudfront.failures.add("free_plan")
    with pytest.raises(CloudApiError, match="free plan") as excinfo:
        _install(plan_host, ProtocolId.REALITY_CLOUDFRONT)
    assert "aws:cloudfront:" in str(excinfo.value)
    assert not plan_host.paths.state_file.exists()


def test_install_cloudflare_mode_restricts_443_to_origin_allowlist_and_ipv4_bind(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _init(host)
    host.runner.listen_ports = set(required_listen_ports(ProtocolId.CLOUDFLARE))
    steps: list[str] = []

    install.run_install(
        host.container,
        _request(ProtocolId.CLOUDFLARE),
        on_step=steps.append,
    )

    assert 443 not in host.runner.ufw_rules
    assert {(port, action, source) for port, action, source, _ in host.runner.ufw_scoped_rules} == {
        (443, "ALLOW", cidr) for cidr in CLOUDFLARE_ORIGIN_IPV4_CIDRS
    }
    assert "已完成：防火墙 443 已收紧至 Cloudflare 回源段" in steps
    assert "已完成：防火墙 443 放行" not in steps
    assert "\tbind 0.0.0.0\n" in host.paths.caddy_config.read_text(encoding="utf-8")


@pytest.mark.parametrize("action", ["ALLOW", "DENY"])
def test_install_cloudflare_aborts_before_cloud_or_certbot_on_unmanaged_443(
    tmp_path: Path, action: str
) -> None:
    host = _Host(tmp_path)
    _init(host)
    host.runner.ufw_scoped_rules.append((443, action, "Anywhere", ""))

    with pytest.raises(ConfigError, match="未受管"):
        install.run_install(host.container, _request(ProtocolId.CLOUDFLARE))

    assert host.cloudflare.calls == []
    assert host.certbot.lineages == {}
    assert not host.paths.install_progress_file.exists()
