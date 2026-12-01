"""Tests split from test_workflows_e2e.py."""

import json
from pathlib import Path

import pytest

from easy_x.domain.errors import (
    ConfigError,
)
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import (
    host_init,
    install,
    lifecycle,
)
from tests.workflows.support import (
    _ALICE_TOKEN,
    _OWNER_TOKEN,
    _Host,
    _install,
    _request,
)


def test_status_and_show_are_masked(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    status = lifecycle.get_status(host.container)
    assert status.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert status.caddy_service_active is True
    masked = json.dumps(status.masked_state, ensure_ascii=False)
    assert _OWNER_TOKEN not in masked
    assert _ALICE_TOKEN not in masked
    show = lifecycle.get_show_info(host.container)
    assert show.subscription_urls["alice"].endswith(f"token={_ALICE_TOKEN}")
    assert show.node_uris


def test_require_initialized_reports_a_drifted_invariant_with_the_force_hint(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    (host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf").unlink()

    with pytest.raises(ConfigError) as excinfo:
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    message = str(excinfo.value)
    assert message.startswith("服务器初始化校验失败：Fail2ban jail")
    assert message.endswith("请执行 sudo easy_x init --force 修复后重试")
    assert not host.paths.state_file.exists()


def test_require_initialized_follows_ufw_on_an_upper_case_ipv6_value(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    defaults = host.root / "etc" / "default" / "ufw"
    policies = (
        'DEFAULT_INPUT_POLICY="DROP"\n'
        'DEFAULT_OUTPUT_POLICY="ACCEPT"\n'
        'DEFAULT_FORWARD_POLICY="DROP"\n'
    )
    defaults.write_text(f'{policies}IPV6="NO"\n', encoding="utf-8")

    assert host_init.require_initialized(host.container).tcp_acceleration == "bbr"

    defaults.write_text(f"{policies}IPV6=yes\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="IPv6"):
        host_init.require_initialized(host.container)


def test_require_initialized_accepts_a_lower_case_sshd_port_keyword(tmp_path: Path) -> None:
    """sshd keywords are case-insensitive, so a hand-edited ``port 22222`` still counts."""
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.write_text("port 22222\n", encoding="utf-8")

    assert host_init.require_initialized(host.container).ssh_port == 22222


def test_require_initialized_rejects_a_missing_ufw_default_policy(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    defaults = host.root / "etc" / "default" / "ufw"
    defaults.write_text('IPV6="NO"\n', encoding="utf-8")

    with pytest.raises(ConfigError, match="DEFAULT_INPUT_POLICY"):
        host_init.require_initialized(host.container)


def test_pure_reality_status_and_show_stay_single_link(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    status = lifecycle.get_status(host.container)
    assert status.protocol is ProtocolId.REALITY
    assert status.traffic_usage is None
    assert "cf_node_domain" not in status.masked_state
    assert "cf_node_prefix" not in status.masked_state
    show = lifecycle.get_show_info(host.container)
    assert show.subscription_urls == {
        "alice": f"https://sub.example.com/subscribe?token={_ALICE_TOKEN}"
    }
    assert len(show.node_uris) == 1
    assert show.node_uris[0].startswith("vless://")
    assert "direct.example.com" in show.node_uris[0]
