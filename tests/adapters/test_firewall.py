"""Tests split from orig_adapters.py."""

import ipaddress
import json
from pathlib import Path

import pytest

from easy_x.adapters.firewall import UfwFirewallManager
from easy_x.adapters.fs import AtomicFileStore
from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
    ValidationError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _mode,
    _RecordingRunner,
    _table,
    _ufw_backend,
    _ufw_status,
    _UfwRule,
)


def test_ufw_disable_ipv6_replaces_and_appends(tmp_path: Path) -> None:
    config = tmp_path / "ufw"
    config.write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n', encoding="utf-8")
    store = AtomicFileStore()
    manager = UfwFirewallManager(_RecordingRunner(), store, config)
    manager.disable_ipv6()
    assert config.read_text(encoding="utf-8") == 'IPV6=no\nDEFAULT_INPUT_POLICY="DROP"\n'
    assert _mode(config) == 0o644
    fresh = tmp_path / "ufw-fresh"
    fresh.write_text('DEFAULT_OUTPUT_POLICY="ACCEPT"\n', encoding="utf-8")
    UfwFirewallManager(_RecordingRunner(), store, fresh).disable_ipv6()
    assert fresh.read_text(encoding="utf-8") == 'DEFAULT_OUTPUT_POLICY="ACCEPT"\nIPV6=no\n'


def test_ufw_snapshot_round_trip_restores_ipv6_and_state(tmp_path: Path) -> None:
    config = tmp_path / "ufw"
    config.write_text("IPV6=yes\n", encoding="utf-8")
    snapshot = tmp_path / "ufw-preinstall.snapshot.json"
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "verbose"): CommandResult(0, "Status: inactive\n", ""),
                ("ufw", "status", "numbered"): CommandResult(0, "Status: inactive\n", ""),
            }
        )
    )
    manager = UfwFirewallManager(runner, AtomicFileStore(), config)
    manager.save_preinstall_snapshot(snapshot)
    stored = json.loads(snapshot.read_text(encoding="utf-8"))
    assert stored["schema_version"] == 1
    assert stored["active"] is False
    assert stored["ufw_default_ipv6"] == "yes"
    assert _mode(snapshot) == 0o600
    manager.disable_ipv6()
    assert config.read_text(encoding="utf-8") == "IPV6=no\n"
    manager.validate_snapshot(snapshot)
    assert config.read_text(encoding="utf-8") == "IPV6=no\n"
    assert ("ufw", "--force", "disable") not in runner.calls


def test_ufw_snapshot_rejects_unknown_schema(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
    with pytest.raises(ConfigError, match="装前快照"):
        UfwFirewallManager(
            _RecordingRunner(), AtomicFileStore(), tmp_path / "ufw"
        ).validate_snapshot(snapshot)


def test_ufw_delete_stale_rules_deletes_by_rule_number(tmp_path: Path) -> None:
    status = _ufw_status(
        [
            (443, "Anywhere", "easy_x-managed"),
            (8443, "198.41.128.0/17", "easy_x-managed"),
            (10086, "Anywhere", "operator rule"),
        ]
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")
    manager.delete_stale_rules(only_port=8443)
    assert [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")] == [
        ("ufw", "--force", "delete", "2")
    ]

    reserved = _RecordingRunner(
        _table({("ufw", "status", "numbered"): CommandResult(0, status, "")})
    )
    UfwFirewallManager(reserved, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules(
        reserved_ports=(443,)
    )
    assert [call for call in reserved.calls if call[:3] == ("ufw", "--force", "delete")] == [
        ("ufw", "--force", "delete", "2")
    ]


def test_ufw_skips_ipv6_rules(tmp_path: Path) -> None:
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp (v6)               ALLOW IN    Anywhere (v6)              "
        "# easy_x-managed\n"
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")
    manager.delete_stale_rules()
    assert [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")] == []


def test_ufw_port_queries_read_only_tcp_rules(tmp_path: Path) -> None:
    """`/udp` 规则不算 TCP 放行/拒绝；无协议后缀的规则按 ufw 语义算 TCP。"""
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/udp                    ALLOW IN    Anywhere\n"
        "[ 2] 22/udp                     DENY IN     Anywhere                   "
        "# easy_x-managed\n"
        "[ 3] 443/tcp                    ALLOW IN    Anywhere\n"
        "[ 4] 22                         ALLOW IN    Anywhere\n"
        "[ 5] 51820/udp                  ALLOW IN    Anywhere                   "
        "# easy_x-managed\n"
        "[ 6] 9443/tcp                   ALLOW IN    Anywhere                   "
        "# easy_x-managed\n"
        "[ 7] 2222 on eth0               ALLOW IN    Anywhere\n"
        "[ 8] 51821/udp on eth0          ALLOW IN    Anywhere\n"
        "[ 9] 10.0.0.1 8081/tcp          ALLOW IN    Anywhere\n"
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    # 51820/51821 只有 UDP 放行：不算；22 与 `2222 on eth0` 无协议后缀：算 TCP；
    # `10.0.0.1 8081/tcp` 按目标地址限定规则解析并保留（不静默跳过）。
    assert manager.open_ports() == {443, 9443, 22, 2222, 8081}
    assert manager.managed_deny_ports() == set()
    assert manager.managed_allow_ports() == {9443}


def test_ufw_delete_stale_rules_removes_every_managed_rule(tmp_path: Path) -> None:
    rules: list[_UfwRule] = [
        (443, "Anywhere", "easy_x-managed"),
        (8443, "Anywhere", "easy_x-managed"),
    ]
    runner = _RecordingRunner(_ufw_backend(rules))
    UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()
    deletes = [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")]
    assert [call[3] for call in deletes] == ["2", "1"]
    assert rules == []


def test_ufw_delete_stale_rules_propagates_a_failing_delete(tmp_path: Path) -> None:
    status = _ufw_status([(443, "Anywhere", "easy_x-managed")])
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "numbered"): CommandResult(0, status, ""),
                ("ufw", "--force", "delete", "1"): CommandResult(1, "", "denied"),
            }
        )
    )
    with pytest.raises(ExternalCommandError):
        UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()


def test_ufw_delete_stale_rules_preserves_unmanaged_rules_on_the_same_port(
    tmp_path: Path,
) -> None:
    rules: list[_UfwRule] = [
        (443, "Anywhere", ""),
        (443, "198.41.128.0/17", "easy_x-managed"),
    ]
    runner = _RecordingRunner(_ufw_backend(rules))

    UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()

    assert rules == [(443, "Anywhere", "")]
    deletes = [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")]
    assert deletes == [("ufw", "--force", "delete", "2")]


def test_ufw_recover_corrupt_snapshot_keeps_the_original_bytes(tmp_path: Path) -> None:
    defaults = tmp_path / "ufw"
    defaults.write_text("IPV6=no\n", encoding="utf-8")
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{broken", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "verbose"): CommandResult(0, "Status: active\n", ""),
                ("ufw", "status", "numbered"): CommandResult(0, "", ""),
            }
        )
    )
    manager = UfwFirewallManager(runner, AtomicFileStore(), defaults)

    warning = manager.recover_corrupt_snapshot(snapshot, b"{broken")

    backup = Path(f"{snapshot}.invalid.bak")
    assert backup.read_text(encoding="utf-8") == "{broken"
    assert _mode(backup) == 0o600
    assert "已另存为" in warning
    manager.validate_snapshot(snapshot)


def test_ufw_recover_corrupt_snapshot_refuses_a_foreign_backup(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{broken", encoding="utf-8")
    backup = Path(f"{snapshot}.invalid.bak")
    backup.write_text("other bytes", encoding="utf-8")
    manager = UfwFirewallManager(_RecordingRunner(), AtomicFileStore(), tmp_path / "ufw")

    with pytest.raises(ConfigError, match="备份位已被占用"):
        manager.recover_corrupt_snapshot(snapshot, b"{broken")

    assert snapshot.read_text(encoding="utf-8") == "{broken"
    assert backup.read_text(encoding="utf-8") == "other bytes"


def test_ufw_rejects_invalid_port_and_cidr(tmp_path: Path) -> None:
    manager = UfwFirewallManager(_RecordingRunner(), AtomicFileStore(), tmp_path / "ufw")
    with pytest.raises(ValidationError):
        manager.allow_tcp_port(70000)
    with pytest.raises(ValidationError):
        manager.allow_tcp_port(443, from_cidr="1.2.3.4/33")


def test_ufw_allow_tcp_port_renders_the_exact_argv(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    manager.allow_tcp_port(443)

    assert runner.calls == [("ufw", "allow", "443/tcp", "comment", "easy_x-managed")]

    manager.allow_tcp_port(8443, from_cidr="198.51.100.7/24")

    assert runner.calls[-1] == (
        "ufw",
        "allow",
        "from",
        "198.51.100.0/24",
        "to",
        "any",
        "port",
        "8443",
        "proto",
        "tcp",
        "comment",
        "easy_x-managed",
    )


def test_ufw_deny_tcp_port_with_and_without_cidr(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    manager.deny_tcp_port(22)
    manager.deny_tcp_port(443, from_cidr="198.51.100.7/24")
    assert runner.calls == [
        ("ufw", "deny", "22/tcp", "comment", "easy_x-managed"),
        (
            "ufw",
            "deny",
            "from",
            "198.51.100.0/24",
            "to",
            "any",
            "port",
            "443",
            "proto",
            "tcp",
            "comment",
            "easy_x-managed",
        ),
    ]

    with pytest.raises(ValidationError):
        manager.deny_tcp_port(443, from_cidr="not-a-cidr")


def test_ufw_delete_stale_rules_include_deny_and_exclude_sources(tmp_path: Path) -> None:
    """exclude_sources 两侧规范化比较，且只保留 ALLOW，受管 DENY 一律清理。"""
    rules: list[_UfwRule] = [
        (443, "Anywhere", "easy_x-managed", "ALLOW"),
        (443, "104.16.0.0/13", "easy_x-managed", "ALLOW"),
        (443, "203.0.113.5", "easy_x-managed", "ALLOW"),
        (443, "104.16.0.0/13", "easy_x-managed", "DENY"),
        (443, "198.51.100.0/24", "easy_x-managed", "DENY"),
        (22, "Anywhere", "easy_x-managed", "ALLOW"),
    ]
    runner = _RecordingRunner(_ufw_backend(rules))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    manager.delete_stale_rules(
        only_port=443,
        include_deny=True,
        exclude_sources=("104.16.0.0/13", "203.0.113.5"),
    )

    assert rules == [
        (443, "104.16.0.0/13", "easy_x-managed", "ALLOW"),
        (443, "203.0.113.5", "easy_x-managed", "ALLOW"),
        (22, "Anywhere", "easy_x-managed", "ALLOW"),
    ]


def test_ufw_allow_sources_only_counts_global_allows(tmp_path: Path) -> None:
    """网卡限定放行不构成全局白名单证据（否则收敛会跳过写入，公网流量静默丢包）。"""
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp                    ALLOW IN    203.0.113.9                "
        "# easy_x-managed\n"
        "[ 2] 443/tcp on eth0            ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
        "[ 3] 443/tcp                    ALLOW IN    Anywhere                   "
        "# easy_x-managed\n"
        "[ 4] 443/tcp                    DENY IN     198.51.100.0/24            "
        "# easy_x-managed\n"
        "[ 5] 443/tcp                    ALLOW IN    192.0.2.0/24               "
        "# note (v6) ok\n"
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    assert manager.allow_sources(443) == {
        "203.0.113.9/32",
        "Anywhere",
        "192.0.2.0/24",
    }
    # 注释里出现 (v6) 不能把整条 IPv4 规则丢掉。
    with pytest.raises(ConfigError, match="192.0.2.0/24"):
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))

    # 只有网卡限定的白名单段时回读必须报缺：不能把 `on eth1` 当成全局放行。
    with pytest.raises(ConfigError, match="缺少放行段"):
        UfwFirewallManager(
            _RecordingRunner(
                _table(
                    {
                        ("ufw", "status", "numbered"): CommandResult(
                            0,
                            "Status: active\n\n"
                            "     To                         Action      From\n"
                            "     --                         ------      ----\n"
                            "[ 1] 443/tcp on eth1            ALLOW IN    104.16.0.0/13\n",
                            "",
                        )
                    }
                )
            ),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).verify_port_allowlist(443, ("104.16.0.0/13",))


def test_ufw_destination_scoped_rules_follow_the_host_address(tmp_path: Path) -> None:
    """`to <dest> port 443` 不能静默跳过：命中本机就是真实的绕过候选。"""
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 203.0.113.10 443/tcp       ALLOW IN    Anywhere\n"
        "[ 2] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    # 目标地址是别的机器：与本源站无关，不报。
    manager.assert_no_unmanaged_port_allows(
        443, allowed_sources=("104.16.0.0/13",), public_ipv4="203.0.113.5"
    )
    manager.verify_port_allowlist(443, ("104.16.0.0/13",), public_ipv4="203.0.113.5")
    # 目标地址就是本机：等价于全局放行 Anywhere，预检和回读都必须报。
    with pytest.raises(ConfigError, match="未受管.*ALLOW"):
        manager.assert_no_unmanaged_port_allows(
            443, allowed_sources=("104.16.0.0/13",), public_ipv4="203.0.113.10"
        )
    with pytest.raises(ConfigError, match="白名单之外的放行来源"):
        manager.verify_port_allowlist(443, ("104.16.0.0/13",), public_ipv4="203.0.113.10")


def test_ufw_destination_targets_without_protocol_or_port_are_parsed(tmp_path: Path) -> None:
    """`to <cidr> port 443`（无 `/tcp`）与 `to <ip>`（全端口）都是真实放行，不能漏检。"""
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 203.0.113.0/24 443         ALLOW IN    Anywhere\n"
        "[ 2] 203.0.113.10               ALLOW IN    Anywhere\n"
        "[ 3] 198.18.0.0/24/tcp         ALLOW IN    Anywhere\n"
        "[ 4] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    # 目标网段不含本机：与本源站无关。
    manager.assert_no_unmanaged_port_allows(
        443, allowed_sources=("104.16.0.0/13",), public_ipv4="198.51.100.9"
    )
    manager.verify_port_allowlist(443, ("104.16.0.0/13",), public_ipv4="198.51.100.9")
    for host in ("203.0.113.5", "203.0.113.10", "198.18.0.7"):
        with pytest.raises(ConfigError, match="未受管.*ALLOW"):
            manager.assert_no_unmanaged_port_allows(
                443, allowed_sources=("104.16.0.0/13",), public_ipv4=host
            )


def test_ufw_single_ip_deny_inside_a_segment_is_not_reported(tmp_path: Path) -> None:
    """段内单 IP 封禁（fail2ban）只丢一个边缘，不能把每次 apply 都变成致命错误。"""
    banned = str(ipaddress.ip_network("104.16.0.0/13")[100])
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        f"[ 1] 443/tcp                    DENY IN     {banned}\n"
        f"[ 2] Anywhere                   DENY IN     {banned}\n"
        "[ 3] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
    manager.verify_port_allowlist(443, ("104.16.0.0/13",))


def test_ufw_strips_log_markers_from_the_source_column(tmp_path: Path) -> None:
    """`(log)`/`(log-all)` 打在 From 列之后，不能被当成来源文本的一部分。"""
    for marker in ("(log)", "(log-all)"):
        status = (
            "Status: active\n"
            "\n"
            "     To                         Action      From\n"
            "     --                         ------      ----\n"
            "[ 1] 443/tcp                    ALLOW IN    104.16.0.0/13    "
            f"{marker}      # easy_x-managed\n"
        )
        manager = UfwFirewallManager(
            _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
            AtomicFileStore(),
            tmp_path / "ufw",
        )
        assert manager.allow_sources(443) == {"104.16.0.0/13"}
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))


def test_ufw_deny_over_a_whole_expected_segment_is_reported(tmp_path: Path) -> None:
    """超网 DENY 能整段掐断回源；单 IP 封禁（fail2ban）不应误报。"""
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp                    DENY IN     104.16.0.0/12\n"
        "[ 2] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    with pytest.raises(ConfigError, match="104.16.0.0/12"):
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
    with pytest.raises(ConfigError, match="104.16.0.0/12"):
        manager.verify_port_allowlist(443, ("104.16.0.0/13",))


def test_ufw_delete_stale_rules_rereads_after_a_concurrent_fail2ban_insert(
    tmp_path: Path,
) -> None:
    """fail2ban 的 `ufw insert 1` 让编号整体 +1：按旧快照删会误删 SSH 放行。"""
    rules: list[_UfwRule] = [
        (2222, "Anywhere", ""),
        (443, "Anywhere", "easy_x-managed"),
        (443, "198.51.100.0/24", "easy_x-managed"),
    ]
    injected = False
    deleted: list[str] = []

    def responder(argv: tuple[str, ...]) -> CommandResult:
        nonlocal injected
        if argv[:3] == ("ufw", "status", "numbered"):
            return CommandResult(0, _ufw_status(rules), "")
        if argv[:3] == ("ufw", "--force", "delete"):
            number = int(argv[3])
            deleted.append(str(number))
            del rules[number - 1]
            if not injected:
                injected = True
                rules.insert(0, (25, "198.51.100.7", "", "DENY"))
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    UfwFirewallManager(
        _RecordingRunner(responder), AtomicFileStore(), tmp_path / "ufw"
    ).delete_stale_rules()

    # 两条受管 443 规则都删干净了，SSH 放行与 fail2ban 封禁都还在。
    assert rules == [
        (25, "198.51.100.7", "", "DENY"),
        (2222, "Anywhere", ""),
    ]
    assert deleted == ["3", "3"]


def test_ufw_rejects_non_ipv4_cidr_inputs(tmp_path: Path) -> None:
    status = _ufw_status([(443, "104.16.0.0/13", "easy_x-managed", "ALLOW")])
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    for bad in ("", "Anywhere", "2001:db8::/32"):
        with pytest.raises(ValidationError):
            manager.delete_stale_rules(only_port=443, exclude_sources=(bad,))
        with pytest.raises(ValidationError):
            manager.assert_no_unmanaged_port_allows(443, allowed_sources=(bad,))
        with pytest.raises(ValidationError):
            manager.verify_port_allowlist(443, (bad,))


def test_ufw_assert_no_unmanaged_port_allows_and_status_states(tmp_path: Path) -> None:
    ok_status = _ufw_status(
        [
            (443, "104.16.0.0/13", "easy_x-managed", "ALLOW"),
            (443, "104.16.0.0/13", "", "ALLOW"),
            (443, "Anywhere", "easy_x-managed", "DENY"),
        ]
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, ok_status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))

    conflict_status = _ufw_status([(443, "Anywhere", "", "LIMIT")])
    with pytest.raises(ConfigError, match="未受管.*LIMIT"):
        UfwFirewallManager(
            _RecordingRunner(
                _table({("ufw", "status", "numbered"): CommandResult(0, conflict_status, "")})
            ),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))

    unmanaged_deny = _ufw_status([(443, "Anywhere", "", "DENY")])
    with pytest.raises(ConfigError, match="未受管.*DENY"):
        UfwFirewallManager(
            _RecordingRunner(
                _table({("ufw", "status", "numbered"): CommandResult(0, unmanaged_deny, "")})
            ),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))

    inactive = CommandResult(0, "Status: inactive\n", "")
    with pytest.raises(ConfigError, match="UFW 未启用.*easy_x init --force"):
        UfwFirewallManager(
            _RecordingRunner(_table({("ufw", "status", "numbered"): inactive})),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))

    unknown = CommandResult(0, "ERROR: problem running iptables\n", "")
    with pytest.raises(ConfigError, match="无法识别 ufw status numbered 状态头"):
        UfwFirewallManager(
            _RecordingRunner(_table({("ufw", "status", "numbered"): unknown})),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))


def test_ufw_verify_port_allowlist_checks_exact_match_and_denies(tmp_path: Path) -> None:
    # fail2ban 的整机封禁（To 列 Anywhere，无端口）与无注释的白名单段都不应触发误报。
    good = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] Anywhere                   DENY IN     198.51.100.7\n"
        "[ 2] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
        "[ 3] 443/tcp                    ALLOW IN    172.64.0.0/13\n"
    )
    UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, good, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    ).verify_port_allowlist(443, ("104.16.0.0/13", "172.64.0.0/13"))

    missing = _ufw_status([(443, "104.16.0.0/13", "easy_x-managed", "ALLOW")])
    with pytest.raises(ConfigError, match="sudo ufw allow 443/tcp comment easy_x-managed"):
        UfwFirewallManager(
            _RecordingRunner(
                _table({("ufw", "status", "numbered"): CommandResult(0, missing, "")})
            ),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).verify_port_allowlist(443, ("104.16.0.0/13", "172.64.0.0/13"))

    extra = _ufw_status(
        [
            (443, "104.16.0.0/13", "easy_x-managed", "ALLOW"),
            (443, "192.0.2.0/24", "", "LIMIT"),
        ]
    )
    with pytest.raises(ConfigError, match="白名单之外的放行来源.*192.0.2.0/24"):
        UfwFirewallManager(
            _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, extra, "")})),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).verify_port_allowlist(443, ("104.16.0.0/13",))

    unmanaged_deny = _ufw_status(
        [
            (443, "104.16.0.0/13", "easy_x-managed", "ALLOW"),
            (443, "104.16.0.0/13", "", "REJECT"),
        ]
    )
    with pytest.raises(ConfigError, match="阻断回源的 DENY/REJECT"):
        UfwFirewallManager(
            _RecordingRunner(
                _table({("ufw", "status", "numbered"): CommandResult(0, unmanaged_deny, "")})
            ),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).verify_port_allowlist(443, ("104.16.0.0/13",))

    inactive = CommandResult(0, "Status: inactive\n", "")
    with pytest.raises(ConfigError, match="UFW 未启用.*easy_x init --force"):
        UfwFirewallManager(
            _RecordingRunner(_table({("ufw", "status", "numbered"): inactive})),
            AtomicFileStore(),
            tmp_path / "ufw",
        ).verify_port_allowlist(443, ("104.16.0.0/13",))


@pytest.mark.parametrize(
    ("rule_line", "expected_source"),
    [
        ("[ 2] Anywhere                   ALLOW IN    198.51.100.10\n", "198.51.100.10/32"),
        ("[ 2] 80,443/tcp                 ALLOW IN    Anywhere\n", "Anywhere"),
        ("[ 2] 400:500/tcp                ALLOW IN    Anywhere\n", "Anywhere"),
    ],
)
def test_ufw_broad_targets_are_caught_by_preflight_and_verify(
    tmp_path: Path, rule_line: str, expected_source: str
) -> None:
    status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
        f"{rule_line}"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    with pytest.raises(ConfigError, match=expected_source):
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
    with pytest.raises(ConfigError, match=expected_source):
        manager.verify_port_allowlist(443, ("104.16.0.0/13",))


def test_ufw_broad_targets_ignore_app_profiles_udp_and_non_overlapping_ranges(
    tmp_path: Path,
) -> None:
    status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] OpenSSH                    ALLOW IN    Anywhere\n"
        "[ 2] 80,443/udp                 ALLOW IN    Anywhere\n"
        "[ 3] 8000:9000/tcp              ALLOW IN    Anywhere\n"
        "[ 4] Anywhere                   DENY IN     198.51.100.7\n"
        "[ 5] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
        "[ 6] Nginx Full                 ALLOW IN    Anywhere\n"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
    manager.verify_port_allowlist(443, ("104.16.0.0/13",))
    assert manager.open_ports() == {443}


@pytest.mark.parametrize(
    ("rule_line", "convergeable"),
    [
        # 受管注释只豁免 easy_x 自己会写的「精确单端口 + ALLOW/DENY」。
        (
            "[ 2] 443/tcp                    ALLOW IN    Anywhere                    "
            "# easy_x-managed\n",
            True,
        ),
        (
            "[ 2] 443/tcp                    DENY IN     Anywhere                    "
            "# easy_x-managed\n",
            True,
        ),
        # 宽目标 / 限速 / 拒绝形状没有清理路径：豁免它就是「装完才报错」或「假报收紧」。
        (
            "[ 2] Anywhere                   ALLOW IN    198.51.100.10               "
            "# easy_x-managed\n",
            False,
        ),
        (
            "[ 2] 443/tcp                    LIMIT IN    Anywhere                    "
            "# easy_x-managed\n",
            False,
        ),
        (
            "[ 2] 443/tcp                    REJECT IN   Anywhere                    "
            "# easy_x-managed\n",
            False,
        ),
    ],
)
def test_ufw_preflight_rejects_managed_shapes_it_cannot_converge(
    tmp_path: Path, rule_line: str, convergeable: bool
) -> None:
    """受管宽目标/限速/拒绝规则必须在零副作用的预检阶段失败，而不是留给回读。"""
    status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp                    ALLOW IN    104.16.0.0/13              "
        "# easy_x-managed\n"
        f"{rule_line}"
    )
    manager = UfwFirewallManager(
        _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")})),
        AtomicFileStore(),
        tmp_path / "ufw",
    )
    if convergeable:
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
        return
    with pytest.raises(ConfigError, match="无法自动收敛"):
        manager.assert_no_unmanaged_port_allows(443, allowed_sources=("104.16.0.0/13",))
