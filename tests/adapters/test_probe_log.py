"""Tests split from orig_adapters.py."""

from pathlib import Path

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.probe_log import (
    PROBE_LOG_DROPIN_NAME,
    ProbeLogManager,
    analyze_probe_logs,
)
from easy_x.domain.errors import (
    ExternalCommandError,
    ValidationError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _RENDERED_PROBE_RULE,
    _mode,
    _RecordingRunner,
    _table,
)


def test_probe_log_rule_matching_uses_token_boundaries() -> None:
    assert ProbeLogManager.is_owned_rule_line(_RENDERED_PROBE_RULE)
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace("--dport 443", "--dport 4430")
    )
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace("-A INPUT", "-A OUTPUT")
    )
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace('--log-prefix "GFW_CHK: "', '--log-prefix "OTHER: "')
    )


def test_probe_log_install_writes_dropin_and_rule(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    runner = _RecordingRunner(
        _table({("iptables", "-w", "5", "-S", "INPUT"): CommandResult(0, "", "")})
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).install()
    dropin = journald / PROBE_LOG_DROPIN_NAME
    assert dropin.read_text(encoding="utf-8") == "[Journal]\nMaxRetentionSec=30day\n"
    assert _mode(dropin) == 0o644
    assert runner.calls[0] == ("systemctl", "restart", "systemd-journald")
    assert runner.calls[1] == ("iptables", "-w", "5", "-S", "INPUT")
    assert runner.calls[2] == (
        "iptables",
        "-w",
        "5",
        "-I",
        "INPUT",
        "1",
        "!",
        "-i",
        "lo",
        "-p",
        "tcp",
        "--dport",
        "443",
        "--syn",
        "-m",
        "hashlimit",
        "--hashlimit-upto",
        "10/min",
        "--hashlimit-burst",
        "20",
        "--hashlimit-mode",
        "srcip",
        "--hashlimit-name",
        "easy_x_probe",
        "-j",
        "LOG",
        "--log-prefix",
        "GFW_CHK: ",
    )


def test_probe_log_replaces_the_global_limit_rule_on_upgrade(tmp_path: Path) -> None:
    """旧版全局 `-m limit` 形状必须整条换成按源限速，否则升级后仍然丢回源 SYN。"""
    legacy = (
        "-A INPUT ! -i lo -p tcp -m tcp --dport 443 --tcp-flags FIN,SYN,RST,ACK SYN "
        '-m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "GFW_CHK: "'
    )
    runner = _RecordingRunner(
        _table({("iptables", "-w", "5", "-S", "INPUT"): CommandResult(0, legacy + "\n", "")})
    )

    ProbeLogManager(runner, AtomicFileStore(), tmp_path / "journald.conf.d").install()

    deletes = [
        call for call in runner.calls if call[:5] == ("iptables", "-w", "5", "-D", "INPUT")
    ]
    inserts = [
        call for call in runner.calls if call[:5] == ("iptables", "-w", "5", "-I", "INPUT")
    ]
    assert len(deletes) == 1
    assert "hashlimit" not in deletes[0]
    assert len(inserts) == 1
    assert "hashlimit" in inserts[0]


def test_probe_log_install_is_idempotent(tmp_path: Path) -> None:
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), tmp_path / "journald.conf.d").install()
    assert ("iptables", "-w", "5", "-S", "INPUT") in runner.calls
    assert not any(call[:4] == ("iptables", "-w", "5", "-I") for call in runner.calls)


def test_probe_log_remove_deletes_rules_and_dropin(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    journald.mkdir()
    (journald / PROBE_LOG_DROPIN_NAME).write_text("[Journal]\n", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).remove()
    assert runner.calls[0] == ("iptables", "-w", "5", "-S", "INPUT")
    assert runner.calls[1][:5] == ("iptables", "-w", "5", "-D", "INPUT")
    assert runner.calls[1][5:] == (
        "!",
        "-i",
        "lo",
        "-p",
        "tcp",
        "-m",
        "tcp",
        "--dport",
        "443",
        "--tcp-flags",
        "FIN,SYN,RST,ACK",
        "SYN",
        "-m",
        "hashlimit",
        "--hashlimit-upto",
        "10/min",
        "--hashlimit-burst",
        "20",
        "--hashlimit-mode",
        "srcip",
        "--hashlimit-name",
        "easy_x_probe",
        "-j",
        "LOG",
        "--log-prefix",
        "GFW_CHK: ",
    )
    assert runner.calls[2] == ("systemctl", "restart", "systemd-journald")
    assert not (journald / PROBE_LOG_DROPIN_NAME).exists()


def test_probe_log_remove_does_not_swallow_failures(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(0, _RENDERED_PROBE_RULE + "\n", ""),
        (
            "iptables",
            "-w",
            "5",
            "-D",
            "INPUT",
            "!",
            "-i",
            "lo",
            "-p",
            "tcp",
            "-m",
            "tcp",
            "--dport",
            "443",
            "--tcp-flags",
            "FIN,SYN,RST,ACK",
            "SYN",
            "-m",
            "hashlimit",
            "--hashlimit-upto",
            "10/min",
            "--hashlimit-burst",
            "20",
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-name",
            "easy_x_probe",
            "-j",
            "LOG",
            "--log-prefix",
            "GFW_CHK: ",
        ): CommandResult(1, "", "iptables failed"),
    }
    runner = _RecordingRunner(_table(entries))
    with pytest.raises(ExternalCommandError):
        ProbeLogManager(runner, AtomicFileStore(), tmp_path / "journald.conf.d").remove()


def test_analyze_probe_logs_filters_and_ranks() -> None:
    lines = [
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.9 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=203.0.113.5 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=4430 PROTO=TCP",
        "kernel: unrelated SRC=198.51.100.7 DPT=443",
        "kernel: GFW_CHK: IN=eth0 SRC=not-an-ip DPT=443",
    ]
    summary = analyze_probe_logs(lines, my_ips=["203.0.113.5"])
    assert summary.total_events == 3
    assert summary.unique_ips == 2
    assert summary.top_sources == (("198.51.100.7", 2), ("198.51.100.9", 1))
    assert summary.excluded_ips == frozenset({"203.0.113.5"})
    trimmed = analyze_probe_logs(lines, my_ips=["203.0.113.5"], top_n=1)
    assert trimmed.top_sources == (("198.51.100.7", 2),)
    with pytest.raises(ValidationError):
        analyze_probe_logs(lines, my_ips=["203.0.113.400"])


def test_probe_log_rejects_a_non_positive_top_n() -> None:
    for top_n in (0, -3, True):
        with pytest.raises(ValidationError):
            analyze_probe_logs(["GFW_CHK: SRC=203.0.113.9 DPT=443"], top_n=top_n)


def test_probe_log_excludes_normalised_ipv6_sources() -> None:
    lines = ["kernel: GFW_CHK: SRC=203.0.113.9 DPT=443"]
    summary = analyze_probe_logs(lines, my_ips=["2001:0db8:0000::1", "203.0.113.9"])
    assert summary.total_events == 0
    assert summary.excluded_ips == frozenset({"2001:db8::1", "203.0.113.9"})


def test_probe_log_rewrites_the_dropin_only_when_it_changed(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    journald.mkdir()
    (journald / PROBE_LOG_DROPIN_NAME).write_text(
        "[Journal]\nMaxRetentionSec=30day\n", encoding="utf-8"
    )
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).install()
    assert not any(call[:2] == ("systemctl", "restart") for call in runner.calls)
