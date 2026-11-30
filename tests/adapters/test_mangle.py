"""Tests split from orig_adapters.py."""

import pytest

from easy_x.adapters.mangle import MangleTrafficCounter
from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
)
from easy_x.domain.errors import (
    ExternalCommandError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _mangle_listing,
    _mangle_row,
    _RecordingRunner,
    _table,
)


def test_mangle_ensure_rules_creates_chain_jumps_and_counters() -> None:
    state = {"chain": False}

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"):
            return CommandResult(0, "", "") if state["chain"] else CommandResult(1, "", "no chain")
        if argv == ("iptables", "-t", "mangle", "-w", "5", "-N", "easy_x-cdn"):
            state["chain"] = True
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    MangleTrafficCounter(runner).ensure_rules()
    assert runner.calls == [
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"),
        ("iptables", "-t", "mangle", "-w", "5", "-N", "easy_x-cdn"),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "INPUT"),
        (
            "iptables",
            "-t",
            "mangle",
            "-w",
            "5",
            "-A",
            "INPUT",
            "-i",
            "lo",
            "-p",
            "tcp",
            "--dport",
            str(PORT_LOCAL_CDN_BACKEND),
            "-j",
            "easy_x-cdn",
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "OUTPUT"),
        (
            "iptables",
            "-t",
            "mangle",
            "-w",
            "5",
            "-A",
            "OUTPUT",
            "-o",
            "lo",
            "-p",
            "tcp",
            "--sport",
            str(PORT_LOCAL_CDN_BACKEND),
            "-j",
            "easy_x-cdn",
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"),
        (
            "iptables",
            "-t",
            "mangle",
            "-w",
            "5",
            "-A",
            "easy_x-cdn",
            "-p",
            "tcp",
            "--dport",
            str(PORT_LOCAL_CDN_BACKEND),
        ),
        (
            "iptables",
            "-t",
            "mangle",
            "-w",
            "5",
            "-A",
            "easy_x-cdn",
            "-p",
            "tcp",
            "--sport",
            str(PORT_LOCAL_CDN_BACKEND),
        ),
    ]


def test_mangle_ensure_rules_is_idempotent() -> None:
    port = str(PORT_LOCAL_CDN_BACKEND)
    entries: dict[tuple[str, ...], CommandResult] = {
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"): CommandResult(
            0,
            f"-A easy_x-cdn -p tcp -m tcp --dport {port}\n"
            f"-A easy_x-cdn -p tcp -m tcp --sport {port}\n",
            "",
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "INPUT"): CommandResult(
            0, f"-A INPUT -i lo -p tcp -m tcp --dport {port} -j easy_x-cdn\n", ""
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "OUTPUT"): CommandResult(
            0, f"-A OUTPUT -o lo -p tcp -m tcp --sport {port} -j easy_x-cdn\n", ""
        ),
    }
    runner = _RecordingRunner(_table(entries))
    MangleTrafficCounter(runner).ensure_rules()
    assert all(call[5] != "-A" for call in runner.calls)


def test_mangle_read_counters_parses_rules_without_target() -> None:
    port = str(PORT_LOCAL_CDN_BACKEND)
    listing = _mangle_listing(
        _mangle_row(10, 1024, "lo", "*", f"dpt:{port}"),
        _mangle_row(20, 2048, "*", "lo", f"spt:{port}"),
    )
    runner = _RecordingRunner(
        _table(
            {
                (
                    "iptables",
                    "-t",
                    "mangle",
                    "-w",
                    "5",
                    "-L",
                    "easy_x-cdn",
                    "-v",
                    "-n",
                    "-x",
                ): CommandResult(0, listing, "")
            }
        )
    )
    counters = MangleTrafficCounter(runner).read_counters()
    assert counters.uplink_bytes == 1024
    assert counters.downlink_bytes == 2048


def test_mangle_read_counters_rejects_incomplete_rules() -> None:
    port = str(PORT_LOCAL_CDN_BACKEND)
    listing = _mangle_listing(_mangle_row(10, 1024, "lo", "*", f"dpt:{port}"))
    runner = _RecordingRunner(
        _table(
            {
                (
                    "iptables",
                    "-t",
                    "mangle",
                    "-w",
                    "5",
                    "-L",
                    "easy_x-cdn",
                    "-v",
                    "-n",
                    "-x",
                ): CommandResult(0, listing, "")
            }
        )
    )
    with pytest.raises(ExternalCommandError):
        MangleTrafficCounter(runner).read_counters()


def test_mangle_remove_rules_is_idempotent_without_chain() -> None:
    port = str(PORT_LOCAL_CDN_BACKEND)
    entries: dict[tuple[str, ...], CommandResult] = {
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"): CommandResult(
            1, "", "no chain"
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "INPUT"): CommandResult(
            0, f"-A INPUT -i lo -p tcp -m tcp --dport {port} -j easy_x-cdn\n", ""
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "OUTPUT"): CommandResult(0, "", ""),
    }
    runner = _RecordingRunner(_table(entries))
    MangleTrafficCounter(runner).remove_rules()
    assert runner.calls == [
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "INPUT"),
        (
            "iptables",
            "-t",
            "mangle",
            "-w",
            "5",
            "-D",
            "INPUT",
            "-i",
            "lo",
            "-p",
            "tcp",
            "-m",
            "tcp",
            "--dport",
            port,
            "-j",
            "easy_x-cdn",
        ),
        ("iptables", "-t", "mangle", "-w", "5", "-S", "OUTPUT"),
    ]


def test_mangle_remove_rules_flushes_and_deletes_chain() -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("iptables", "-t", "mangle", "-w", "5", "-S", "easy_x-cdn"): CommandResult(0, "", ""),
        ("iptables", "-t", "mangle", "-w", "5", "-F", "easy_x-cdn"): CommandResult(1, "", "busy"),
    }
    runner = _RecordingRunner(_table(entries))
    with pytest.raises(ExternalCommandError):
        MangleTrafficCounter(runner).remove_rules()
