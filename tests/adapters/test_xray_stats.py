"""Contract tests for the Xray per-user stats adapter (InvocationID + `xray api statsquery`)."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from easy_x.adapters.xray_stats import (
    UserTrafficCounters,
    XrayStatsReader,
    XrayStatsSnapshot,
)
from easy_x.domain.errors import ExternalCommandError
from easy_x.ports.system import CommandResult
from tests.adapters.support import _RecordingRunner

_XRAY_BIN = Path("/etc/easy_x/xray/xray")

_INVOCATION_ARGV = ("systemctl", "show", "-p", "InvocationID", "--value", "easy_x-xray.service")

_STATSQUERY_ARGV = (
    str(_XRAY_BIN),
    "api",
    "statsquery",
    "--server=127.0.0.1:10085",
    "-pattern",
    "user>>>",
)


def _reader(
    responder: Callable[[tuple[str, ...]], CommandResult],
) -> tuple[XrayStatsReader, _RecordingRunner]:
    runner = _RecordingRunner(responder)
    return XrayStatsReader(runner, _XRAY_BIN), runner


def test_read_invocation_id_queries_the_unit_and_strips_the_value() -> None:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        assert argv == _INVOCATION_ARGV
        return CommandResult(0, "f7a2c1d4e5b6\n", "")

    reader, runner = _reader(responder)

    assert reader.read_invocation_id() == "f7a2c1d4e5b6"
    assert runner.calls == [_INVOCATION_ARGV]


def test_read_invocation_id_returns_empty_when_systemd_has_none_yet() -> None:
    reader, _runner = _reader(lambda argv: CommandResult(0, "\n", ""))

    # 空 InvocationID 由调用方（sync）判为「跳过本次采样」，读取器只回原值。
    assert reader.read_invocation_id() == ""


def test_read_invocation_id_rejects_a_non_zero_exit() -> None:
    reader, _runner = _reader(lambda argv: CommandResult(1, "", "Failed to get unit\n"))

    with pytest.raises(ExternalCommandError, match="InvocationID"):
        reader.read_invocation_id()


def test_read_user_counters_folds_uplink_and_downlink_per_email() -> None:
    document = json.dumps(
        {
            "stat": [
                {"name": "user>>>alice>>>traffic>>>uplink", "value": "1024"},
                {"name": "user>>>alice>>>traffic>>>downlink", "value": 2048},
                {"name": "user>>>bob>>>traffic>>>uplink"},
                {"name": "user>>>bob>>>traffic>>>downlink", "value": "0"},
            ]
        }
    )
    reader, runner = _reader(lambda argv: CommandResult(0, document, ""))

    assert reader.read_user_counters() == {
        "alice": UserTrafficCounters(uplink_bytes=1024, downlink_bytes=2048),
        "bob": UserTrafficCounters(uplink_bytes=0, downlink_bytes=0),
    }
    assert runner.calls == [_STATSQUERY_ARGV]


def test_read_user_counters_ignores_entries_that_are_not_user_counters() -> None:
    document = json.dumps(
        {
            "stat": [
                {"name": "inbound>>>vless-reality-in>>>traffic>>>uplink", "value": "9"},
                {"name": "outbound>>>direct>>>traffic>>>downlink", "value": "9"},
                {"name": "user>>>carol>>>traffic>>>uplink", "value": "5"},
            ]
        }
    )
    reader, _runner = _reader(lambda argv: CommandResult(0, document, ""))

    assert reader.read_user_counters() == {"carol": UserTrafficCounters(5, 0)}


@pytest.mark.parametrize("document", ["{}", '{"stat": null}'], ids=["missing", "null"])
def test_read_user_counters_treats_an_absent_stat_list_as_empty(document: str) -> None:
    reader, _runner = _reader(lambda argv: CommandResult(0, document, ""))

    assert reader.read_user_counters() == {}


@pytest.mark.parametrize(
    "document",
    [
        "[]",
        '"stat"',
        '{"stat": {}}',
        '{"stat": ["user>>>alice>>>traffic>>>uplink"]}',
        '{"stat": [{"value": "1"}]}',
        '{"stat": [{"name": 7}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>total", "value": "1"}]}',
        '{"stat": [{"name": "user>>>alice>>>bytes>>>uplink", "value": "1"}]}',
        '{"stat": [{"name": "user>>>>>>traffic>>>uplink", "value": "1"}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": "-1"}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": -1}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": "abc"}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": 1.5}]}',
        '{"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": true}]}',
        "{not json",
    ],
    ids=[
        "top-level-list",
        "top-level-string",
        "stat-object",
        "entry-not-an-object",
        "missing-name",
        "non-string-name",
        "unknown-direction",
        "unknown-segment",
        "empty-email",
        "negative-string-value",
        "negative-int-value",
        "non-numeric-string-value",
        "float-value",
        "bool-value",
        "invalid-json",
    ],
)
def test_read_user_counters_rejects_malformed_statsquery_output(document: str) -> None:
    reader, _runner = _reader(lambda argv: CommandResult(0, document, ""))

    with pytest.raises(ExternalCommandError):
        reader.read_user_counters()


def test_read_user_counters_reports_a_non_zero_exit_with_both_streams() -> None:
    reader, _runner = _reader(
        lambda argv: CommandResult(2, "dial tcp 127.0.0.1:10085: connection refused", "boom")
    )

    with pytest.raises(ExternalCommandError, match="connection refused"):
        reader.read_user_counters()


def test_read_snapshot_reads_the_invocation_id_before_the_counters() -> None:
    document = json.dumps({"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": "11"}]})

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv == _INVOCATION_ARGV:
            return CommandResult(0, "inv-7f3a\n", "")
        assert argv == _STATSQUERY_ARGV
        return CommandResult(0, document, "")

    reader, runner = _reader(responder)

    snapshot = reader.read_snapshot()

    assert snapshot.invocation_id == "inv-7f3a"
    assert snapshot.counters == {"alice": UserTrafficCounters(11, 0)}
    # 顺序不可颠倒：先读 counters 后读 InvocationID 会在采样中途重启时把旧进程的
    # 全量计数贴上「新 InvocationID」，差分被当成重启后再计一份。
    assert runner.calls == [_INVOCATION_ARGV, _STATSQUERY_ARGV]


def test_reader_honours_an_explicit_api_port_and_unit() -> None:
    invocation_argv = (
        "systemctl",
        "show",
        "-p",
        "InvocationID",
        "--value",
        "custom-xray.service",
    )
    statsquery_argv = (
        str(_XRAY_BIN),
        "api",
        "statsquery",
        "--server=127.0.0.1:10090",
        "-pattern",
        "user>>>",
    )

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv == invocation_argv:
            return CommandResult(0, "inv-custom\n", "")
        assert argv == statsquery_argv
        return CommandResult(0, '{"stat": []}', "")

    runner = _RecordingRunner(responder)
    reader = XrayStatsReader(runner, _XRAY_BIN, api_port=10090, unit="custom-xray.service")

    snapshot = reader.read_snapshot()

    assert snapshot == XrayStatsSnapshot(invocation_id="inv-custom", counters={})
    assert runner.calls == [invocation_argv, statsquery_argv]
