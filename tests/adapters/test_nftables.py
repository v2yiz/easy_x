"""Contract tests for the nftables origin set adapter (fake runner, isolated files)."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.nftables import NftablesOriginSetAdapter
from easy_x.domain.constants import GCORE_ORIGIN_NFT_CHAIN, GCORE_ORIGIN_NFT_SET
from easy_x.domain.errors import ExternalCommandError, ValidationError
from easy_x.ports.system import CommandResult, OriginIpSetGateway
from tests.adapters.support import _mode, _RecordingRunner

_TABLE = "easy_x_gcore"

_CIDRS = ("198.51.100.0/24", "198.51.101.0/24")

_MISSING_OBJECT_STDERR = (
    "Error: No such file or directory; did you mean table 'other' in family inet?"
)


def _adapter(
    tmp_path: Path, responder: Callable[[tuple[str, ...]], CommandResult] | None = None
) -> tuple[NftablesOriginSetAdapter, _RecordingRunner, Path]:
    runner = _RecordingRunner(responder)
    snapshot = tmp_path / "nftables" / "gcore-origin.nft"
    adapter = NftablesOriginSetAdapter(runner, AtomicFileStore(), snapshot_file=snapshot)
    return adapter, runner, snapshot


def _raising(message: str) -> Callable[[tuple[str, ...]], CommandResult]:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        raise ExternalCommandError(message)

    return responder


def _failing(stderr: str) -> Callable[[tuple[str, ...]], CommandResult]:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        return CommandResult(1, "", stderr)

    return responder


def test_nftables_adapter_satisfies_the_gateway_contract(tmp_path: Path) -> None:
    adapter, _, _ = _adapter(tmp_path)
    gateway: OriginIpSetGateway = adapter
    assert gateway is adapter


def test_nftables_apply_loads_one_atomic_script_in_the_documented_order(tmp_path: Path) -> None:
    adapter, runner, snapshot = _adapter(tmp_path)
    adapter.apply_origin_cidrs(_TABLE, GCORE_ORIGIN_NFT_SET, _CIDRS)
    assert [call for call in runner.calls] == [("nft", "-f", "-")]
    script = (runner.inputs[0] or b"").decode("utf-8")
    lines = script.splitlines()
    assert [tuple(line.split()[:2]) for line in lines] == [
        ("add", "table"),
        ("add", "set"),
        ("add", "chain"),
        ("flush", "chain"),
        ("flush", "set"),
        ("add", "element"),
        ("add", "rule"),
    ]
    assert lines[0] == f"add table inet {_TABLE}"
    assert lines[1] == (
        f"add set inet {_TABLE} {GCORE_ORIGIN_NFT_SET} "
        "{ type ipv4_addr; flags interval; auto-merge; }"
    )
    assert lines[2] == (
        f"add chain inet {_TABLE} {GCORE_ORIGIN_NFT_CHAIN} "
        "{ type filter hook input priority 0; policy accept; }"
    )
    assert lines[5] == (
        f"add element inet {_TABLE} {GCORE_ORIGIN_NFT_SET} "
        "{ 198.51.100.0/24, 198.51.101.0/24 }"
    )
    assert lines[6] == (
        f"add rule inet {_TABLE} {GCORE_ORIGIN_NFT_CHAIN} "
        f"tcp dport 443 ip saddr @{GCORE_ORIGIN_NFT_SET} counter accept"
    )
    assert snapshot.read_text(encoding="utf-8") == script
    assert _mode(snapshot) == 0o644


def test_nftables_apply_refuses_an_empty_list_before_touching_the_kernel(tmp_path: Path) -> None:
    adapter, runner, snapshot = _adapter(tmp_path)
    with pytest.raises(ValidationError):
        adapter.apply_origin_cidrs(_TABLE, GCORE_ORIGIN_NFT_SET, ())
    assert runner.calls == []
    assert not snapshot.exists()


def test_nftables_apply_refuses_an_invalid_cidr_before_touching_the_kernel(tmp_path: Path) -> None:
    adapter, runner, snapshot = _adapter(tmp_path)
    with pytest.raises(ValidationError) as excinfo:
        adapter.apply_origin_cidrs(
            _TABLE, GCORE_ORIGIN_NFT_SET, ("198.51.100.0/24", "300.0.0.1/24")
        )
    assert "300.0.0.1/24" in str(excinfo.value)
    assert runner.calls == []
    assert not snapshot.exists()


def test_nftables_apply_keeps_the_snapshot_when_nft_rejects_the_script(tmp_path: Path) -> None:
    adapter, _, snapshot = _adapter(
        tmp_path, _failing("Error: Could not process rule: File exists")
    )
    with pytest.raises(ExternalCommandError):
        adapter.apply_origin_cidrs(_TABLE, GCORE_ORIGIN_NFT_SET, _CIDRS)
    assert not snapshot.exists()


def test_nftables_apply_rejects_a_malformed_table_name(tmp_path: Path) -> None:
    adapter, runner, _ = _adapter(tmp_path)
    with pytest.raises(ValidationError):
        adapter.apply_origin_cidrs("easy_x gcore", GCORE_ORIGIN_NFT_SET, _CIDRS)
    assert runner.calls == []


def test_nftables_apply_snapshot_file_runs_nft_on_the_path(tmp_path: Path) -> None:
    adapter, runner, snapshot = _adapter(tmp_path)
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text("add table inet easy_x_gcore\n", encoding="utf-8")
    adapter.apply_snapshot_file(snapshot)
    assert runner.calls == [("nft", "-f", str(snapshot))]


def test_nftables_apply_snapshot_file_rejects_a_missing_snapshot(tmp_path: Path) -> None:
    adapter, runner, snapshot = _adapter(tmp_path)
    with pytest.raises(ValidationError):
        adapter.apply_snapshot_file(snapshot)
    assert runner.calls == []


def test_nftables_remove_table_treats_a_missing_table_as_already_cleaned(tmp_path: Path) -> None:
    adapter, runner, _ = _adapter(tmp_path, _failing(_MISSING_OBJECT_STDERR))
    adapter.remove_table(_TABLE)
    assert runner.calls == [("nft", "delete", "table", "inet", _TABLE)]


def test_nftables_remove_table_treats_a_missing_binary_as_cleaned_without_a_snapshot(
    tmp_path: Path,
) -> None:
    adapter, _, _ = _adapter(
        tmp_path, _raising("nft could not be executed: No such file or directory")
    )
    adapter.remove_table(_TABLE)


def test_nftables_remove_table_treats_a_missing_binary_as_cleaned_even_with_a_snapshot(
    tmp_path: Path,
) -> None:
    adapter, _, snapshot = _adapter(
        tmp_path, _raising("nft could not be executed: No such file or directory")
    )
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text("add table inet easy_x_gcore\n", encoding="utf-8")

    # 设计 §4.6 #6：缺 nft 二进制一律视为已清理，快照由调用方删除，不能把卸载拖成错误。
    adapter.remove_table(_TABLE)

    assert snapshot.exists()


def test_nftables_remove_table_reraises_any_other_failure(tmp_path: Path) -> None:
    adapter, _, _ = _adapter(tmp_path, _failing("Error: Operation not permitted"))
    with pytest.raises(ExternalCommandError) as excinfo:
        adapter.remove_table(_TABLE)
    assert "Operation not permitted" in str(excinfo.value)


def test_nftables_read_set_count_counts_the_elements(tmp_path: Path) -> None:
    listing = {
        "nftables": [
            {"metainfo": {"version": "1.0.9"}},
            {"set": {"family": "inet", "name": GCORE_ORIGIN_NFT_SET, "elem": list(_CIDRS)}},
        ]
    }
    adapter, runner, _ = _adapter(
        tmp_path, lambda argv: CommandResult(0, json.dumps(listing), "")
    )
    assert adapter.read_set_count(_TABLE, GCORE_ORIGIN_NFT_SET) == 2
    assert runner.calls == [("nft", "-j", "list", "set", "inet", _TABLE, GCORE_ORIGIN_NFT_SET)]


def test_nftables_read_set_count_returns_none_when_the_set_is_gone(tmp_path: Path) -> None:
    adapter, _, _ = _adapter(tmp_path, _failing(_MISSING_OBJECT_STDERR))
    assert adapter.read_set_count(_TABLE, GCORE_ORIGIN_NFT_SET) is None


def test_nftables_read_set_count_rejects_a_malformed_document(tmp_path: Path) -> None:
    adapter, _, _ = _adapter(tmp_path, lambda argv: CommandResult(0, "not json", ""))
    with pytest.raises(ExternalCommandError):
        adapter.read_set_count(_TABLE, GCORE_ORIGIN_NFT_SET)
