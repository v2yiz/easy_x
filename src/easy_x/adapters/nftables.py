"""nftables origin allowlist: one atomic idempotent ``nft -f`` transaction plus its snapshot."""

import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from easy_x.adapters._common import validate_port
from easy_x.domain.constants import GCORE_ORIGIN_NFT_CHAIN
from easy_x.domain.errors import ExternalCommandError, ValidationError
from easy_x.ports.system import CommandResult, CommandRunner, FileStore

_NFT = "nft"
_NFT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z")
# nft 用同一句话报告“表/set 不存在”和“nft 二进制不存在”，调用点按上下文区分。
_NFT_MISSING_OBJECT = "No such file or directory"


def _nft_name(value: str, label: str) -> str:
    """Refuse a table/set name that nft would have to quote or split."""
    if _NFT_NAME_RE.fullmatch(value) is None:
        raise ValidationError(f"nftables {label} must be 1..64 characters of [A-Za-z0-9_.-]")
    return value


class NftablesOriginSetAdapter:
    """OriginIpSetGateway implementation owning one ``inet`` table and its snapshot file."""

    def __init__(self, runner: CommandRunner, fs: FileStore, *, snapshot_file: Path) -> None:
        self._runner = runner
        self._fs = fs
        self._snapshot_file = snapshot_file

    def apply_origin_cidrs(
        self,
        table_name: str,
        set_name: str,
        cidrs: Sequence[str],
        *,
        port: int = 443,
    ) -> None:
        """Replace the whole allowlist with one atomic ``nft -f -``, then snapshot it.

        The script is built in the one order that works on a clean host and on a refresh:
        table, set and chain are added first, both are flushed, and only then are the
        elements and the single accept rule declared. An empty or invalid list never
        reaches nft, so a broken download cannot flush the live allowlist.
        """
        table = _nft_name(table_name, "table name")
        origin_set = _nft_name(set_name, "set name")
        validate_port(port)
        elements: list[str] = []
        for cidr in cidrs:
            try:
                elements.append(str(ipaddress.IPv4Network(cidr, strict=False)))
            except ValueError as exc:
                raise ValidationError(f"gcore origin cidr is invalid: {cidr!r}") from exc
        if not elements:
            raise ValidationError("gcore origin cidr list must not be empty")
        script = "\n".join(
            [
                f"add table inet {table}",
                f"add set inet {table} {origin_set} "
                "{ type ipv4_addr; flags interval; auto-merge; }",
                f"add chain inet {table} {GCORE_ORIGIN_NFT_CHAIN} "
                "{ type filter hook input priority 0; policy accept; }",
                f"flush chain inet {table} {GCORE_ORIGIN_NFT_CHAIN}",
                f"flush set inet {table} {origin_set}",
                f"add element inet {table} {origin_set} {{ {', '.join(elements)} }}",
                f"add rule inet {table} {GCORE_ORIGIN_NFT_CHAIN} "
                f"tcp dport {port} ip saddr @{origin_set} counter accept",
                "",
            ]
        )
        payload = script.encode("utf-8")
        self._run_nft([_NFT, "-f", "-"], input_data=payload)
        self._fs.write_atomic(self._snapshot_file, payload, mode=0o644)

    def apply_snapshot_file(self, snapshot_path: Path) -> None:
        """Restore the persisted ruleset on boot with ``nft -f <snapshot_path>``."""
        if not self._fs.exists(snapshot_path):
            raise ValidationError(f"nftables snapshot does not exist: {snapshot_path}")
        self._run_nft([_NFT, "-f", str(snapshot_path)])

    def remove_table(self, table_name: str) -> None:
        """Delete the table, treating a vanished table/nft binary as already clean."""
        table = _nft_name(table_name, "table name")
        try:
            result = self._runner.run([_NFT, "delete", "table", "inet", table])
        except ExternalCommandError as exc:
            # 二进制不存在（nftables 已卸或 PATH 不对）时无法再证明内核表还在，
            # 按设计视为已清理：快照文件由调用方随本地文件一并删除。
            if "could not be executed" in str(exc):
                return
            raise
        if result.returncode != 0 and _NFT_MISSING_OBJECT not in result.stderr:
            raise ExternalCommandError(
                f"nft delete table inet {table} failed with exit code "
                f"{result.returncode}: {result.stderr.strip()}"
            )

    def read_set_count(self, table_name: str, set_name: str) -> int | None:
        """Return the element count of the set, or None when table/set is gone."""
        table = _nft_name(table_name, "table name")
        origin_set = _nft_name(set_name, "set name")
        result = self._runner.run([_NFT, "-j", "list", "set", "inet", table, origin_set])
        if result.returncode != 0:
            if _NFT_MISSING_OBJECT not in result.stderr:
                raise ExternalCommandError(
                    f"nft list set inet {table} {origin_set} failed with exit code "
                    f"{result.returncode}: {result.stderr.strip()}"
                )
            return None
        try:
            document: object = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ExternalCommandError("nft returned malformed json for list set") from exc
        entries = document.get("nftables") if isinstance(document, Mapping) else None
        if not isinstance(entries, list):
            raise ExternalCommandError("nft returned a malformed list set document")
        for entry in entries:
            section = entry.get("set") if isinstance(entry, Mapping) else None
            if isinstance(section, Mapping):
                elements = section.get("elem")
                return len(elements) if isinstance(elements, list) else 0
        return 0

    def _run_nft(self, argv: Sequence[str], *, input_data: bytes | None = None) -> CommandResult:
        """Run one nft invocation that must succeed, feeding the ruleset on stdin."""
        result = self._runner.run(argv, input_data=input_data)
        if result.returncode != 0:
            raise ExternalCommandError(
                f"{argv[0]} failed with exit code {result.returncode}: {result.stderr.strip()}"
            )
        return result
