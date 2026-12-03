"""Abstract ports for local system access: commands, HTTP, files, locks and time."""

from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    """Captured result of one external command invocation."""

    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class HttpResponse:
    """Captured HTTP response with headers preserved as received."""

    status: int
    headers: Mapping[str, str]
    body: bytes
    final_url: str = ""


# 精确名字（无前缀可匹配）的 easy_x 自己的凭据：任何受管子进程都不得继承。
# 前缀规则见 ``CommandRunner.run`` 的 ``clear_env_prefixes``。
CLEARED_ENV_NAMES: frozenset[str] = frozenset({"GLOBALPING_TOKEN"})


class CommandRunner(Protocol):
    """Runs external commands without a shell and with a hard timeout.

    ``clear_env_prefixes`` 剔除带该前缀的环境变量，另外 ``CLEARED_ENV_NAMES`` 里的
    精确名字也会被剔除（它们没有可匹配的公共前缀）。
    """

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = ("EASY_X_",),
    ) -> CommandResult: ...


class HttpClient(Protocol):
    """Performs HTTPS requests, optionally pinning resolution or a CA file."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
        resolve_ip: str | None = None,
        ca_file: Path | None = None,
    ) -> HttpResponse: ...


class FileStore(Protocol):
    """Reads and writes files, always replacing targets atomically."""

    def read_bytes(self, path: Path) -> bytes: ...

    def read_text(self, path: Path) -> str: ...

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None: ...

    def exists(self, path: Path) -> bool: ...

    def remove(self, path: Path) -> None: ...

    def remove_tree(self, path: Path) -> None: ...

    def chmod(self, path: Path, mode: int) -> None: ...


class LockProvider(Protocol):
    """Exclusive file lock guarding mutating runtime operations."""

    def acquire(self, lock_path: Path) -> AbstractContextManager[None]: ...


class OriginIpSetGateway(Protocol):
    """Atomic nftables set manager for high-cardinality CDN origin IPv4 CIDRs."""

    def apply_origin_cidrs(
        self,
        table_name: str,
        set_name: str,
        cidrs: Sequence[str],
        *,
        port: int = 443,
    ) -> None:
        """Atomically create/replace table, set, chain and elements via one ``nft -f -``."""
        ...

    def apply_snapshot_file(self, snapshot_path: Path) -> None:
        """Restore a persisted nftables ruleset via ``nft -f <snapshot_path>`` (used on boot)."""
        ...

    def remove_table(self, table_name: str) -> None:
        """Idempotently delete ``table inet <table_name>`` if present."""
        ...

    def read_set_count(self, table_name: str, set_name: str) -> int | None:
        """Return the element count of one set, or None if table/set does not exist."""
        ...


class Clock(Protocol):
    """Injectable time source for reproducible scheduling and backoff."""

    def now_utc(self) -> datetime: ...

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...
