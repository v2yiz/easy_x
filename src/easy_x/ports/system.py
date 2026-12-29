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


class CommandRunner(Protocol):
    """Runs external commands without a shell and with a hard timeout.

    ``clear_env_prefixes`` 剔除带该前缀的环境变量。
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

    def list_dir(self, path: Path) -> tuple[str, ...]: ...


class LockProvider(Protocol):
    """Exclusive file lock guarding mutating runtime operations."""

    def acquire(self, lock_path: Path) -> AbstractContextManager[None]: ...


class Clock(Protocol):
    """Injectable time source for reproducible scheduling and backoff."""

    def now_utc(self) -> datetime: ...

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...
