"""Exclusive file lock and wall-clock adapters."""

import errno
import fcntl
import os
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from easy_x.domain.errors import ExternalCommandError


class FlockLockProvider:
    """Reentrant exclusive lock for a single-threaded CLI process."""

    def __init__(self, *, timeout_seconds: float = 60.0) -> None:
        self._timeout_seconds = timeout_seconds
        self._depths: dict[Path, int] = {}
        self._fds: dict[Path, int] = {}

    @contextmanager
    def acquire(self, lock_path: Path) -> Generator[None, None, None]:
        """Hold the write lock, re-entering freely and releasing on the outermost exit."""
        key = lock_path.resolve()
        depth = self._depths.get(key, 0)
        if depth == 0:
            key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle_fd = os.open(key, os.O_CREAT | os.O_RDWR, 0o600)
            deadline = time.monotonic() + self._timeout_seconds
            while True:
                try:
                    fcntl.flock(handle_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        os.close(handle_fd)
                        raise
                    if time.monotonic() >= deadline:
                        os.close(handle_fd)
                        raise ExternalCommandError(
                            f"等待文件锁超时（{self._timeout_seconds:g} 秒）：{key}；"
                            "另一个 easy_x 进程仍持有该锁，请等它结束后重试"
                        ) from exc
                    time.sleep(0.05)
            self._fds[key] = handle_fd
        self._depths[key] = depth + 1
        try:
            yield
        finally:
            remaining = self._depths.get(key, 1) - 1
            if remaining > 0:
                self._depths[key] = remaining
            else:
                self._depths.pop(key)
                handle_fd = self._fds.pop(key)
                fcntl.flock(handle_fd, fcntl.LOCK_UN)
                os.close(handle_fd)


class SystemClock:
    """Clock implementation backed by the host time source."""

    def now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
