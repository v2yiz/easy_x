"""Tests split from orig_adapters.py."""

import os
from pathlib import Path

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from tests.adapters.support import (
    _mode,
    timezone_zero,
)


def test_atomic_write_creates_parent_directory(tmp_path: Path) -> None:
    store = AtomicFileStore()
    target = tmp_path / "etc" / "easy_x" / "state.json"
    store.write_atomic(target, b'{"version": 1}', mode=0o600)
    assert target.read_bytes() == b'{"version": 1}'
    assert _mode(target) == 0o600
    assert _mode(target.parent) == 0o700
    store.write_atomic(target, b'{"version": 2}', mode=0o600)
    assert target.read_bytes() == b'{"version": 2}'
    assert [entry.name for entry in target.parent.iterdir()] == ["state.json"]


def test_atomic_write_failure_keeps_existing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AtomicFileStore()
    target = tmp_path / "state.json"
    store.write_atomic(target, b"old")

    def failing_replace(source: object, destination: object) -> None:
        raise OSError("interrupted")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError):
        store.write_atomic(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"old"
    assert [entry.name for entry in tmp_path.iterdir()] == ["state.json"]


def test_list_dir_returns_sorted_names_and_empty_for_missing_or_non_directory(
    tmp_path: Path,
) -> None:
    store = AtomicFileStore()
    assert store.list_dir(tmp_path / "absent") == ()
    plain_file = tmp_path / "plain.txt"
    plain_file.write_text("x", encoding="utf-8")
    assert store.list_dir(plain_file) == ()
    users_dir = tmp_path / "subscriptions" / "users"
    (users_dir / "bob").mkdir(parents=True)
    (users_dir / "alice").mkdir()
    (users_dir / "stray.txt").write_text("x", encoding="utf-8")
    assert store.list_dir(users_dir) == ("alice", "bob", "stray.txt")


def test_flock_provider_is_reentrant_and_keeps_the_lock_file(tmp_path: Path) -> None:
    provider = FlockLockProvider()
    lock_path = tmp_path / "var" / "lib" / "easy_x" / "runtime-write.lock"
    with provider.acquire(lock_path):
        with provider.acquire(lock_path):
            assert lock_path.exists()
        assert lock_path.exists()
    assert lock_path.exists()
    assert _mode(lock_path.parent) == 0o700
    with provider.acquire(lock_path):
        assert lock_path.exists()


def test_system_clock_returns_utc_aware_datetime() -> None:
    clock = SystemClock()
    now = clock.now_utc()
    assert now.tzinfo is not None
    assert now.utcoffset() is not None
    assert now.utcoffset() == timezone_zero()
    assert clock.monotonic() > 0.0
    clock.sleep(0.0)
