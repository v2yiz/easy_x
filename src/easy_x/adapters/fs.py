"""Atomic file storage: same-directory temp file, fsync, then os.replace."""

import os
import shutil
import tempfile
from pathlib import Path


class AtomicFileStore:
    """FileStore implementation that always replaces targets atomically."""

    def read_bytes(self, path: Path) -> bytes:
        return path.read_bytes()

    def read_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None:
        parent = path.parent
        if not parent.exists():
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle_fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(handle_fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, path)
            # 目录项也要落盘：断电后 rename 可能回退，state/标记会“自杀”。
            directory_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    def exists(self, path: Path) -> bool:
        return path.exists()

    def remove(self, path: Path) -> None:
        path.unlink(missing_ok=True)

    def remove_tree(self, path: Path) -> None:
        shutil.rmtree(path, ignore_errors=True)

    def chmod(self, path: Path, mode: int) -> None:
        os.chmod(path, mode)

    def list_dir(self, path: Path) -> tuple[str, ...]:
        if not path.is_dir():
            return ()
        return tuple(sorted(entry.name for entry in path.iterdir()))
