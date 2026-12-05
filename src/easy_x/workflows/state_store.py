"""Persistence for state.json, install identity, progress journal and the CF token."""

import json
from collections.abc import Mapping
from pathlib import Path

from easy_x.domain.errors import ConfigError, StateError
from easy_x.domain.models import (
    HostInitMarker,
    InstallIdentity,
    InstallProgress,
    SecretStr,
    State,
)
from easy_x.paths import PathLayout
from easy_x.ports.system import FileStore

_SECRET_MODE = 0o600
_MARKER_HINT = "请修复 {path}，或执行 sudo easy_x init --force 重建初始化标记"


class StateStore:
    """Reads and writes every persisted easy_x document with strict validation."""

    def __init__(self, fs: FileStore, paths: PathLayout) -> None:
        self._fs = fs
        self._paths = paths

    def load_state(self, *, allow_legacy_node_name_conflicts: bool = False) -> State:
        return State.from_json_dict(
            self._read_json(self._paths.state_file, "state.json"),
            allow_legacy_node_name_conflicts=allow_legacy_node_name_conflicts,
        )

    def save_state(self, state: State) -> None:
        self._write_json(self._paths.state_file, state.to_json_dict(include_secrets=True))

    def remove_state(self) -> None:
        self._fs.remove(self._paths.state_file)

    def state_exists(self) -> bool:
        return self._fs.exists(self._paths.state_file)

    def load_host_init_marker(self) -> HostInitMarker | None:
        """Load the host initialization marker; None when the host was never initialized."""
        path = self._paths.host_init_marker_file
        try:
            text = self._fs.read_text(path)
        except FileNotFoundError:
            return None
        except UnicodeDecodeError as exc:
            raise StateError(f"初始化标记无效：{exc}；{_MARKER_HINT.format(path=path)}") from exc
        except OSError as exc:
            raise ConfigError(
                f"服务器初始化校验失败：无法读取 {path}：{exc}；"
                f"{_MARKER_HINT.format(path=path)}"
            ) from exc
        try:
            loaded: object = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateError(f"初始化标记无效：{exc}；{_MARKER_HINT.format(path=path)}") from exc
        if not isinstance(loaded, Mapping):
            raise StateError(
                f"初始化标记无效：host init marker must be a JSON object；"
                f"{_MARKER_HINT.format(path=path)}"
            )
        try:
            return HostInitMarker.from_json_dict(loaded)
        except StateError as exc:
            raise StateError(f"初始化标记无效：{exc}；{_MARKER_HINT.format(path=path)}") from exc

    def save_host_init_marker(self, marker: HostInitMarker) -> None:
        self._write_json(self._paths.host_init_marker_file, marker.to_json_dict())

    def load_identity(self) -> InstallIdentity | None:
        if not self._fs.exists(self._paths.install_identity_file):
            return None
        return InstallIdentity.from_json_dict(
            self._read_json(self._paths.install_identity_file, "install-identity.json")
        )

    def save_identity(self, identity: InstallIdentity) -> None:
        self._write_json(self._paths.install_identity_file, identity.to_json_dict())

    def remove_identity(self) -> None:
        self._fs.remove(self._paths.install_identity_file)

    def load_progress(self) -> InstallProgress | None:
        if not self._fs.exists(self._paths.install_progress_file):
            return None
        return InstallProgress.from_json_dict(
            self._read_json(self._paths.install_progress_file, "install-progress.json")
        )

    def save_progress(self, progress: InstallProgress) -> None:
        self._write_json(self._paths.install_progress_file, progress.to_json_dict())

    def remove_progress(self) -> None:
        self._fs.remove(self._paths.install_progress_file)

    def load_cf_token(self) -> SecretStr | None:
        path = self._cf_token_file()
        if not self._fs.exists(path):
            return None
        try:
            value = self._fs.read_text(path).strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(
                f"Cloudflare Token 文件无法读取：{path}；请重新执行 install 提供 Token"
            ) from exc
        return SecretStr(value) if value else None

    def save_cf_token(self, token: SecretStr) -> None:
        self._fs.write_atomic(
            self._cf_token_file(), token.reveal().encode("utf-8"), mode=_SECRET_MODE
        )

    def remove_cf_token(self) -> None:
        self._fs.remove(self._cf_token_file())

    def load_globalping_token(self) -> SecretStr | None:
        """Read the 0600 Globalping token, or None when the file is absent/empty."""
        path = self._paths.globalping_token_file
        if not self._fs.exists(path):
            return None
        try:
            value = self._fs.read_text(path).strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(
                f"Globalping Token 文件无法读取：{path}；请重新执行 install 提供 Token"
            ) from exc
        return SecretStr(value) if value else None

    def save_globalping_token(self, token: SecretStr) -> None:
        self._fs.write_atomic(
            self._paths.globalping_token_file, token.reveal().encode("utf-8"), mode=_SECRET_MODE
        )

    def remove_globalping_token(self) -> None:
        self._fs.remove(self._paths.globalping_token_file)

    def load_template_text(self, templates_dir: Path, name: str) -> str:
        path = templates_dir / name
        if not self._fs.exists(path):
            raise ConfigError(f"模板缺失：{path}")
        return self._fs.read_text(path)

    def _cf_token_file(self) -> Path:
        return self._paths.etc_dir / "cloudflare.token"

    def _read_json(self, path: Path, label: str) -> Mapping[str, object]:
        try:
            loaded: object = json.loads(self._fs.read_text(path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateError(f"{label} 无法读取或不是合法 JSON") from exc
        if not isinstance(loaded, Mapping):
            raise StateError(f"{label} 必须是 JSON 对象")
        return loaded

    def _write_json(self, path: Path, document: Mapping[str, object]) -> None:
        payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        self._fs.write_atomic(path, payload.encode("utf-8"), mode=_SECRET_MODE)
