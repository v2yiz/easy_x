"""End-to-end tests for the local and system adapters (fake ports, isolated files)."""

import ast
import hashlib
import http.client
import io
import json
import os
import socket
import stat
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from easy_x.adapters import core_installer as core_installer_module
from easy_x.adapters.core_installer import CoreInstaller, normalize_arch, resolve_local_arch
from easy_x.adapters.firewall import UfwFirewallManager
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.host_init import HostInitializer
from easy_x.adapters.http import UrllibHttpClient, _HttpsOnlyRedirectHandler
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.mangle import MangleTrafficCounter
from easy_x.adapters.probe_log import (
    PROBE_LOG_DROPIN_NAME,
    ProbeLogManager,
    analyze_probe_logs,
)
from easy_x.adapters.process import SubprocessCommandRunner
from easy_x.adapters.systemd import SystemdManager
from easy_x.domain.constants import (
    CADDY_RELEASE_BASE,
    CADDY_VERSION,
    PORT_LOCAL_CDN_BACKEND,
    XRAY_LATEST_RELEASE_URL,
    XRAY_RELEASE_BASE,
)
from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
    ValidationError,
)
from easy_x.domain.models import SecretStr
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult, HttpResponse

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
_ADAPTERS_ROOT = _SRC_ROOT / "easy_x" / "adapters"
_ALLOWED_ADAPTER_STDLIB = {
    "process.py": frozenset({"subprocess"}),
    "http.py": frozenset({"urllib"}),
}
_ALLOWED_EASY_X_PACKAGES = frozenset({"domain", "ports", "paths", "adapters"})


class _RecordingRunner:
    """CommandRunner double that records argv and answers from a responder."""

    def __init__(self, responder: Callable[[tuple[str, ...]], CommandResult] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.envs: list[Mapping[str, str] | None] = []
        self._responder = responder if responder is not None else _success

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = (),
    ) -> CommandResult:
        command = tuple(str(argument) for argument in argv)
        self.calls.append(command)
        self.envs.append(env)
        return self._responder(command)


class _VirtualStore:
    """AtomicFileStore with canned content for kernel pseudo files."""

    def __init__(self, virtual: Mapping[Path, str]) -> None:
        self._store = AtomicFileStore()
        self._virtual = dict(virtual)

    def read_bytes(self, path: Path) -> bytes:
        return self._store.read_bytes(path)

    def read_text(self, path: Path) -> str:
        if path in self._virtual:
            return self._virtual[path]
        return self._store.read_text(path)

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None:
        self._store.write_atomic(path, data, mode=mode)

    def exists(self, path: Path) -> bool:
        return path in self._virtual or self._store.exists(path)

    def remove(self, path: Path) -> None:
        self._store.remove(path)

    def remove_tree(self, path: Path) -> None:
        self._store.remove_tree(path)

    def chmod(self, path: Path, mode: int) -> None:
        self._store.chmod(path, mode)


class _FakeHttpClient:
    """HttpClient double that replays canned responses per url."""

    def __init__(self, responses: Mapping[str, HttpResponse]) -> None:
        self._responses = dict(responses)
        self.calls: list[str] = []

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
    ) -> HttpResponse:
        self.calls.append(f"{method} {url}")
        if url not in self._responses:
            raise AssertionError(f"unexpected url requested: {url}")
        return self._responses[url]


def _success(argv: tuple[str, ...]) -> CommandResult:
    return CommandResult(0, "", "")


def _table(
    entries: Mapping[tuple[str, ...], CommandResult],
) -> Callable[[tuple[str, ...]], CommandResult]:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        return entries.get(argv, CommandResult(0, "", ""))

    return responder


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_adapter_imports_respect_layering_and_stdlib_allowlist() -> None:
    violations: list[str] = []
    for path in sorted(_ADAPTERS_ROOT.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed_stdlib = _ALLOWED_ADAPTER_STDLIB.get(path.name, frozenset())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module] if node.module and not node.level else []
            else:
                continue
            for module in modules:
                assert module is not None
                root = module.split(".")[0]
                if module == "easy_x" or module.startswith("easy_x."):
                    parts = module.split(".")
                    package = parts[1] if len(parts) > 1 else ""
                    if package not in _ALLOWED_EASY_X_PACKAGES:
                        violations.append(f"{path.name}: imports {module}")
                elif root in {"subprocess", "urllib"} and root not in allowed_stdlib:
                    violations.append(f"{path.name}: imports {root}")
                elif root not in sys.stdlib_module_names:
                    violations.append(f"{path.name}: third-party import {module}")
    assert violations == []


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


def test_command_runner_runs_with_merged_environment() -> None:
    runner = SubprocessCommandRunner()
    script = "import os; print(os.environ.get('EASY_X_PROBE', '')); print('PATH' in os.environ)"
    result = runner.run([sys.executable, "-c", script], env={"EASY_X_PROBE": "yes"})
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["yes", "True"]


def test_command_runner_hides_easy_x_credentials_from_children(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EASY_X_CF_TOKEN", "cf-token-must-not-leak")
    monkeypatch.setenv("EASY_X_AWS_SECRET_ACCESS_KEY", "aws-secret-must-not-leak")
    monkeypatch.setenv("EASY_X_INSTALL_DIR", "/usr/local/lib/easy_x")
    script = (
        "import os; print(os.environ.get('EASY_X_CF_TOKEN', 'absent')); "
        "print(os.environ.get('EASY_X_AWS_SECRET_ACCESS_KEY', 'absent')); "
        "print(os.environ.get('EASY_X_INSTALL_DIR', 'absent'))"
    )

    result = SubprocessCommandRunner().run([sys.executable, "-c", script])

    assert result.stdout.splitlines() == ["absent", "absent", "/usr/local/lib/easy_x"]


def test_command_runner_times_out_and_rejects_empty_argv() -> None:
    runner = SubprocessCommandRunner()
    started = time.monotonic()
    with pytest.raises(ExternalCommandError):
        runner.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.3)
    assert time.monotonic() - started < 5.0
    with pytest.raises(ValidationError):
        runner.run([])


def test_command_runner_redacts_secrets_and_hides_argv() -> None:
    secret = SecretStr("s3cr3t-token-value")
    runner = SubprocessCommandRunner(redacted_secrets=[secret])
    result = runner.run([sys.executable, "-c", "print('token=s3cr3t-token-value')"])
    assert "s3cr3t-token-value" not in result.stdout
    assert "***" in result.stdout
    with pytest.raises(ExternalCommandError) as failure:
        runner.run(["/nonexistent-easy-x-binary", "s3cr3t-token-value"])
    assert "s3cr3t-token-value" not in str(failure.value)


def test_https_client_rejects_plain_http_and_invalid_pinned_ip() -> None:
    client = UrllibHttpClient()
    with pytest.raises(ValidationError):
        client.request("GET", "http://example.com/manifest.json")
    with pytest.raises(ValidationError):
        client.request("GET", "https://example.com/manifest.json", resolve_ip="127.0.0.1/8")
    with pytest.raises(ValidationError):
        client.request("GET", "https://example.com/manifest.json", resolve_ip="localhost")


def _redirect(handler: _HttpsOnlyRedirectHandler, newurl: str) -> urllib.request.Request | None:
    request = urllib.request.Request("https://example.com/start")
    return handler.redirect_request(
        request, io.BytesIO(b""), 302, "Found", http.client.HTTPMessage(), newurl
    )


def test_https_client_rejects_downgrade_and_cross_host_redirects() -> None:
    with pytest.raises(ValidationError):
        _redirect(_HttpsOnlyRedirectHandler(None), "http://example.com/next")
    followed = _redirect(_HttpsOnlyRedirectHandler(None), "https://example.com/next")
    assert followed is not None
    assert followed.full_url == "https://example.com/next"
    with pytest.raises(ValidationError):
        _redirect(_HttpsOnlyRedirectHandler("example.com"), "https://elsewhere.example/next")


def test_https_client_drops_the_bearer_token_on_a_cross_host_redirect() -> None:
    def follow(newurl: str) -> urllib.request.Request:
        request = urllib.request.Request(
            "https://api.cloudflare.com/client/v4/zones",
            headers={"Authorization": "Bearer secret-token"},
        )
        followed = _HttpsOnlyRedirectHandler(None).redirect_request(
            request, io.BytesIO(b""), 302, "Found", http.client.HTTPMessage(), newurl
        )
        assert followed is not None
        return followed

    assert follow("https://api.cloudflare.com/client/v4/other").headers["Authorization"] == (
        "Bearer secret-token"
    )
    assert "Authorization" not in follow("https://attacker.example/collect").headers


def test_https_client_maps_connection_failures() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def close_immediately() -> None:
        connection, _ = server.accept()
        connection.close()

    worker = threading.Thread(target=close_immediately, daemon=True)
    worker.start()
    try:
        with pytest.raises(ExternalCommandError):
            UrllibHttpClient().request("GET", f"https://127.0.0.1:{port}/probe", timeout=5.0)
    finally:
        server.close()
        worker.join(timeout=5.0)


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


def timezone_zero() -> object:
    from datetime import timedelta

    return timedelta(0)


def test_systemd_renders_complete_units(tmp_path: Path) -> None:
    manager = SystemdManager(_RecordingRunner(), AtomicFileStore(), tmp_path)
    service = manager.render_service_unit(
        description="easy_x cdn",
        exec_start="/usr/bin/caddy run --config /etc/easy_x/caddy/Caddyfile",
        exec_reload="/usr/bin/caddy reload --config /etc/easy_x/caddy/Caddyfile",
    )
    assert "[Unit]" in service
    assert "Description=easy_x cdn" in service
    assert "After=network-online.target" in service
    assert "Type=simple" in service
    assert "Restart=on-failure" in service
    assert "RestartSec=3" in service
    assert "[Install]" in service
    assert "WantedBy=multi-user.target" in service
    timer = manager.render_timer_unit(
        description="easy_x traffic sync",
        unit="easy_x-cdn-sync.service",
        on_unit_active_sec="15s",
        on_boot_sec="15s",
        accuracy_sec="1s",
    )
    assert "OnUnitActiveSec=15s" in timer
    assert "OnBootSec=15s" in timer
    assert "AccuracySec=1s" in timer
    assert "Unit=easy_x-cdn-sync.service" in timer
    assert "WantedBy=timers.target" in timer
    with pytest.raises(ValidationError):
        manager.render_timer_unit(description="broken timer", unit="easy_x-broken.service")
    with pytest.raises(ValidationError):
        manager.render_timer_unit(
            description="broken timer",
            unit="easy_x-broken.service",
            on_unit_active_sec="15s",
            accuracy_sec="1s\nExecStart=/bin/true",
        )


def test_systemd_install_unit_writes_file_and_reloads(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    manager = SystemdManager(runner, AtomicFileStore(), tmp_path)
    with pytest.raises(ValidationError):
        manager.install_unit("../evil.service", "[Unit]\n")
    with pytest.raises(ValidationError):
        manager.install_unit("easy_x-cdn.conf", "[Unit]\n")
    target = manager.install_unit("easy_x-cdn.service", "[Unit]\nDescription=easy_x cdn")
    assert target == tmp_path / "easy_x-cdn.service"
    assert target.read_text(encoding="utf-8") == "[Unit]\nDescription=easy_x cdn\n"
    assert _mode(target) == 0o644
    assert runner.calls == [("systemctl", "daemon-reload")]
    manager.enable_and_start("easy_x-cdn.service")
    manager.reload_or_restart("easy_x-cdn.service")
    assert runner.calls[1:] == [
        ("systemctl", "enable", "--now", "easy_x-cdn.service"),
        ("systemctl", "reload-or-restart", "easy_x-cdn.service"),
    ]


def test_systemd_stop_and_disable_distinguishes_missing_units(tmp_path: Path) -> None:
    missing = _RecordingRunner(
        _table(
            {
                ("systemctl", "show", "-p", "LoadState", "--value", "gone.service"): CommandResult(
                    0, "not-found\n", ""
                )
            }
        )
    )
    SystemdManager(missing, AtomicFileStore(), tmp_path).stop_and_disable("gone.service")
    assert missing.calls == [("systemctl", "show", "-p", "LoadState", "--value", "gone.service")]

    failing = _RecordingRunner(
        _table(
            {
                ("systemctl", "show", "-p", "LoadState", "--value", "live.service"): CommandResult(
                    0, "loaded\n", ""
                ),
                ("systemctl", "disable", "--now", "live.service"): CommandResult(
                    1, "", "Job failed"
                ),
            }
        )
    )
    with pytest.raises(ExternalCommandError):
        SystemdManager(failing, AtomicFileStore(), tmp_path).stop_and_disable("live.service")


def test_systemd_remove_unit_stops_then_deletes(tmp_path: Path) -> None:
    unit_file = tmp_path / "easy_x-cdn.service"
    unit_file.write_text("[Unit]\n", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                (
                    "systemctl",
                    "show",
                    "-p",
                    "LoadState",
                    "--value",
                    "easy_x-cdn.service",
                ): CommandResult(0, "loaded\n", "")
            }
        )
    )
    SystemdManager(runner, AtomicFileStore(), tmp_path).remove_unit("easy_x-cdn.service")
    assert not unit_file.exists()
    assert runner.calls == [
        ("systemctl", "show", "-p", "LoadState", "--value", "easy_x-cdn.service"),
        ("systemctl", "disable", "--now", "easy_x-cdn.service"),
        ("systemctl", "daemon-reload"),
    ]


def _ufw_status(rules: Sequence[tuple[int, str, str]]) -> str:
    lines = [
        "Status: active",
        "",
        "     To                         Action      From",
        "     --                         ------      ----",
    ]
    for index, (port, source, comment) in enumerate(rules, start=1):
        suffix = f"    # {comment}" if comment else ""
        lines.append(f"[{index}] {port}/tcp                    ALLOW IN    {source}{suffix}")
    return "\n".join(lines) + "\n"


def test_ufw_disable_ipv6_replaces_and_appends(tmp_path: Path) -> None:
    config = tmp_path / "ufw"
    config.write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n', encoding="utf-8")
    store = AtomicFileStore()
    manager = UfwFirewallManager(_RecordingRunner(), store, config)
    manager.disable_ipv6()
    assert config.read_text(encoding="utf-8") == 'IPV6=no\nDEFAULT_INPUT_POLICY="DROP"\n'
    assert _mode(config) == 0o644
    fresh = tmp_path / "ufw-fresh"
    fresh.write_text('DEFAULT_OUTPUT_POLICY="ACCEPT"\n', encoding="utf-8")
    UfwFirewallManager(_RecordingRunner(), store, fresh).disable_ipv6()
    assert fresh.read_text(encoding="utf-8") == 'DEFAULT_OUTPUT_POLICY="ACCEPT"\nIPV6=no\n'


def test_ufw_snapshot_round_trip_restores_ipv6_and_state(tmp_path: Path) -> None:
    config = tmp_path / "ufw"
    config.write_text("IPV6=yes\n", encoding="utf-8")
    snapshot = tmp_path / "ufw-preinstall.snapshot.json"
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "verbose"): CommandResult(0, "Status: inactive\n", ""),
                ("ufw", "status", "numbered"): CommandResult(0, "Status: inactive\n", ""),
            }
        )
    )
    manager = UfwFirewallManager(runner, AtomicFileStore(), config)
    manager.save_preinstall_snapshot(snapshot)
    stored = json.loads(snapshot.read_text(encoding="utf-8"))
    assert stored["schema_version"] == 1
    assert stored["active"] is False
    assert stored["ufw_default_ipv6"] == "yes"
    assert _mode(snapshot) == 0o600
    manager.disable_ipv6()
    assert config.read_text(encoding="utf-8") == "IPV6=no\n"
    manager.validate_snapshot(snapshot)
    assert config.read_text(encoding="utf-8") == "IPV6=no\n"
    assert ("ufw", "--force", "disable") not in runner.calls


def test_ufw_snapshot_rejects_unknown_schema(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
    with pytest.raises(ConfigError, match="装前快照"):
        UfwFirewallManager(
            _RecordingRunner(), AtomicFileStore(), tmp_path / "ufw"
        ).validate_snapshot(snapshot)


def test_ufw_delete_stale_rules_deletes_by_rule_number(tmp_path: Path) -> None:
    status = _ufw_status(
        [
            (443, "Anywhere", "easy_x-managed"),
            (8443, "198.41.128.0/17", "easy_x-managed"),
            (10086, "Anywhere", "operator rule"),
        ]
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")
    manager.delete_stale_rules(only_port=8443)
    assert [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")] == [
        ("ufw", "--force", "delete", "2")
    ]

    reserved = _RecordingRunner(
        _table({("ufw", "status", "numbered"): CommandResult(0, status, "")})
    )
    UfwFirewallManager(reserved, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules(
        reserved_ports=(443,)
    )
    assert [call for call in reserved.calls if call[:3] == ("ufw", "--force", "delete")] == [
        ("ufw", "--force", "delete", "2")
    ]


def test_ufw_skips_ipv6_rules(tmp_path: Path) -> None:
    status = (
        "Status: active\n"
        "\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 443/tcp (v6)               ALLOW IN    Anywhere (v6)              "
        "# easy_x-managed\n"
    )
    runner = _RecordingRunner(_table({("ufw", "status", "numbered"): CommandResult(0, status, "")}))
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")
    manager.delete_stale_rules()
    assert [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")] == []


def _ufw_backend(
    rules: list[tuple[int, str, str]],
) -> Callable[[tuple[str, ...]], CommandResult]:
    """Stateful ufw double: renders the ruleset and honours managed-rule deletes."""

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:3] == ("ufw", "status", "numbered"):
            return CommandResult(0, _ufw_status(rules), "")
        if argv[:3] == ("ufw", "status", "verbose"):
            return CommandResult(0, "Status: active\n", "")
        if argv[:3] == ("ufw", "--force", "delete"):
            number = int(argv[3])
            if 1 <= number <= len(rules):
                del rules[number - 1]
            return CommandResult(0, "Rule deleted\n", "")
        if argv[:2] == ("ufw", "allow"):
            if argv[2] == "from":
                rules.append((int(argv[7]), argv[3], "easy_x-managed"))
            else:
                rules.append((int(argv[2].split("/")[0]), "Anywhere", "easy_x-managed"))
            return CommandResult(0, "Rule added\n", "")
        return CommandResult(0, "", "")

    return responder


def test_ufw_delete_stale_rules_removes_every_managed_rule(tmp_path: Path) -> None:
    rules: list[tuple[int, str, str]] = [
        (443, "Anywhere", "easy_x-managed"),
        (8443, "Anywhere", "easy_x-managed"),
    ]
    runner = _RecordingRunner(_ufw_backend(rules))
    UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()
    deletes = [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")]
    assert [call[3] for call in deletes] == ["2", "1"]
    assert rules == []


def test_ufw_delete_stale_rules_propagates_a_failing_delete(tmp_path: Path) -> None:
    status = _ufw_status([(443, "Anywhere", "easy_x-managed")])
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "numbered"): CommandResult(0, status, ""),
                ("ufw", "--force", "delete", "1"): CommandResult(1, "", "denied"),
            }
        )
    )
    with pytest.raises(ExternalCommandError):
        UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()


def test_ufw_delete_stale_rules_preserves_unmanaged_rules_on_the_same_port(
    tmp_path: Path,
) -> None:
    rules: list[tuple[int, str, str]] = [
        (443, "Anywhere", ""),
        (443, "198.41.128.0/17", "easy_x-managed"),
    ]
    runner = _RecordingRunner(_ufw_backend(rules))

    UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw").delete_stale_rules()

    assert rules == [(443, "Anywhere", "")]
    deletes = [call for call in runner.calls if call[:3] == ("ufw", "--force", "delete")]
    assert deletes == [("ufw", "--force", "delete", "2")]


def test_ufw_recover_corrupt_snapshot_keeps_the_original_bytes(tmp_path: Path) -> None:
    defaults = tmp_path / "ufw"
    defaults.write_text("IPV6=no\n", encoding="utf-8")
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{broken", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                ("ufw", "status", "verbose"): CommandResult(0, "Status: active\n", ""),
                ("ufw", "status", "numbered"): CommandResult(0, "", ""),
            }
        )
    )
    manager = UfwFirewallManager(runner, AtomicFileStore(), defaults)

    warning = manager.recover_corrupt_snapshot(snapshot, b"{broken")

    backup = Path(f"{snapshot}.invalid.bak")
    assert backup.read_text(encoding="utf-8") == "{broken"
    assert _mode(backup) == 0o600
    assert "已另存为" in warning
    manager.validate_snapshot(snapshot)


def test_ufw_recover_corrupt_snapshot_refuses_a_foreign_backup(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{broken", encoding="utf-8")
    backup = Path(f"{snapshot}.invalid.bak")
    backup.write_text("other bytes", encoding="utf-8")
    manager = UfwFirewallManager(
        _RecordingRunner(), AtomicFileStore(), tmp_path / "ufw"
    )

    with pytest.raises(ConfigError, match="备份位已被占用"):
        manager.recover_corrupt_snapshot(snapshot, b"{broken")

    assert snapshot.read_text(encoding="utf-8") == "{broken"
    assert backup.read_text(encoding="utf-8") == "other bytes"


def test_ufw_rejects_invalid_port_and_cidr(tmp_path: Path) -> None:
    manager = UfwFirewallManager(_RecordingRunner(), AtomicFileStore(), tmp_path / "ufw")
    with pytest.raises(ValidationError):
        manager.allow_tcp_port(70000)
    with pytest.raises(ValidationError):
        manager.allow_tcp_port(443, from_cidr="1.2.3.4/33")


def test_ufw_allow_tcp_port_renders_the_exact_argv(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    manager = UfwFirewallManager(runner, AtomicFileStore(), tmp_path / "ufw")

    manager.allow_tcp_port(443)

    assert runner.calls == [("ufw", "allow", "443/tcp", "comment", "easy_x-managed")]

    manager.allow_tcp_port(8443, from_cidr="198.51.100.7/24")

    assert runner.calls[-1] == (
        "ufw",
        "allow",
        "from",
        "198.51.100.0/24",
        "to",
        "any",
        "port",
        "8443",
        "proto",
        "tcp",
        "comment",
        "easy_x-managed",
    )


_MANGLE_COUNTER_ROW = (
    "{packets:>8} {byte_count:>8}  tcp  --  {if_in:<6} {if_out:<6} "
    "0.0.0.0/0            0.0.0.0/0            tcp {option}"
)


def _mangle_row(packets: int, byte_count: int, if_in: str, if_out: str, option: str) -> str:
    return _MANGLE_COUNTER_ROW.format(
        packets=packets, byte_count=byte_count, if_in=if_in, if_out=if_out, option=option
    )


def _mangle_listing(*rows: str) -> str:
    header = (
        "    pkts      bytes target     prot opt in     out     source               destination"
    )
    return "\n".join(["Chain easy_x-cdn (1 references)", header, *rows]) + "\n"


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


_RENDERED_PROBE_RULE = (
    "-A INPUT ! -i lo -p tcp -m tcp --dport 443 --tcp-flags FIN,SYN,RST,ACK SYN "
    '-m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "GFW_CHK: "'
)


def test_probe_log_rule_matching_uses_token_boundaries() -> None:
    assert ProbeLogManager.is_owned_rule_line(_RENDERED_PROBE_RULE)
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace("--dport 443", "--dport 4430")
    )
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace("-A INPUT", "-A OUTPUT")
    )
    assert not ProbeLogManager.is_owned_rule_line(
        _RENDERED_PROBE_RULE.replace('--log-prefix "GFW_CHK: "', '--log-prefix "OTHER: "')
    )


def test_probe_log_install_writes_dropin_and_rule(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    runner = _RecordingRunner(
        _table({("iptables", "-w", "5", "-S", "INPUT"): CommandResult(0, "", "")})
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).install()
    dropin = journald / PROBE_LOG_DROPIN_NAME
    assert dropin.read_text(encoding="utf-8") == "[Journal]\nMaxRetentionSec=30day\n"
    assert _mode(dropin) == 0o644
    assert runner.calls[0] == ("systemctl", "restart", "systemd-journald")
    assert runner.calls[1] == ("iptables", "-w", "5", "-S", "INPUT")
    assert runner.calls[2] == (
        "iptables",
        "-w",
        "5",
        "-I",
        "INPUT",
        "1",
        "!",
        "-i",
        "lo",
        "-p",
        "tcp",
        "--dport",
        "443",
        "--syn",
        "-m",
        "limit",
        "--limit",
        "10/min",
        "--limit-burst",
        "20",
        "-j",
        "LOG",
        "--log-prefix",
        "GFW_CHK: ",
    )


def test_probe_log_install_is_idempotent(tmp_path: Path) -> None:
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), tmp_path / "journald.conf.d").install()
    assert ("iptables", "-w", "5", "-S", "INPUT") in runner.calls
    assert not any(call[:4] == ("iptables", "-w", "5", "-I") for call in runner.calls)


def test_probe_log_remove_deletes_rules_and_dropin(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    journald.mkdir()
    (journald / PROBE_LOG_DROPIN_NAME).write_text("[Journal]\n", encoding="utf-8")
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).remove()
    assert runner.calls[0] == ("iptables", "-w", "5", "-S", "INPUT")
    assert runner.calls[1][:5] == ("iptables", "-w", "5", "-D", "INPUT")
    assert runner.calls[1][5:] == (
        "!",
        "-i",
        "lo",
        "-p",
        "tcp",
        "-m",
        "tcp",
        "--dport",
        "443",
        "--tcp-flags",
        "FIN,SYN,RST,ACK",
        "SYN",
        "-m",
        "limit",
        "--limit",
        "10/min",
        "--limit-burst",
        "20",
        "-j",
        "LOG",
        "--log-prefix",
        "GFW_CHK: ",
    )
    assert runner.calls[2] == ("systemctl", "restart", "systemd-journald")
    assert not (journald / PROBE_LOG_DROPIN_NAME).exists()


def test_probe_log_remove_does_not_swallow_failures(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(0, _RENDERED_PROBE_RULE + "\n", ""),
        (
            "iptables",
            "-w",
            "5",
            "-D",
            "INPUT",
            "!",
            "-i",
            "lo",
            "-p",
            "tcp",
            "-m",
            "tcp",
            "--dport",
            "443",
            "--tcp-flags",
            "FIN,SYN,RST,ACK",
            "SYN",
            "-m",
            "limit",
            "--limit",
            "10/min",
            "--limit-burst",
            "20",
            "-j",
            "LOG",
            "--log-prefix",
            "GFW_CHK: ",
        ): CommandResult(1, "", "iptables failed"),
    }
    runner = _RecordingRunner(_table(entries))
    with pytest.raises(ExternalCommandError):
        ProbeLogManager(runner, AtomicFileStore(), tmp_path / "journald.conf.d").remove()


def test_analyze_probe_logs_filters_and_ranks() -> None:
    lines = [
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.9 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=203.0.113.5 DST=203.0.113.5 DPT=443 PROTO=TCP",
        "kernel: GFW_CHK: IN=eth0 SRC=198.51.100.7 DST=203.0.113.5 DPT=4430 PROTO=TCP",
        "kernel: unrelated SRC=198.51.100.7 DPT=443",
        "kernel: GFW_CHK: IN=eth0 SRC=not-an-ip DPT=443",
    ]
    summary = analyze_probe_logs(lines, my_ips=["203.0.113.5"])
    assert summary.total_events == 3
    assert summary.unique_ips == 2
    assert summary.top_sources == (("198.51.100.7", 2), ("198.51.100.9", 1))
    assert summary.excluded_ips == frozenset({"203.0.113.5"})
    trimmed = analyze_probe_logs(lines, my_ips=["203.0.113.5"], top_n=1)
    assert trimmed.top_sources == (("198.51.100.7", 2),)
    with pytest.raises(ValidationError):
        analyze_probe_logs(lines, my_ips=["203.0.113.400"])


def _host_initializer(
    tmp_path: Path, runner: _RecordingRunner, virtual: Mapping[Path, str] | None = None
) -> HostInitializer:
    return HostInitializer(
        runner,
        _VirtualStore(virtual if virtual is not None else {}),
        sysctl_file=tmp_path / "sysctl.d" / "99-easy_x.conf",
        sshd_dropin_file=tmp_path / "sshd_config.d" / "99-easy_x-port.conf",
        fstab_file=tmp_path / "fstab",
        fail2ban_jail_file=tmp_path / "fail2ban" / "99-easy_x-sshd.conf",
    )


_LOW_MEMORY = {Path("/proc/meminfo"): "MemTotal:         512000 kB\n"}
_SWAPS_HEADER = "Filename\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
_NO_SWAP = {Path("/proc/swaps"): _SWAPS_HEADER}


def test_host_init_creates_swap_and_persists_fstab(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    swap_file.write_bytes(b"")
    runner = _RecordingRunner()
    initializer = _host_initializer(tmp_path, runner, {**_LOW_MEMORY, **_NO_SWAP})
    (tmp_path / "fstab").write_text("UUID=abc / ext4 defaults 0 1\n", encoding="utf-8")
    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is True
    assert runner.calls == [
        ("fallocate", "-l", "64M", str(swap_file)),
        ("mkswap", str(swap_file)),
        ("swapon", str(swap_file)),
    ]
    assert (tmp_path / "fstab").read_text(encoding="utf-8") == (
        "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n".replace(
            "/swapfile", str(swap_file)
        )
    )
    swapped = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): (
                f"Filename\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
                f"{swap_file}                          file\t\t1024\t\t0\t\t-2\n"
            ),
        },
    )
    assert swapped.ensure_swap(swap_file=swap_file, swap_size_mb=64) is False
    assert (tmp_path / "fstab").read_text(encoding="utf-8").count("none swap sw 0 0") == 1


def test_host_init_falls_back_to_dd_when_fallocate_fails(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    swap_file.write_bytes(b"")

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "fallocate":
            return CommandResult(1, "", "Operation not supported")
        return CommandResult(0, "", "")

    runner = _RecordingRunner(responder)
    initializer = _host_initializer(tmp_path, runner, {**_LOW_MEMORY, **_NO_SWAP})
    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is True
    assert runner.calls[1] == (
        "dd",
        "if=/dev/zero",
        f"of={swap_file}",
        "bs=1M",
        "count=64",
    )


def test_host_init_skips_swap_on_large_or_swapped_hosts(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    large = _host_initializer(
        tmp_path, runner, {Path("/proc/meminfo"): "MemTotal:        4096000 kB\n"}
    )
    assert large.ensure_swap(swap_file=tmp_path / "swapfile") is False
    swapped = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): (
                f"{_SWAPS_HEADER}/swapfile                               "
                "file\t\t1024\t\t0\t\t-2\n"
            ),
        },
    )
    assert swapped.ensure_swap(swap_file=tmp_path / "swapfile") is False
    assert runner.calls == []


def test_host_init_installs_apt_packages_after_update(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    _host_initializer(tmp_path, runner).install_apt_packages(["ufw", "fail2ban"])
    assert runner.calls == [
        ("apt-get", "update"),
        ("apt-get", "install", "-y", "--no-install-recommends", "ufw", "fail2ban"),
    ]
    assert runner.envs == [
        {"DEBIAN_FRONTEND": "noninteractive"},
        {"DEBIAN_FRONTEND": "noninteractive"},
    ]


def test_host_init_configures_and_restores_sysctl(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    initializer = _host_initializer(tmp_path, runner)
    initializer.configure_ipv4_and_bbr()
    sysctl_file = tmp_path / "sysctl.d" / "99-easy_x.conf"
    content = sysctl_file.read_text(encoding="utf-8")
    assert "net.ipv6.conf.all.disable_ipv6 = 1" in content
    assert "net.ipv4.tcp_congestion_control = bbr" in content
    assert runner.calls == [("sysctl", "--system")]
    initializer.configure_ipv4_and_bbr(enable_bbr=False)
    assert "bbr" not in sysctl_file.read_text(encoding="utf-8")
    assert runner.calls == [("sysctl", "--system"), ("sysctl", "--system")]


def test_host_init_applies_ssh_port_and_verifies_effective_config(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22222\n", ""),
    }
    runner = _RecordingRunner(_table(entries))
    initializer = _host_initializer(tmp_path, runner)
    initializer.configure_ssh_port(22222)
    dropin = tmp_path / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    assert runner.calls[-1] == ("systemctl", "reload", "ssh")


@pytest.mark.parametrize("effective_ports", ["port 22\n"])
def test_host_init_rejects_ssh_ports_that_do_not_take_effect(
    tmp_path: Path, effective_ports: str
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, effective_ports, ""),
    }
    runner = _RecordingRunner(_table(entries))
    initializer = _host_initializer(tmp_path, runner)
    with pytest.raises(ExternalCommandError):
        initializer.configure_ssh_port(22222)
    assert not (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").exists()
    assert ("systemctl", "reload", "ssh") not in runner.calls


def test_host_init_accepts_a_base_image_that_also_keeps_port_22(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\nport 22222\n", ""),
    }
    runner = _RecordingRunner(_table(entries))
    _host_initializer(tmp_path, runner).configure_ssh_port(22222)
    assert (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").read_text(
        encoding="utf-8"
    ) == "Port 22222\n"
    assert ("systemctl", "reload", "ssh") in runner.calls


def test_host_init_configures_fail2ban(tmp_path: Path) -> None:
    inactive = _RecordingRunner(
        _table(
            {
                ("systemctl", "is-active", "--quiet", "fail2ban"): CommandResult(
                    3, "inactive\n", ""
                ),
            }
        )
    )
    initializer = _host_initializer(tmp_path, inactive)
    initializer.configure_fail2ban(ssh_port=22222)
    jail = tmp_path / "fail2ban" / "99-easy_x-sshd.conf"
    assert jail.read_text(encoding="utf-8") == (
        "[sshd]\nenabled = true\nport = 22222\nbanaction = ufw\n"
    )
    assert inactive.calls[-1] == ("systemctl", "enable", "--now", "fail2ban")

    active = _RecordingRunner(
        _table(
            {
                ("systemctl", "is-active", "--quiet", "fail2ban"): CommandResult(0, "active\n", ""),
            }
        )
    )
    _host_initializer(tmp_path, active).configure_fail2ban(ssh_port=22222)
    assert active.calls[-1] == ("systemctl", "reload-or-restart", "fail2ban")
    assert "port = 22222" in jail.read_text(encoding="utf-8")


def _tar_gz(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, payload in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _installer(
    tmp_path: Path, runner: _RecordingRunner, responses: Mapping[str, HttpResponse]
) -> tuple[CoreInstaller, PathLayout, _FakeHttpClient]:
    layout = PathLayout.for_root(tmp_path)
    http = _FakeHttpClient(responses)
    return CoreInstaller(runner, http, AtomicFileStore(), layout), layout, http


def _version_runner(output: str) -> _RecordingRunner:
    return _RecordingRunner(lambda argv: CommandResult(0, output, ""))


_XRAY_TAG = "v25.9.11"
_XRAY_VERSION = "25.9.11"
_XRAY_ASSET = "Xray-linux-64.zip"
_XRAY_BASE = f"{XRAY_RELEASE_BASE}/{_XRAY_TAG}"


def _zip_bytes(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, payload in files.items():
            bundle.writestr(name, payload)
    return buffer.getvalue()


def _zip_with_symlink(name: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        info = zipfile.ZipInfo(name)
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        bundle.writestr(info, "/etc/passwd")
    return buffer.getvalue()


def _xray_responses(
    archive: bytes, *, dgst: bytes | None = None
) -> dict[str, HttpResponse]:
    digest = hashlib.sha256(archive).hexdigest()
    document = (
        dgst
        if dgst is not None
        else f"SHA2-256= {digest}\nSHA2-512= {'a' * 128}\n".encode()
    )
    return {
        XRAY_LATEST_RELEASE_URL: HttpResponse(
            200,
            {},
            b"",
            f"https://github.com/XTLS/Xray-core/releases/tag/{_XRAY_TAG}",
        ),
        f"{_XRAY_BASE}/{_XRAY_ASSET}.dgst": HttpResponse(200, {}, document),
        f"{_XRAY_BASE}/{_XRAY_ASSET}": HttpResponse(200, {}, archive),
    }


def test_normalize_arch_maps_release_names() -> None:
    assert normalize_arch("x86_64") == "amd64"
    assert normalize_arch("AMD64") == "amd64"
    assert normalize_arch("aarch64") == "arm64"
    assert normalize_arch("arm64") == "arm64"
    with pytest.raises(ValidationError):
        normalize_arch("mips")


def test_install_xray_verifies_and_replaces_binary(tmp_path: Path) -> None:
    binary = b"#!/bin/sh\necho 'Xray 25.9.11 (Xray, Penetrates Everything.)'\n"
    archive = _zip_bytes({"xray": binary, "LICENSE": b"license"})
    installer, layout, http = _installer(
        tmp_path,
        _version_runner(f"Xray {_XRAY_VERSION} (Xray, Penetrates Everything.)\n"),
        _xray_responses(archive),
    )
    result = installer.install_xray(arch="x86_64")
    assert result.core == "xray"
    assert result.version == _XRAY_VERSION
    assert result.arch == "amd64"
    assert result.binary_path == layout.xray_bin
    assert layout.xray_bin.read_bytes() == binary
    assert _mode(layout.xray_bin) == 0o755
    assert http.calls == [
        f"GET {XRAY_LATEST_RELEASE_URL}",
        f"GET {_XRAY_BASE}/{_XRAY_ASSET}.dgst",
        f"GET {_XRAY_BASE}/{_XRAY_ASSET}",
    ]


def test_install_xray_accepts_colon_digest_format(tmp_path: Path) -> None:
    archive = _zip_bytes({"xray": b"#!/bin/sh\necho 'Xray 25.9.11'\n"})
    digest = hashlib.sha256(archive).hexdigest()
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(f"Xray {_XRAY_VERSION} (Xray, Penetrates Everything.)\n"),
        _xray_responses(archive, dgst=f"SHA2-256: {digest}\n".encode()),
    )
    assert installer.install_xray(arch="amd64").version == _XRAY_VERSION
    assert layout.xray_bin.exists()


def test_install_xray_rejects_digest_mismatch(tmp_path: Path) -> None:
    archive = _zip_bytes({"xray": b"payload"})
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(f"Xray {_XRAY_VERSION}\n"),
        _xray_responses(archive, dgst=f"SHA2-256= {'a' * 64}\n".encode()),
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")
    assert layout.xray_bin.read_bytes() == b"old-binary"


@pytest.mark.parametrize(
    "dgst",
    [
        b"",
        b"MD5= d41d8cd98f00b204e9800998ecf8427e\n",
        b"SHA2-256= aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        b"SHA2-256= bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
    ],
    ids=["empty", "no-sha256", "ambiguous"],
)
def test_install_xray_rejects_unusable_digest_files(tmp_path: Path, dgst: bytes) -> None:
    archive = _zip_bytes({"xray": b"payload"})
    installer, layout, _ = _installer(
        tmp_path, _version_runner(f"Xray {_XRAY_VERSION}\n"), _xray_responses(archive, dgst=dgst)
    )
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")


def test_install_xray_rejects_unresolved_latest_tag(tmp_path: Path) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        {
            XRAY_LATEST_RELEASE_URL: HttpResponse(
                200, {}, b"", "https://github.com/XTLS/Xray-core/releases"
            )
        },
    )
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")


def test_install_xray_rejects_failed_version_self_check(tmp_path: Path) -> None:
    archive = _zip_bytes({"xray": b"#!/bin/sh\necho 'Xray 0.0.0'\n"})
    installer, layout, _ = _installer(
        tmp_path, _version_runner("Xray 0.0.0\n"), _xray_responses(archive)
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")
    assert layout.xray_bin.read_bytes() == b"old-binary"


@pytest.mark.parametrize(
    "archive",
    [
        _zip_bytes({"../../etc/easy_x/xray": b"payload"}),
        _zip_with_symlink("xray"),
        _zip_bytes({"xray": b"first", "nested/xray": b"second"}),
        _zip_bytes({"other-binary": b"payload"}),
    ],
    ids=["path-traversal", "symlink", "duplicate", "missing"],
)
def test_install_xray_rejects_unsafe_archives(tmp_path: Path, archive: bytes) -> None:
    installer, layout, _ = _installer(
        tmp_path, _version_runner(f"Xray {_XRAY_VERSION}\n"), _xray_responses(archive)
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")
    assert layout.xray_bin.read_bytes() == b"old-binary"
    assert [path.name for path in layout.xray_bin.parent.iterdir()] == ["xray"]


def test_install_xray_rejects_corrupt_archive(tmp_path: Path) -> None:
    archive = b"not a zip stream at all"
    installer, layout, _ = _installer(
        tmp_path, _version_runner(f"Xray {_XRAY_VERSION}\n"), _xray_responses(archive)
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")
    assert layout.xray_bin.read_bytes() == b"old-binary"


def _caddy_urls(arch: str) -> tuple[str, str]:
    base = f"{CADDY_RELEASE_BASE}/v{CADDY_VERSION}"
    return (
        f"{base}/caddy_{CADDY_VERSION}_checksums.txt",
        f"{base}/caddy_{CADDY_VERSION}_linux_{arch}.tar.gz",
    )


def _caddy_responses(
    archive: bytes, *, arch: str = "amd64", checksums: str | None = None, body: bytes | None = None
) -> tuple[dict[str, HttpResponse], str]:
    checksums_url, archive_url = _caddy_urls(arch)
    digest = hashlib.sha512(archive).hexdigest()
    asset = f"caddy_{CADDY_VERSION}_linux_{arch}.tar.gz"
    document = f"{digest}  {asset}\n" if checksums is None else checksums
    responses = {
        checksums_url: HttpResponse(200, {}, document.encode()),
        archive_url: HttpResponse(200, {}, archive if body is None else body),
    }
    return responses, digest


def _pin_caddy_digest(monkeypatch: pytest.MonkeyPatch, arch: str, digest: str) -> None:
    monkeypatch.setattr(core_installer_module, "CADDY_SHA512", {arch: digest})


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_install_caddy_verifies_and_replaces_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str
) -> None:
    binary = f"#!/bin/sh\necho 'v{CADDY_VERSION} h1:fake+'\n".encode()
    archive = _tar_gz({"caddy": binary, "LICENSE": b"license"})
    responses, digest = _caddy_responses(archive, arch=arch)
    _pin_caddy_digest(monkeypatch, arch, digest)
    installer, layout, http = _installer(
        tmp_path, _version_runner(f"v{CADDY_VERSION} h1:fake+\n"), responses
    )

    result = installer.install_caddy(arch=arch)

    assert (result.core, result.version, result.binary_path, result.arch) == (
        "caddy",
        CADDY_VERSION,
        layout.caddy_bin,
        arch,
    )
    assert layout.caddy_bin.read_bytes() == binary
    assert _mode(layout.caddy_bin) == 0o755
    assert http.calls == [f"GET {url}" for url in _caddy_urls(arch)]
    assert [path.name for path in layout.caddy_bin.parent.iterdir()] == ["caddy"]


def test_install_caddy_rejects_checksum_files_without_the_target_asset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"caddy": b"#!/bin/sh\n"})
    digest = hashlib.sha512(archive).hexdigest()
    responses, _digest = _caddy_responses(
        archive, checksums=f"{digest}  caddy_{CADDY_VERSION}_linux_arm64.tar.gz\n"
    )
    _pin_caddy_digest(monkeypatch, "amd64", digest)
    installer, layout, http = _installer(tmp_path, _version_runner("v0\n"), responses)
    layout.caddy_bin.parent.mkdir(parents=True)
    layout.caddy_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert layout.caddy_bin.read_bytes() == b"old-binary"
    assert http.calls == [f"GET {_caddy_urls('amd64')[0]}"]


def test_install_caddy_rejects_ambiguous_checksum_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"caddy": b"#!/bin/sh\n"})
    digest = hashlib.sha512(archive).hexdigest()
    asset = f"caddy_{CADDY_VERSION}_linux_amd64.tar.gz"
    responses, _ = _caddy_responses(
        archive, checksums=f"{digest}  {asset}\n{'b' * 128}  {asset}\n"
    )
    _pin_caddy_digest(monkeypatch, "amd64", digest)
    installer, _layout, http = _installer(tmp_path, _version_runner("v0\n"), responses)

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert http.calls == [f"GET {_caddy_urls('amd64')[0]}"]


def test_install_caddy_rejects_a_checksum_that_is_not_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"caddy": b"#!/bin/sh\n"})
    responses, _digest = _caddy_responses(archive)
    _pin_caddy_digest(monkeypatch, "amd64", "c" * 128)
    installer, layout, http = _installer(tmp_path, _version_runner("v0\n"), responses)
    layout.caddy_bin.parent.mkdir(parents=True)
    layout.caddy_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert layout.caddy_bin.read_bytes() == b"old-binary"
    assert http.calls == [f"GET {_caddy_urls('amd64')[0]}"]


def test_install_caddy_rejects_an_archive_that_does_not_match_the_checksum(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"caddy": b"#!/bin/sh\n"})
    responses, digest = _caddy_responses(archive, body=b"tampered archive")
    _pin_caddy_digest(monkeypatch, "amd64", digest)
    installer, layout, _ = _installer(tmp_path, _version_runner("v0\n"), responses)
    layout.caddy_bin.parent.mkdir(parents=True)
    layout.caddy_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert layout.caddy_bin.read_bytes() == b"old-binary"


def test_install_caddy_rejects_a_failed_version_self_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"caddy": b"#!/bin/sh\necho 'v0.0.0'\n"})
    responses, digest = _caddy_responses(archive)
    _pin_caddy_digest(monkeypatch, "amd64", digest)
    installer, layout, _ = _installer(tmp_path, _version_runner("v0.0.0\n"), responses)
    layout.caddy_bin.parent.mkdir(parents=True)
    layout.caddy_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert layout.caddy_bin.read_bytes() == b"old-binary"
    assert [path.name for path in layout.caddy_bin.parent.iterdir()] == ["caddy"]


def test_install_caddy_rejects_an_archive_with_a_traversing_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _tar_gz({"../../etc/easy_x/caddy": b"payload"})
    responses, digest = _caddy_responses(archive)
    _pin_caddy_digest(monkeypatch, "amd64", digest)
    installer, layout, _ = _installer(tmp_path, _version_runner("v0\n"), responses)
    layout.caddy_bin.parent.mkdir(parents=True)
    layout.caddy_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_caddy(arch="amd64")

    assert layout.caddy_bin.read_bytes() == b"old-binary"


@pytest.mark.parametrize("probe", ["is-active", "is-enabled"])
def test_host_init_refuses_to_migrate_while_ssh_socket_owns_the_port(
    tmp_path: Path, probe: str
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("systemctl", probe, "--quiet", "ssh.socket"): CommandResult(0, "", ""),
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\n", ""),
    }
    initializer = _host_initializer(tmp_path, _RecordingRunner(_table(entries)))
    with pytest.raises(ConfigError, match="ssh.socket"):
        initializer.assert_ssh_port_changeable()
    assert not (tmp_path / "sshd_config.d" / "99-easy_x-port.conf").exists()


def test_host_init_allows_a_migration_without_socket_activation(tmp_path: Path) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("systemctl", "is-active", "--quiet", "ssh.socket"): CommandResult(3, "", ""),
        ("systemctl", "is-enabled", "--quiet", "ssh.socket"): CommandResult(1, "", ""),
    }
    _host_initializer(
        tmp_path, _RecordingRunner(_table(entries))
    ).assert_ssh_port_changeable()


def test_resolve_local_arch_refuses_unknown_machines() -> None:
    with pytest.raises(ConfigError, match="不支持的 CPU 架构"):
        resolve_local_arch("riscv64")
    assert resolve_local_arch("x86_64") == "amd64"
    assert resolve_local_arch("aarch64") == "arm64"


def test_probe_log_rejects_a_non_positive_top_n() -> None:
    for top_n in (0, -3, True):
        with pytest.raises(ValidationError):
            analyze_probe_logs(["GFW_CHK: SRC=203.0.113.9 DPT=443"], top_n=top_n)


def test_probe_log_excludes_normalised_ipv6_sources() -> None:
    lines = ["kernel: GFW_CHK: SRC=203.0.113.9 DPT=443"]
    summary = analyze_probe_logs(lines, my_ips=["2001:0db8:0000::1", "203.0.113.9"])
    assert summary.total_events == 0
    assert summary.excluded_ips == frozenset({"2001:db8::1", "203.0.113.9"})


def test_probe_log_rewrites_the_dropin_only_when_it_changed(tmp_path: Path) -> None:
    journald = tmp_path / "journald.conf.d"
    journald.mkdir()
    (journald / PROBE_LOG_DROPIN_NAME).write_text(
        "[Journal]\nMaxRetentionSec=30day\n", encoding="utf-8"
    )
    runner = _RecordingRunner(
        _table(
            {
                ("iptables", "-w", "5", "-S", "INPUT"): CommandResult(
                    0, _RENDERED_PROBE_RULE + "\n", ""
                )
            }
        )
    )
    ProbeLogManager(runner, AtomicFileStore(), journald).install()
    assert not any(call[:2] == ("systemctl", "restart") for call in runner.calls)


def test_systemd_batch_install_and_remove_reload_once(tmp_path: Path) -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), tmp_path)
    systemd.install_units(
        (("easy_x-a.service", "[Unit]\n"), ("easy_x-b.timer", "[Timer]\n"))
    )
    assert (tmp_path / "easy_x-a.service").exists()
    assert (tmp_path / "easy_x-b.timer").exists()
    systemd.remove_units(("easy_x-a.service", "easy_x-b.timer"))
    assert not (tmp_path / "easy_x-a.service").exists()


def test_systemd_rejects_a_unit_name_outside_the_allowlist() -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), Path("/run"))
    for name in ("../evil.service", "easy_x.service\n", "easy_x"):
        with pytest.raises(ValidationError):
            systemd.install_unit(name, "[Unit]\n")


def test_systemd_refuses_a_directive_that_injects_lines() -> None:
    systemd = SystemdManager(_RecordingRunner(), AtomicFileStore(), Path("/run"))
    with pytest.raises(ValidationError):
        systemd.render_service_unit(
            description="easy_x\nUser=root", exec_start="/usr/bin/true"
        )


def test_core_self_check_runs_from_the_install_directory(tmp_path: Path) -> None:
    binary = b"#!/bin/sh\necho 'Xray 25.9.11'\n"
    archive = _zip_bytes({"xray": binary})
    runner = _version_runner(f"Xray {_XRAY_VERSION} (Xray, Penetrates Everything.)\n")
    installer, layout, _ = _installer(tmp_path, runner, _xray_responses(archive))
    layout.xray_bin.parent.mkdir(parents=True)

    installer.install_xray(arch="amd64")

    self_check = [call for call in runner.calls if call[0].endswith("self-check")]
    assert self_check
    assert Path(self_check[0][0]).parent == layout.xray_bin.parent
    assert not any(entry.name.endswith("self-check") for entry in layout.xray_bin.parent.iterdir())


def test_host_init_backfills_fstab_for_an_already_active_swap(tmp_path: Path) -> None:
    swap_file = tmp_path / "swapfile"
    runner = _RecordingRunner()
    initializer = _host_initializer(
        tmp_path,
        runner,
        {
            **_LOW_MEMORY,
            Path("/proc/swaps"): f"{_SWAPS_HEADER}{swap_file}  file 1024 0 -2\n",
        },
    )
    fstab = tmp_path / "fstab"
    fstab.write_text("UUID=abc / ext4 defaults 0 1\n", encoding="utf-8")

    assert initializer.ensure_swap(swap_file=swap_file, swap_size_mb=64) is False

    assert fstab.read_text(encoding="utf-8") == (
        f"UUID=abc / ext4 defaults 0 1\n{swap_file} none swap sw 0 0\n"
    )
    assert runner.calls == []


def test_host_init_restores_an_existing_ssh_dropin_when_the_new_port_fails(
    tmp_path: Path,
) -> None:
    entries: dict[tuple[str, ...], CommandResult] = {
        ("sshd", "-t"): CommandResult(0, "", ""),
        ("sshd", "-T"): CommandResult(0, "port 22\n", ""),
    }
    initializer = _host_initializer(tmp_path, _RecordingRunner(_table(entries)))
    dropin = tmp_path / "sshd_config.d" / "99-easy_x-port.conf"
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("Port 22\n", encoding="utf-8")

    with pytest.raises(ExternalCommandError):
        initializer.configure_ssh_port(22222)

    assert dropin.read_text(encoding="utf-8") == "Port 22\n"
