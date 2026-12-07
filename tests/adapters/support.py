"""End-to-end tests for the local and system adapters (fake ports, isolated files)."""




import hashlib
import http.client
import io
import json
import stat
import tarfile
import urllib.request
import zipfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from easy_x.adapters import core_installer as core_installer_module
from easy_x.adapters.core_installer import CoreInstaller
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.host_init import HostInitializer
from easy_x.adapters.http import _HttpsOnlyRedirectHandler
from easy_x.domain.constants import (
    CADDY_RELEASE_BASE,
    CADDY_VERSION,
    SINGBOX_LATEST_RELEASE_API_URL,
    SINGBOX_RELEASE_BASE,
    XRAY_LATEST_RELEASE_URL,
    XRAY_RELEASE_BASE,
)
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandResult, HttpResponse

_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"

_ADAPTERS_ROOT = _SRC_ROOT / "easy_x" / "adapters"

_ALLOWED_ADAPTER_STDLIB = {
    "process.py": frozenset({"subprocess"}),
    "http.py": frozenset({"urllib"}),
}

_ALLOWED_EASY_X_PACKAGES = frozenset({"domain", "ports", "paths", "adapters"})

_MANGLE_COUNTER_ROW = (
    "{packets:>8} {byte_count:>8}  tcp  --  {if_in:<6} {if_out:<6} "
    "0.0.0.0/0            0.0.0.0/0            tcp {option}"
)

_RENDERED_PROBE_RULE = (
    "-A INPUT ! -i lo -p tcp -m tcp --dport 443 --tcp-flags FIN,SYN,RST,ACK SYN "
    '-m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "GFW_CHK: "'
)

_LOW_MEMORY = {Path("/proc/meminfo"): "MemTotal:         512000 kB\n"}

_SWAPS_HEADER = "Filename\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"

_NO_SWAP = {Path("/proc/swaps"): _SWAPS_HEADER}

_XRAY_TAG = "v25.9.11"

_XRAY_VERSION = "25.9.11"

_XRAY_ASSET = "Xray-linux-64.zip"

_XRAY_BASE = f"{XRAY_RELEASE_BASE}/{_XRAY_TAG}"

"""End-to-end tests for the local and system adapters (fake ports, isolated files)."""

class _RecordingRunner:
    """CommandRunner double that records argv and answers from a responder."""

    def __init__(self, responder: Callable[[tuple[str, ...]], CommandResult] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.timeouts: list[float | None] = []
        self.envs: list[Mapping[str, str] | None] = []
        self.inputs: list[bytes | None] = []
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
        self.timeouts.append(timeout)
        self.envs.append(env)
        self.inputs.append(input_data)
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

def _redirect(handler: _HttpsOnlyRedirectHandler, newurl: str) -> urllib.request.Request | None:
    request = urllib.request.Request("https://example.com/start")
    return handler.redirect_request(
        request, io.BytesIO(b""), 302, "Found", http.client.HTTPMessage(), newurl
    )

def timezone_zero() -> object:
    from datetime import timedelta

    return timedelta(0)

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

def _mangle_row(packets: int, byte_count: int, if_in: str, if_out: str, option: str) -> str:
    return _MANGLE_COUNTER_ROW.format(
        packets=packets, byte_count=byte_count, if_in=if_in, if_out=if_out, option=option
    )

def _mangle_listing(*rows: str) -> str:
    header = (
        "    pkts      bytes target     prot opt in     out     source               destination"
    )
    return "\n".join(["Chain easy_x-cdn (1 references)", header, *rows]) + "\n"

def _host_initializer(
    tmp_path: Path, runner: _RecordingRunner, virtual: Mapping[Path, str] | None = None
) -> HostInitializer:
    return HostInitializer(
        runner,
        _VirtualStore(virtual if virtual is not None else {}),
        sysctl_file=tmp_path / "sysctl.d" / "99-easy_x.conf",
        sshd_dropin_file=tmp_path / "sshd_config.d" / "99-easy_x-port.conf",
        sshd_config_file=tmp_path / "sshd_config",
        fstab_file=tmp_path / "fstab",
        fail2ban_jail_file=tmp_path / "fail2ban" / "99-easy_x-sshd.conf",
    )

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


_SINGBOX_TAG = "v1.14.8"
_SINGBOX_VERSION = "1.14.8"


def _singbox_archive_url(arch: str, tag: str = _SINGBOX_TAG) -> str:
    version = tag.removeprefix("v")
    return f"{SINGBOX_RELEASE_BASE}/{tag}/sing-box-{version}-linux-{arch}.tar.gz"


def _singbox_tag_api_url(tag: str = _SINGBOX_TAG) -> str:
    return f"{SINGBOX_LATEST_RELEASE_API_URL.removesuffix('/latest')}/tags/{tag}"


def _singbox_responses(
    archive: bytes,
    *,
    arch: str = "amd64",
    tag: str = _SINGBOX_TAG,
    draft: bool = False,
    prerelease: bool = False,
    digest: str | None = None,
    body: bytes | None = None,
    api_url: str = SINGBOX_LATEST_RELEASE_API_URL,
    api_status: int = 200,
    api_headers: Mapping[str, str] | None = None,
    api_body: bytes | None = None,
    assets: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, HttpResponse]:
    version = tag.removeprefix("v")
    asset_name = f"sing-box-{version}-linux-{arch}.tar.gz"
    resolved_digest = (
        f"sha256:{hashlib.sha256(archive).hexdigest()}" if digest is None else digest
    )
    asset_list = (
        [{"name": asset_name, "digest": resolved_digest}] if assets is None else list(assets)
    )
    release_payload = (
        json.dumps(
            {
                "tag_name": tag,
                "draft": draft,
                "prerelease": prerelease,
                "assets": asset_list,
            }
        ).encode("utf-8")
        if api_body is None
        else api_body
    )
    return {
        api_url: HttpResponse(api_status, dict(api_headers or {}), release_payload),
        _singbox_archive_url(arch, tag): HttpResponse(200, {}, archive if body is None else body),
    }
