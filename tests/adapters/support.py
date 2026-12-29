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
    XRAY_LATEST_RELEASE_API_URL,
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
    "-m hashlimit --hashlimit-upto 10/min --hashlimit-burst 20 --hashlimit-mode srcip "
    '--hashlimit-name easy_x_probe -j LOG --log-prefix "GFW_CHK: "'
)

_LOW_MEMORY = {Path("/proc/meminfo"): "MemTotal:         512000 kB\n"}

_SWAPS_HEADER = "Filename\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"

_NO_SWAP = {Path("/proc/swaps"): _SWAPS_HEADER}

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

    def list_dir(self, path: Path) -> tuple[str, ...]:
        # 虚拟路径表里的伪文件不在真实磁盘上，枚举时按直接子项一并计入。
        names = set(self._store.list_dir(path))
        names.update(entry.name for entry in self._virtual if entry.parent == path)
        return tuple(sorted(names))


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


_UfwRule = tuple[int, str, str] | tuple[int, str, str, str]


def _ufw_status(rules: Sequence[_UfwRule]) -> str:
    lines = [
        "Status: active",
        "",
        "     To                         Action      From",
        "     --                         ------      ----",
    ]
    for index, rule in enumerate(rules, start=1):
        port, source, comment = rule[0], rule[1], rule[2]
        action = rule[3] if len(rule) == 4 else "ALLOW"
        suffix = f"    # {comment}" if comment else ""
        lines.append(f"[{index}] {port}/tcp                    {action} IN    {source}{suffix}")
    return "\n".join(lines) + "\n"


def _ufw_backend(
    rules: list[_UfwRule],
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
        if argv[:2] in {("ufw", "allow"), ("ufw", "deny")}:
            action = argv[1].upper()
            if argv[2] == "from":
                port, source = int(argv[7]), argv[3]
            else:
                port, source = int(argv[2].split("/")[0]), "Anywhere"
            updated: _UfwRule = (port, source, "easy_x-managed", action)
            for idx, existing in enumerate(rules):
                if existing[0] == port and existing[1] == source:
                    rules[idx] = updated
                    return CommandResult(0, "Rule updated\n", "")
            rules.append(updated)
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


def _zip(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, payload in files.items():
            bundle.writestr(name, payload)
    return buffer.getvalue()


def _installer(
    tmp_path: Path, runner: _RecordingRunner, responses: Mapping[str, HttpResponse]
) -> tuple[CoreInstaller, PathLayout, _FakeHttpClient]:
    layout = PathLayout.for_root(tmp_path)
    http = _FakeHttpClient(responses)
    return CoreInstaller(runner, http, AtomicFileStore(), layout), layout, http


def _version_runner(output: str) -> _RecordingRunner:
    return _RecordingRunner(lambda argv: CommandResult(0, output, ""))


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


_XRAY_TAG = "v26.11.9"
_XRAY_VERSION = "26.11.9"


def _xray_asset_name(arch: str) -> str:
    return f"Xray-linux-{'64' if arch == 'amd64' else 'arm64-v8a'}.zip"


def _xray_archive_url(arch: str, tag: str = _XRAY_TAG) -> str:
    return f"{XRAY_RELEASE_BASE}/{tag}/{_xray_asset_name(arch)}"


def _xray_dgst_url(arch: str, tag: str = _XRAY_TAG) -> str:
    return f"{_xray_archive_url(arch, tag)}.dgst"


def _xray_tag_api_url(tag: str = _XRAY_TAG) -> str:
    return f"{XRAY_LATEST_RELEASE_API_URL.removesuffix('/latest')}/tags/{tag}"


def _dgst_document(sha256: str, digest_line: str | None = None) -> bytes:
    """官方 .dgst 正文：四条摘要各占一行，键与值之间有一个空格。"""
    line = f"SHA2-256= {sha256}" if digest_line is None else digest_line
    return f"MD5= {'0' * 32}\nSHA1= {'0' * 40}\n{line}\nSHA2-512= {'0' * 128}\n".encode()


def _xray_responses(
    archive: bytes,
    *,
    arch: str = "amd64",
    tag: str = _XRAY_TAG,
    draft: bool = False,
    prerelease: bool = False,
    digest_line: str | None = None,
    dgst_body: bytes | None = None,
    archive_body: bytes | None = None,
    api_url: str = XRAY_LATEST_RELEASE_API_URL,
    api_status: int = 200,
    api_headers: Mapping[str, str] | None = None,
    api_body: bytes | None = None,
    assets: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, HttpResponse]:
    asset_name = _xray_asset_name(arch)
    sha256 = hashlib.sha256(archive).hexdigest()
    asset_list = (
        [
            {"name": asset_name, "digest": f"sha256:{sha256}"},
            {"name": f"{asset_name}.dgst"},
        ]
        if assets is None
        else list(assets)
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
        _xray_dgst_url(arch, tag): HttpResponse(
            200, {}, _dgst_document(sha256, digest_line) if dgst_body is None else dgst_body
        ),
        _xray_archive_url(arch, tag): HttpResponse(
            200, {}, archive if archive_body is None else archive_body
        ),
    }
