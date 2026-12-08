"""Core installation: pinned Caddy, latest stable Xray, published-digest check, self-check."""

import gzip
import hashlib
import io
import json
import re
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from easy_x.adapters._common import download_bytes, safe_archive_path
from easy_x.domain.constants import (
    CADDY_RELEASE_BASE,
    CADDY_SHA512,
    CADDY_VERSION,
    XRAY_LATEST_RELEASE_API_URL,
    XRAY_RELEASE_API_BASE,
    XRAY_RELEASE_BASE,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError, ValidationError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandRunner, FileStore, HttpClient

CoreName = Literal["xray", "caddy"]
ArchName = Literal["amd64", "arm64"]

_SHA512_DIGEST_RE = re.compile(r"[0-9a-f]{128}")
_SHA256_FULL_RE = re.compile(r"^[0-9a-f]{64}\Z")
_STABLE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\Z")
_GITHUB_API_HEADERS: Mapping[str, str] = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "easy_x",
    "X-GitHub-Api-Version": "2022-11-28",
}
# Xray 的 Linux 资产名与 GOARCH 不同名，且只发布这两个；映射表是唯一翻译点。
_XRAY_ASSET_NAMES: Mapping[ArchName, str] = {
    "amd64": "Xray-linux-64.zip",
    "arm64": "Xray-linux-arm64-v8a.zip",
}


@dataclass(frozen=True)
class CoreInstallResult:
    """Installed core identity, resolved version and the binary actually written."""

    core: CoreName
    version: str
    binary_path: Path
    arch: ArchName


def normalize_arch(machine: str) -> ArchName:
    """Map a machine architecture onto the release asset architecture."""
    normalized = machine.strip().lower()
    if normalized in {"x86_64", "amd64"}:
        return "amd64"
    if normalized in {"aarch64", "arm64"}:
        return "arm64"
    raise ValidationError(f"unsupported machine architecture: {machine}")


def resolve_local_arch(machine: str) -> ArchName:
    """Map the running architecture, refusing unsupported hosts instead of guessing."""
    try:
        return normalize_arch(machine)
    except ValidationError as exc:
        raise ConfigError(f"不支持的 CPU 架构：{machine}") from exc


def extract_tar_member(archive: bytes, member: str) -> bytes:
    """Read exactly one regular, link-free tar.gz archive member by its base name."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar_bundle:
            members = tar_bundle.getmembers()
            found: int | None = None
            for index, info in enumerate(members):
                path = safe_archive_path(info.name, error=ConfigError)
                if info.issym() or info.islnk():
                    raise ConfigError(f"archive member is a link: {info.name}")
                if path.name != member:
                    continue
                if not info.isreg():
                    raise ConfigError(f"archive member is not a regular file: {info.name}")
                if found is not None:
                    raise ConfigError(f"archive contains duplicate members named {member}")
                found = index
            if found is None:
                raise ConfigError(f"archive does not contain {member}")
            tar_handle = tar_bundle.extractfile(members[found])
            if tar_handle is None:
                raise ConfigError(f"archive member is unreadable: {members[found].name}")
            return tar_handle.read()
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        # 解压损坏的 gzip 流会抛 EOFError / zlib.error / gzip.BadGzipFile（都不是 TarError
        # 子类），一律归为不可读归档；不收宽泛的 OSError，免得文件系统错误被当成归档损坏。
        raise ConfigError(f"download is not a readable archive: {exc}") from exc


def extract_zip_member(archive: bytes, member: str) -> bytes:
    """Read exactly one regular, link-free zip member stored under ``member`` at the root.

    Entries that are not named ``member`` are skipped instead of rejected, so a release
    zip may carry extra top-level files (``geoip.dat``, ``docs/``, …) next to the binary.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            found: bytes | None = None
            for info in bundle.infolist():
                path = safe_archive_path(info.filename, error=ConfigError)
                if info.filename != member:
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                # 目录条目两种写法都要拒：真实 zip 工具写带尾斜杠的名字（先被上面的名字过滤跳
                # 过），而 `ZipInfo("xray") + S_IFDIR` 这种无尾斜杠写法 `is_dir()` 认不出来，只能
                # 看 external_attr。
                if info.is_dir() or mode in {stat.S_IFLNK, stat.S_IFDIR}:
                    raise ConfigError(f"archive member is not a regular file: {info.filename}")
                if path.name != member or found is not None:
                    raise ConfigError(f"archive contains duplicate members named {member}")
                data = bundle.read(info)
                if len(data) != info.file_size:
                    raise ConfigError(f"archive member is truncated: {info.filename}")
                found = data
            if found is None:
                raise ConfigError(f"archive does not contain {member}")
            return found
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        RuntimeError,
        OSError,
        EOFError,
        zlib.error,
    ) as exc:
        # 中央目录完好但条目 deflate 流被截断/损坏时，`bundle.read` 抛 EOFError 或 zlib.error
        # （两者都不是 BadZipFile/RuntimeError/OSError 子类），必须一并归为不可读归档。
        raise ConfigError(f"download is not a readable archive: {exc}") from exc


def normalize_xray_version(value: str) -> str:
    """Return the ``vX.Y.Z`` release tag for a user-supplied stable Xray version."""
    raw = value.strip()
    tag = raw if raw.startswith("v") else f"v{raw}"
    if _STABLE_TAG_RE.fullmatch(tag) is None:
        raise ValidationError(f"Xray 版本必须是正式稳定版（如 v26.11.9），实际：{value!r}")
    return tag


class CoreInstaller:
    """Downloads, verifies and atomically installs proxy cores and Caddy."""

    def __init__(
        self, runner: CommandRunner, http: HttpClient, fs: FileStore, paths: PathLayout
    ) -> None:
        self._runner = runner
        self._http = http
        self._fs = fs
        self._paths = paths

    def install_xray(self, *, arch: str, version: str | None = None) -> CoreInstallResult:
        """Install the latest or requested stable Xray release and verify its .dgst digest.

        Xray 为每个 Linux 资产发布同名 ``.dgst``（正文含 ``SHA2-256= <hex>`` 一行），运行时以它作为
        信任锚：先取摘要与资产清单，再取 zip 并比对，最后做归档安全提取与版本自检。
        """
        resolved_arch = normalize_arch(arch)
        lookup_url = (
            XRAY_LATEST_RELEASE_API_URL
            if version is None
            else f"{XRAY_RELEASE_API_BASE}/tags/{normalize_xray_version(version)}"
        )
        response = self._http.request("GET", lookup_url, headers=_GITHUB_API_HEADERS)
        if response.status != 200:
            lower_headers = {k.lower(): v for k, v in response.headers.items()}
            remaining = lower_headers.get("x-ratelimit-remaining")
            reset = lower_headers.get("x-ratelimit-reset")
            snippet = " ".join(response.body.decode("utf-8", "replace").split())[:160]
            if response.status in {403, 429} or remaining == "0":
                raise ConfigError(
                    f"Xray release 查询被 GitHub API 限流（HTTP {response.status}，"
                    f"remaining={remaining or 'unknown'}，reset={reset or 'unknown'}），"
                    f"请稍后重试或换出口：{snippet}"
                )
            raise ConfigError(f"Xray release 查询失败（HTTP {response.status}）：{snippet}")
        try:
            payload: object = json.loads(response.body.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Xray release response is not valid JSON: {exc.msg}") from exc
        if not isinstance(payload, dict):
            raise ConfigError("Xray release response must be a JSON object")
        if payload.get("draft") is not False or payload.get("prerelease") is not False:
            raise ConfigError("Xray release must be a published stable release")
        tag = payload.get("tag_name")
        if not isinstance(tag, str) or _STABLE_TAG_RE.fullmatch(tag) is None:
            raise ConfigError("Xray release lookup did not resolve to a stable version tag")
        resolved_version = tag.removeprefix("v")
        asset_name = _XRAY_ASSET_NAMES[resolved_arch]
        assets = payload.get("assets")
        if not isinstance(assets, list):
            raise ConfigError("Xray release response is missing assets")
        published = [item.get("name") for item in assets if isinstance(item, dict)]
        if published.count(asset_name) != 1 or published.count(f"{asset_name}.dgst") != 1:
            raise ConfigError(
                f"Xray release must publish exactly one {asset_name} "
                f"and exactly one {asset_name}.dgst"
            )
        base_url = f"{XRAY_RELEASE_BASE}/{tag}/{asset_name}"
        dgst_text = download_bytes(self._http, f"{base_url}.dgst", error=ConfigError).decode(
            "utf-8", "replace"
        )
        digests = [
            value.strip().lower()
            for key, _, value in [line.partition("=") for line in dgst_text.splitlines()]
            if key.strip().upper() == "SHA2-256"
        ]
        if len(digests) != 1 or _SHA256_FULL_RE.fullmatch(digests[0]) is None:
            raise ConfigError(f"{asset_name}.dgst must publish exactly one valid SHA2-256 digest")
        expected_sha256 = digests[0]
        archive = download_bytes(self._http, base_url, error=ConfigError)
        if hashlib.sha256(archive).hexdigest() != expected_sha256:
            raise ConfigError(f"{asset_name} does not match the published .dgst sha256")
        binary = extract_zip_member(archive, "xray")
        del archive
        self._verify_version(
            binary,
            command="xray",
            expected_token=resolved_version,
            parent_dir=self._paths.xray_bin.parent,
        )
        self._fs.write_atomic(self._paths.xray_bin, binary, mode=0o755)
        return CoreInstallResult("xray", resolved_version, self._paths.xray_bin, resolved_arch)

    def install_caddy(self, *, arch: str) -> CoreInstallResult:
        """Install the pinned Caddy release after checking its pinned sha512 digest."""
        resolved_arch = normalize_arch(arch)
        version = CADDY_VERSION
        base = f"{CADDY_RELEASE_BASE}/v{version}"
        archive_name = f"caddy_{version}_linux_{resolved_arch}.tar.gz"
        pinned = CADDY_SHA512[resolved_arch]
        checksum_list = download_bytes(
            self._http, f"{base}/caddy_{version}_checksums.txt", error=ConfigError
        ).decode("utf-8", "replace")
        matches = [
            fields[0].lower()
            for fields in (line.split() for line in checksum_list.splitlines())
            if len(fields) >= 2 and fields[-1].lstrip("*") == archive_name
        ]
        if len(matches) != 1 or _SHA512_DIGEST_RE.fullmatch(matches[0]) is None:
            raise ConfigError(f"checksum list must publish one sha512 digest for {archive_name}")
        if matches[0] != pinned:
            raise ConfigError("caddy checksum list does not match the pinned sha512")
        archive = download_bytes(self._http, f"{base}/{archive_name}", error=ConfigError)
        if hashlib.sha512(archive).hexdigest() != pinned:
            raise ConfigError("caddy archive does not match the pinned sha512")
        binary = extract_tar_member(archive, "caddy")
        del archive
        self._verify_version(
            binary,
            command="caddy",
            expected_token=f"v{version}",
            parent_dir=self._paths.caddy_bin.parent,
        )
        self._fs.write_atomic(self._paths.caddy_bin, binary, mode=0o755)
        return CoreInstallResult("caddy", version, self._paths.caddy_bin, resolved_arch)

    def _verify_version(
        self,
        binary: bytes,
        *,
        command: str,
        expected_token: str,
        parent_dir: Path | None = None,
    ) -> None:
        """Run the candidate binary from the install directory, never from noexec /tmp."""
        directory = self._paths.xray_bin.parent if parent_dir is None else parent_dir
        candidate = directory / f".{command}-self-check"
        try:
            self._fs.write_atomic(candidate, binary, mode=0o755)
            result = self._runner.run([str(candidate), "version"])
            if result.returncode != 0:
                raise ExternalCommandError(
                    f"{command} version self-check failed with exit code {result.returncode}"
                )
            first_line = result.stdout.strip().splitlines()[0] if result.stdout.strip() else ""
            if expected_token not in first_line.split():
                raise ConfigError(
                    f"{command} version self-check expected {expected_token}, got {first_line!r}"
                )
        finally:
            self._fs.remove(candidate)
