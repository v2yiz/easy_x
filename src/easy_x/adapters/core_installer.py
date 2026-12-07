"""Core installation: pinned Caddy, latest stable Xray/sing-box, digest check, self-check."""

import hashlib
import io
import json
import re
import tarfile
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from easy_x.adapters._common import download_bytes, safe_archive_path
from easy_x.domain.constants import (
    CADDY_RELEASE_BASE,
    CADDY_SHA512,
    CADDY_VERSION,
    SINGBOX_LATEST_RELEASE_API_URL,
    SINGBOX_RELEASE_API_BASE,
    SINGBOX_RELEASE_BASE,
    XRAY_LATEST_RELEASE_URL,
    XRAY_RELEASE_BASE,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError, ValidationError
from easy_x.paths import PathLayout
from easy_x.ports.system import CommandRunner, FileStore, HttpClient

CoreName = Literal["xray", "sing-box", "caddy"]
ArchName = Literal["amd64", "arm64"]

_SHA512_DIGEST_RE = re.compile(r"[0-9a-f]{128}")
_SHA256_DIGEST_RE = re.compile(r"[0-9a-fA-F]{64}")
_SHA256_FULL_RE = re.compile(r"^[0-9a-f]{64}\Z")
_STABLE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\Z")
_XRAY_ASSET_ARCH: Mapping[ArchName, str] = {"amd64": "64", "arm64": "arm64-v8a"}
_GITHUB_API_HEADERS: Mapping[str, str] = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "easy_x",
    "X-GitHub-Api-Version": "2022-11-28",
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


def _archive_member(archive: bytes, member: str, *, zipped: bool) -> bytes:
    """Read exactly one regular, link-free archive member by its base name."""
    try:
        if zipped:
            with zipfile.ZipFile(io.BytesIO(archive)) as zip_bundle:
                infos = zip_bundle.infolist()
                entries = []
                for info in infos:
                    is_link = (info.external_attr >> 16) & 0o170000 == 0o120000
                    entries.append((info.filename, not info.is_dir(), is_link))
                index = _select_member(entries, member)
                with zip_bundle.open(infos[index]) as zip_handle:
                    return zip_handle.read()
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar_bundle:
            members = tar_bundle.getmembers()
            entries = [
                (info.name, info.isreg(), info.issym() or info.islnk()) for info in members
            ]
            index = _select_member(entries, member)
            tar_handle = tar_bundle.extractfile(members[index])
            if tar_handle is None:
                raise ConfigError(f"archive member is unreadable: {members[index].name}")
            return tar_handle.read()
    except (zipfile.BadZipFile, tarfile.TarError) as exc:
        raise ConfigError(f"download is not a readable archive: {exc}") from exc


def _select_member(entries: Sequence[tuple[str, bool, bool]], member: str) -> int:
    """Index of the single regular file named ``member`` inside one archive listing."""
    found: int | None = None
    for index, (name, regular, link) in enumerate(entries):
        path = safe_archive_path(name, error=ConfigError)
        if link:
            raise ConfigError(f"archive member is a link: {name}")
        if path.name != member:
            continue
        if not regular:
            raise ConfigError(f"archive member is not a regular file: {name}")
        if found is not None:
            raise ConfigError(f"archive contains duplicate members named {member}")
        found = index
    if found is None:
        raise ConfigError(f"archive does not contain {member}")
    return found


def normalize_singbox_version(value: str) -> str:
    """Return the ``vX.Y.Z`` release tag for a user-supplied stable version."""
    raw = value.strip()
    tag = raw if raw.startswith("v") else f"v{raw}"
    if _STABLE_TAG_RE.fullmatch(tag) is None:
        raise ValidationError(f"sing-box 版本必须是正式稳定版（如 v1.14.8），实际：{value!r}")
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

    def install_xray(self, *, arch: str) -> CoreInstallResult:
        """Install the newest published Xray release after checking its sha256 digest."""
        resolved_arch = normalize_arch(arch)
        response = self._http.request("GET", XRAY_LATEST_RELEASE_URL)
        if response.status != 200:
            raise ConfigError(f"xray latest release lookup failed with status {response.status}")
        tag = response.final_url.rstrip("/").rsplit("/", 1)[-1]
        if _STABLE_TAG_RE.fullmatch(tag) is None:
            raise ConfigError("xray latest release lookup did not resolve to a version tag")
        version = tag.removeprefix("v")
        asset = f"Xray-linux-{_XRAY_ASSET_ARCH[resolved_arch]}.zip"
        base = f"{XRAY_RELEASE_BASE}/{tag}"
        published: set[str] = set()
        for line in download_bytes(
            self._http, f"{base}/{asset}.dgst", error=ConfigError
        ).decode("utf-8", "replace").splitlines():
            name, separator, value = line.partition("=")
            if not separator:
                name, separator, value = line.partition(":")
            if not separator:
                continue
            fields = re.sub(r"[\s_]", "-", name.strip().upper())
            match = _SHA256_DIGEST_RE.search(value)
            if fields in {"SHA2-256", "SHA256"} and match is not None:
                published.add(match.group(0).lower())
        if len(published) != 1:
            raise ConfigError("xray digest file must publish exactly one sha256 digest")
        archive = download_bytes(self._http, f"{base}/{asset}", error=ConfigError)
        if hashlib.sha256(archive).hexdigest() != published.pop():
            raise ConfigError("xray archive does not match the published sha256")
        binary = _archive_member(archive, "xray", zipped=True)
        del archive
        self._verify_version(binary, command="xray", expected_token=version)
        self._fs.write_atomic(self._paths.xray_bin, binary, mode=0o755)
        return CoreInstallResult("xray", version, self._paths.xray_bin, resolved_arch)

    def install_singbox(
        self, *, arch: str, version: str | None = None
    ) -> CoreInstallResult:
        """Install the latest or requested stable sing-box release and verify its sha256.

        sing-box 不发布独立校验文件，运行时以 GitHub Releases API（2022-11-28）返回的
        资产 ``digest``（sha256）作为信任锚，并继续执行归档安全提取与版本自检。
        """
        resolved_arch = normalize_arch(arch)
        lookup_url = (
            SINGBOX_LATEST_RELEASE_API_URL
            if version is None
            else f"{SINGBOX_RELEASE_API_BASE}/tags/{normalize_singbox_version(version)}"
        )
        response = self._http.request("GET", lookup_url, headers=_GITHUB_API_HEADERS)
        if response.status != 200:
            lower_headers = {k.lower(): v for k, v in response.headers.items()}
            remaining = lower_headers.get("x-ratelimit-remaining")
            reset = lower_headers.get("x-ratelimit-reset")
            snippet = " ".join(response.body.decode("utf-8", "replace").split())[:160]
            if response.status in {403, 429} or remaining == "0":
                raise ConfigError(
                    f"sing-box release 查询被 GitHub API 限流（HTTP {response.status}，"
                    f"remaining={remaining or 'unknown'}，reset={reset or 'unknown'}），"
                    f"请稍后重试或换出口：{snippet}"
                )
            raise ConfigError(
                f"sing-box release 查询失败（HTTP {response.status}）：{snippet}"
            )
        try:
            payload: object = json.loads(response.body.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise ConfigError(
                f"sing-box release response is not valid JSON: {exc.msg}"
            ) from exc
        if not isinstance(payload, dict):
            raise ConfigError("sing-box release response must be a JSON object")
        if payload.get("draft") is not False or payload.get("prerelease") is not False:
            raise ConfigError("sing-box release must be a published stable release")
        tag = payload.get("tag_name")
        if not isinstance(tag, str) or _STABLE_TAG_RE.fullmatch(tag) is None:
            raise ConfigError("sing-box release lookup did not resolve to a stable version tag")
        resolved_version = tag.removeprefix("v")
        archive_name = f"sing-box-{resolved_version}-linux-{resolved_arch}.tar.gz"
        assets = payload.get("assets")
        if not isinstance(assets, list):
            raise ConfigError("sing-box release response is missing assets")
        matched = [
            item for item in assets if isinstance(item, dict) and item.get("name") == archive_name
        ]
        if len(matched) != 1:
            raise ConfigError(f"sing-box release must publish one asset named {archive_name}")
        digest = matched[0].get("digest")
        if not isinstance(digest, str) or not digest.lower().startswith("sha256:"):
            raise ConfigError(f"sing-box asset {archive_name} is missing a sha256 digest")
        expected_sha256 = digest.split(":", 1)[1].lower()
        if _SHA256_FULL_RE.fullmatch(expected_sha256) is None:
            raise ConfigError(f"sing-box asset {archive_name} published an invalid sha256 digest")
        url = f"{SINGBOX_RELEASE_BASE}/{tag}/{archive_name}"
        archive = download_bytes(self._http, url, error=ConfigError)
        if hashlib.sha256(archive).hexdigest() != expected_sha256:
            raise ConfigError("sing-box archive does not match the published sha256")
        binary = _archive_member(archive, "sing-box", zipped=False)
        del archive
        self._verify_version(
            binary,
            command="sing-box",
            expected_token=resolved_version,
            parent_dir=self._paths.singbox_bin.parent,
        )
        self._fs.write_atomic(self._paths.singbox_bin, binary, mode=0o755)
        return CoreInstallResult(
            "sing-box", resolved_version, self._paths.singbox_bin, resolved_arch
        )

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
        binary = _archive_member(archive, "caddy", zipped=False)
        del archive
        self._verify_version(binary, command="caddy", expected_token=f"v{version}")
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
