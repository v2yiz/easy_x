"""Tests split from orig_adapters.py."""

import gzip
import hashlib
import io
import stat
import struct
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest

from easy_x.adapters.core_installer import (
    extract_tar_member,
    extract_zip_member,
    normalize_arch,
    normalize_xray_version,
    resolve_local_arch,
)
from easy_x.domain.constants import (
    CADDY_VERSION,
    XRAY_LATEST_RELEASE_API_URL,
)
from easy_x.domain.errors import (
    ConfigError,
    ExternalCommandError,
    ValidationError,
)
from easy_x.ports.system import CommandResult
from tests.adapters.support import (
    _XRAY_VERSION,
    _caddy_responses,
    _caddy_urls,
    _installer,
    _mode,
    _pin_caddy_digest,
    _RecordingRunner,
    _tar_gz,
    _version_runner,
    _xray_archive_url,
    _xray_dgst_url,
    _xray_responses,
    _xray_tag_api_url,
    _zip,
)

_XRAY_STDOUT = f"Xray {_XRAY_VERSION} (Xray, Penetrates Everything.)\n"


def test_normalize_arch_maps_release_names() -> None:
    assert normalize_arch("x86_64") == "amd64"
    assert normalize_arch("AMD64") == "amd64"
    assert normalize_arch("aarch64") == "arm64"
    assert normalize_arch("arm64") == "arm64"
    with pytest.raises(ValidationError):
        normalize_arch("mips")


def test_normalize_xray_version_accepts_stable_tags_only() -> None:
    assert normalize_xray_version("26.11.9") == "v26.11.9"
    assert normalize_xray_version(" v26.11.9 ") == "v26.11.9"
    for rejected in ("v1.15.0-alpha.17", "v26.11", "latest"):
        with pytest.raises(ValidationError):
            normalize_xray_version(rejected)


def _xray_zip(binary: bytes) -> bytes:
    """The real release zip carries the binary next to data files at the root."""
    return _zip({"xray": binary, "LICENSE": b"license", "geoip.dat": b"geoip"})


def _raw_zip(entries: list[tuple[str, bytes | str]]) -> bytes:
    """Zip builder that can emit symlink entries and duplicate names on purpose."""
    buffer = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w") as bundle:
        # 同名重复条目是刻意构造的反面用例，zipfile 的 UserWarning 只是提示。
        warnings.simplefilter("ignore", UserWarning)
        for name, payload in entries:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            if isinstance(payload, str):
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                bundle.writestr(info, payload)
            else:
                bundle.writestr(info, payload)
    return buffer.getvalue()


def _raw_tar_gz(entries: list[tuple[str, bytes | str]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as bundle:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            if isinstance(payload, str):
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                bundle.addfile(info)
            else:
                info.size = len(payload)
                bundle.addfile(info, io.BytesIO(payload))
    return buf.getvalue()

def _zip_directory_entry(name: str) -> bytes:
    """构造真目录条目：带 S_IFDIR 位、**无**尾斜杠（`ZipInfo.is_dir()` 只认尾斜杠）。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = 0o040755 << 16
        bundle.writestr(info, b"")
    return buffer.getvalue()

def _zip_with_truncated_stream(name: str, payload: bytes) -> bytes:
    """中央目录完好、`name` 条目的 deflate 流被截断（后半段补零）的 zip。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(name, payload)
    raw = bytearray(buffer.getvalue())
    local = raw.find(b"PK\x03\x04")
    name_len = struct.unpack("<H", raw[local + 26 : local + 28])[0]
    extra_len = struct.unpack("<H", raw[local + 28 : local + 30])[0]
    data_start = local + 30 + name_len + extra_len
    compress_size = struct.unpack("<I", raw[local + 18 : local + 22])[0]
    keep = max(1, compress_size // 4)
    raw[data_start + keep : data_start + compress_size] = b"\x00" * (
        compress_size - keep
    )
    return bytes(raw)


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


def test_resolve_local_arch_refuses_unknown_machines() -> None:
    with pytest.raises(ConfigError, match="不支持的 CPU 架构"):
        resolve_local_arch("riscv64")
    assert resolve_local_arch("x86_64") == "amd64"
    assert resolve_local_arch("aarch64") == "arm64"


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_install_xray_verifies_latest_stable_and_replaces_binary(
    tmp_path: Path, arch: str
) -> None:
    binary = f"#!/bin/sh\necho '{_XRAY_STDOUT.strip()}'\n".encode()
    installer, layout, http = _installer(
        tmp_path, _version_runner(_XRAY_STDOUT), _xray_responses(_xray_zip(binary), arch=arch)
    )

    result = installer.install_xray(arch=arch)

    assert (result.core, result.version, result.binary_path, result.arch) == (
        "xray",
        _XRAY_VERSION,
        layout.xray_bin,
        arch,
    )
    assert layout.xray_bin.read_bytes() == binary
    assert _mode(layout.xray_bin) == 0o755
    assert http.calls == [
        f"GET {XRAY_LATEST_RELEASE_API_URL}",
        f"GET {_xray_dgst_url(arch)}",
        f"GET {_xray_archive_url(arch)}",
    ]
    assert [path.name for path in layout.xray_bin.parent.iterdir()] == ["xray"]


@pytest.mark.parametrize("requested", ["26.11.9", "v26.11.9"])
def test_install_xray_supports_explicit_stable_version(
    tmp_path: Path, requested: str
) -> None:
    binary = f"#!/bin/sh\necho '{_XRAY_STDOUT.strip()}'\n".encode()
    tag_url = _xray_tag_api_url("v26.11.9")
    installer, layout, http = _installer(
        tmp_path, _version_runner(_XRAY_STDOUT), _xray_responses(_xray_zip(binary), api_url=tag_url)
    )

    result = installer.install_xray(arch="amd64", version=requested)

    assert result.version == _XRAY_VERSION
    assert layout.xray_bin.read_bytes() == binary
    assert http.calls == [
        f"GET {tag_url}",
        f"GET {_xray_dgst_url('amd64')}",
        f"GET {_xray_archive_url('amd64')}",
    ]


def test_install_xray_rejects_unstable_explicit_version(tmp_path: Path) -> None:
    installer, _, http = _installer(tmp_path, _version_runner(""), {})
    with pytest.raises(ValidationError):
        installer.install_xray(arch="amd64", version="v1.15.0-alpha.17")
    assert http.calls == []


@pytest.mark.parametrize(
    ("tag", "draft", "prerelease"),
    [
        ("v26.12.0-alpha.17", False, False),
        ("v26.12.0-rc.1", False, False),
        ("v26.11.9", True, False),
        ("v26.11.9", False, True),
    ],
    ids=["alpha-tag", "rc-tag", "draft", "prerelease"],
)
def test_install_xray_rejects_unstable_releases(
    tmp_path: Path, tag: str, draft: bool, prerelease: bool
) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(_xray_zip(b"payload"), tag=tag, draft=draft, prerelease=prerelease),
    )
    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")


@pytest.mark.parametrize(
    "assets",
    [
        [{"name": "Xray-linux-64.zip", "digest": f"sha256:{'0' * 64}"}],
        [{"name": "Xray-linux-64.zip.dgst"}],
        [{"name": "Xray-linux-arm64-v8a.zip"}, {"name": "Xray-linux-arm64-v8a.zip.dgst"}],
    ],
    ids=["missing-dgst", "missing-archive", "wrong-arch"],
)
def test_install_xray_rejects_releases_without_its_archive_and_dgst_pair(
    tmp_path: Path, assets: list[dict[str, str]]
) -> None:
    installer, _, http = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(_xray_zip(b"payload"), assets=assets),
    )
    with pytest.raises(ConfigError, match="dgst"):
        installer.install_xray(arch="amd64")
    assert http.calls == [f"GET {XRAY_LATEST_RELEASE_API_URL}"]


def test_install_xray_rejects_dgst_without_a_sha2_256_line(tmp_path: Path) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(_xray_zip(b"payload"), dgst_body=b"MD5= 0\nSHA1= 0\n"),
    )
    with pytest.raises(ConfigError, match="SHA2-256"):
        installer.install_xray(arch="amd64")


def test_install_xray_rejects_duplicate_sha2_256_lines(tmp_path: Path) -> None:
    sha256 = hashlib.sha256(_xray_zip(b"payload")).hexdigest()
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(
            _xray_zip(b"payload"),
            digest_line=f"SHA2-256= {sha256}\nSHA2-256= {sha256}",
        ),
    )
    with pytest.raises(ConfigError, match="SHA2-256"):
        installer.install_xray(arch="amd64")


@pytest.mark.parametrize(
    "digest_line",
    ["SHA2-256= deadbeef", f"SHA2-256= {'z' * 64}"],
    ids=["short-digest", "not-hex"],
)
def test_install_xray_rejects_malformed_sha2_256_values(
    tmp_path: Path, digest_line: str
) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(_xray_zip(b"payload"), digest_line=digest_line),
    )
    with pytest.raises(ConfigError, match="SHA2-256"):
        installer.install_xray(arch="amd64")


def test_install_xray_accepts_mixed_case_sha2_256_lines(tmp_path: Path) -> None:
    binary = f"#!/bin/sh\necho '{_XRAY_STDOUT.strip()}'\n".encode()
    archive = _xray_zip(binary)
    sha256 = hashlib.sha256(archive).hexdigest()
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(archive, digest_line=f"sha2-256= {sha256.upper()}"),
    )

    assert installer.install_xray(arch="amd64").version == _XRAY_VERSION
    assert layout.xray_bin.read_bytes() == binary


def test_install_xray_rejects_digest_mismatch(tmp_path: Path) -> None:
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(_XRAY_STDOUT),
        _xray_responses(_xray_zip(b"payload"), archive_body=b"tampered"),
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError, match="does not match the published"):
        installer.install_xray(arch="amd64")

    assert layout.xray_bin.read_bytes() == b"old-binary"


def test_install_xray_accepts_extra_entries_beside_the_binary(tmp_path: Path) -> None:
    binary = f"#!/bin/sh\necho '{_XRAY_STDOUT.strip()}'\n".encode()
    archive = _zip({"xray": binary, "docs/readme.txt": b"readme", "geoip.dat": b"geoip"})
    installer, layout, _ = _installer(
        tmp_path, _version_runner(_XRAY_STDOUT), _xray_responses(archive)
    )

    installer.install_xray(arch="amd64")

    assert layout.xray_bin.read_bytes() == binary


@pytest.mark.parametrize(
    ("archive", "expected_error"),
    [
        (_raw_zip([("xray", "/etc/passwd")]), "archive member is not a regular file"),
        (_zip_directory_entry("xray"), "archive member is not a regular file"),
        (_raw_zip([("xray", b"one"), ("xray", b"two")]), "duplicate members"),
        (_raw_zip([("../../etc/easy_x/xray", b"payload")]), "unsafe path"),
        (b"not a zip", "not a readable archive"),
    ],
    ids=["symlink", "directory-entry", "duplicate-member", "traversing-path", "corrupt-archive"],
)
def test_install_xray_rejects_unsafe_archives(
    tmp_path: Path, archive: bytes, expected_error: str
) -> None:
    """directory-entry 用 S_IFDIR 位 + 无尾斜杠构造。

    真实 zip 工具的目录条目是 `xray/`，但它会先被 `info.filename != member` 的名字过滤
    跳过（命中 “does not contain” 而不是目录分支）；`ZipInfo.is_dir()` 又只认尾斜杠，
    所以只有 `ZipInfo("xray") + S_IFDIR` 这种写法能真正命中目录位，靠 external_attr 拦下。
    """
    installer, layout, _ = _installer(
        tmp_path, _version_runner(_XRAY_STDOUT), _xray_responses(archive)
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError, match=expected_error):
        installer.install_xray(arch="amd64")

    assert layout.xray_bin.read_bytes() == b"old-binary"


def test_install_xray_rejects_a_failed_version_self_check(tmp_path: Path) -> None:
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner("Xray 0.0.0\n"),
        _xray_responses(_xray_zip(b"#!/bin/sh\n")),
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")

    with pytest.raises(ConfigError):
        installer.install_xray(arch="amd64")

    assert layout.xray_bin.read_bytes() == b"old-binary"
    assert [path.name for path in layout.xray_bin.parent.iterdir()] == ["xray"]


def test_install_xray_rejects_a_self_check_that_exits_non_zero(tmp_path: Path) -> None:
    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[0].endswith("self-check"):
            return CommandResult(1, "", "cannot execute")
        return CommandResult(0, _XRAY_STDOUT, "")

    installer, layout, _ = _installer(
        tmp_path, _RecordingRunner(responder), _xray_responses(_xray_zip(b"#!/bin/sh\n"))
    )
    layout.xray_bin.parent.mkdir(parents=True)
    layout.xray_bin.write_bytes(b"old-binary")

    with pytest.raises(ExternalCommandError, match="exit code 1"):
        installer.install_xray(arch="amd64")

    assert layout.xray_bin.read_bytes() == b"old-binary"
    assert [path.name for path in layout.xray_bin.parent.iterdir()] == ["xray"]


def test_core_self_check_runs_from_the_install_directory(tmp_path: Path) -> None:
    binary = f"#!/bin/sh\necho '{_XRAY_STDOUT.strip()}'\n".encode()
    runner = _version_runner(_XRAY_STDOUT)
    installer, layout, _ = _installer(tmp_path, runner, _xray_responses(_xray_zip(binary)))
    layout.xray_bin.parent.mkdir(parents=True)

    installer.install_xray(arch="amd64")

    self_check = [call for call in runner.calls if call[0].endswith("self-check")]
    assert self_check
    assert Path(self_check[0][0]).parent == layout.xray_bin.parent
    assert not any(
        entry.name.endswith("self-check") for entry in layout.xray_bin.parent.iterdir()
    )


def test_install_xray_reports_github_rate_limit_details(tmp_path: Path) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        _xray_responses(
            _xray_zip(b"payload"),
            api_status=403,
            api_headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1796600000"},
            api_body=b'{"message":"API rate limit exceeded"}',
        ),
    )
    with pytest.raises(ConfigError, match="GitHub API 限流") as exc_info:
        installer.install_xray(arch="amd64")
    assert "remaining=0" in str(exc_info.value)
    assert "reset=1796600000" in str(exc_info.value)


def test_install_xray_rejects_api_404(tmp_path: Path) -> None:
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        _xray_responses(
            _xray_zip(b"payload"), api_status=404, api_body=b'{"message":"Not Found"}'
        ),
    )
    with pytest.raises(ConfigError, match="HTTP 404"):
        installer.install_xray(arch="amd64")


def test_extract_zip_member_reads_the_root_binary() -> None:
    archive = _zip({"xray": b"binary", "geoip.dat": b"geoip"})
    assert extract_zip_member(archive, "xray") == b"binary"


def test_extract_zip_member_skips_entries_outside_the_root() -> None:
    archive = _zip({"docs/xray": b"decoy", "xray": b"binary"})
    assert extract_zip_member(archive, "xray") == b"binary"
    with pytest.raises(ConfigError, match="does not contain"):
        extract_zip_member(_zip({"docs/xray": b"decoy"}), "xray")


def test_extract_zip_member_turns_a_truncated_deflate_stream_into_config_error() -> None:
    """中央目录完好但条目 deflate 流被截断：`bundle.read` 抛 zlib.error，必须转成 ConfigError。"""
    archive = _zip_with_truncated_stream("xray", b"A" * 4000)
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        # 前提：这不是一个坏 zip，中央目录能正常列出条目。
        assert [info.filename for info in bundle.infolist()] == ["xray"]
    with pytest.raises(ConfigError, match="not a readable archive"):
        extract_zip_member(archive, "xray")


def _tar_gz_with_single_eof_block(files: dict[str, bytes]) -> bytes:
    """正常 tar.gz 去掉第二块 EOF 零块与末尾填充，只留一块结束块。

    标准 tar 的两块 EOF 零块会让 tarfile 在读到 gzip 尾之前就停下（改坏 CRC 也照旧返回数据）；
    只留一块结束块时读取会走到 gzip 流末尾，CRC32/ISIZE 尾校验才真的执行。
    """
    raw = gzip.decompress(_tar_gz(files)).rstrip(b"\x00")
    return gzip.compress(raw[: len(raw) - len(raw) % 512] + b"\x00" * 512)


def test_extract_tar_member_turns_a_bad_gzip_trailer_into_config_error() -> None:
    """gzip 尾部 CRC32+ISIZE 被改坏时抛 gzip.BadGzipFile，必须转成 ConfigError。"""
    archive = _tar_gz_with_single_eof_block({"caddy": b"#!/bin/sh\n", "LICENSE": b"license"})
    assert extract_tar_member(archive, "caddy") == b"#!/bin/sh\n"
    corrupted = archive[:-8] + b"\x00" * 8
    # 前提：这确实是尾校验失败（BadGzipFile），不是别的解包错误。
    with pytest.raises(gzip.BadGzipFile):
        gzip.decompress(corrupted)
    with pytest.raises(ConfigError, match="not a readable archive"):
        extract_tar_member(corrupted, "caddy")


@pytest.mark.parametrize(
    ("archive", "expected_error"),
    [
        (_raw_tar_gz([("caddy", "/etc/passwd")]), "archive member is a link"),
        (
            _raw_tar_gz([("a/caddy", b"one"), ("b/caddy", b"two")]),
            "duplicate members",
        ),
        (_raw_tar_gz([("README.md", b"no binary")]), "does not contain"),
        (b"not a tar.gz archive", "not a readable archive"),
    ],
    ids=["symlink", "duplicate-member", "missing-member", "corrupt-archive"],
)
def test_extract_tar_member_rejects_unsafe_caddy_archives(
    archive: bytes, expected_error: str
) -> None:
    with pytest.raises(ConfigError, match=expected_error):
        extract_tar_member(archive, "caddy")
