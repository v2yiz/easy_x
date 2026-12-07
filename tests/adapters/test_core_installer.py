"""Tests split from orig_adapters.py."""

import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from easy_x.adapters.core_installer import normalize_arch, resolve_local_arch
from easy_x.domain.constants import (
    CADDY_VERSION,
    SINGBOX_LATEST_RELEASE_API_URL,
)
from easy_x.domain.errors import (
    ConfigError,
    ValidationError,
)
from tests.adapters.support import (
    _SINGBOX_VERSION,
    _caddy_responses,
    _caddy_urls,
    _installer,
    _mode,
    _pin_caddy_digest,
    _singbox_archive_url,
    _singbox_responses,
    _singbox_tag_api_url,
    _tar_gz,
    _version_runner,
)


def test_normalize_arch_maps_release_names() -> None:
    assert normalize_arch("x86_64") == "amd64"
    assert normalize_arch("AMD64") == "amd64"
    assert normalize_arch("aarch64") == "arm64"
    assert normalize_arch("arm64") == "arm64"
    with pytest.raises(ValidationError):
        normalize_arch("mips")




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


def test_core_self_check_runs_from_the_install_directory(tmp_path: Path) -> None:
    binary = f"#!/bin/sh\necho 'sing-box version {_SINGBOX_VERSION}'\n".encode()
    archive = _tar_gz({"sing-box": binary})
    runner = _version_runner(f"sing-box version {_SINGBOX_VERSION}\n")
    installer, layout, _ = _installer(tmp_path, runner, _singbox_responses(archive))
    layout.singbox_bin.parent.mkdir(parents=True)

    installer.install_singbox(arch="amd64")

    self_check = [call for call in runner.calls if call[0].endswith("self-check")]
    assert self_check
    assert Path(self_check[0][0]).parent == layout.singbox_bin.parent
    assert not any(
        entry.name.endswith("self-check") for entry in layout.singbox_bin.parent.iterdir()
    )


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_install_singbox_verifies_latest_stable_and_replaces_binary(
    tmp_path: Path, arch: str
) -> None:
    binary = f"#!/bin/sh\necho 'sing-box version {_SINGBOX_VERSION}'\n".encode()
    archive = _tar_gz({f"sing-box-{_SINGBOX_VERSION}-linux-{arch}/sing-box": binary})
    installer, layout, http = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, arch=arch),
    )

    result = installer.install_singbox(arch=arch)

    assert (result.core, result.version, result.binary_path, result.arch) == (
        "sing-box",
        _SINGBOX_VERSION,
        layout.singbox_bin,
        arch,
    )
    assert layout.singbox_bin.read_bytes() == binary
    assert _mode(layout.singbox_bin) == 0o755
    assert http.calls == [
        f"GET {SINGBOX_LATEST_RELEASE_API_URL}",
        f"GET {_singbox_archive_url(arch)}",
    ]
    assert [path.name for path in layout.singbox_bin.parent.iterdir()] == ["sing-box"]


@pytest.mark.parametrize(
    ("tag", "draft", "prerelease"),
    [
        ("v1.15.0-alpha.17", False, False),
        ("v1.15.0-rc.1", False, False),
        ("v1.14.8", True, False),
        ("v1.14.8", False, True),
    ],
    ids=["alpha-tag", "rc-tag", "draft", "prerelease"],
)
def test_install_singbox_rejects_unstable_releases(
    tmp_path: Path, tag: str, draft: bool, prerelease: bool
) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, tag=tag, draft=draft, prerelease=prerelease),
    )
    with pytest.raises(ConfigError):
        installer.install_singbox(arch="amd64")


@pytest.mark.parametrize(
    "digest",
    ["", "md5:1234", "sha256:not-a-hex-digest"],
    ids=["empty", "wrong-algo", "malformed"],
)
def test_install_singbox_rejects_invalid_asset_digest(tmp_path: Path, digest: str) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, digest=digest),
    )
    with pytest.raises(ConfigError):
        installer.install_singbox(arch="amd64")


def test_install_singbox_rejects_digest_mismatch(tmp_path: Path) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, body=b"tampered"),
    )
    layout.singbox_bin.parent.mkdir(parents=True)
    layout.singbox_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_singbox(arch="amd64")
    assert layout.singbox_bin.read_bytes() == b"old-binary"


def test_install_singbox_rejects_failed_version_self_check(tmp_path: Path) -> None:
    archive = _tar_gz({"sing-box": b"#!/bin/sh\n"})
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner("sing-box version 0.0.0\n"),
        _singbox_responses(archive),
    )
    layout.singbox_bin.parent.mkdir(parents=True)
    layout.singbox_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError):
        installer.install_singbox(arch="amd64")
    assert layout.singbox_bin.read_bytes() == b"old-binary"


def test_install_singbox_accepts_uppercase_sha256_prefix(tmp_path: Path) -> None:
    binary = f"#!/bin/sh\necho 'sing-box version {_SINGBOX_VERSION}'\n".encode()
    archive = _tar_gz({"sing-box": binary})
    digest = f"SHA256:{hashlib.sha256(archive).hexdigest().upper()}"
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, digest=digest),
    )
    assert installer.install_singbox(arch="amd64").version == _SINGBOX_VERSION
    assert layout.singbox_bin.read_bytes() == binary


def test_install_singbox_reports_github_rate_limit_details(tmp_path: Path) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        _singbox_responses(
            archive,
            api_status=403,
            api_headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1796600000"},
            api_body=b'{"message":"API rate limit exceeded"}',
        ),
    )
    with pytest.raises(ConfigError, match="GitHub API 限流") as exc_info:
        installer.install_singbox(arch="amd64")
    assert "remaining=0" in str(exc_info.value)
    assert "reset=1796600000" in str(exc_info.value)


def test_install_singbox_rejects_api_404(tmp_path: Path) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        _singbox_responses(archive, api_status=404, api_body=b'{"message":"Not Found"}'),
    )
    with pytest.raises(ConfigError, match="HTTP 404"):
        installer.install_singbox(arch="amd64")


def test_install_singbox_rejects_missing_or_mismatched_arch_asset(tmp_path: Path) -> None:
    archive = _tar_gz({"sing-box": b"payload"})
    wrong_arch_asset = {
        "name": f"sing-box-{_SINGBOX_VERSION}-linux-arm64.tar.gz",
        "digest": f"sha256:{hashlib.sha256(archive).hexdigest()}",
    }
    installer, _, _ = _installer(
        tmp_path,
        _version_runner(""),
        _singbox_responses(archive, assets=[wrong_arch_asset]),
    )
    with pytest.raises(ConfigError, match="publish one asset"):
        installer.install_singbox(arch="amd64")


@pytest.mark.parametrize("requested", ["1.14.8", "v1.14.8"])
def test_install_singbox_supports_explicit_stable_version(
    tmp_path: Path, requested: str
) -> None:
    binary = f"#!/bin/sh\necho 'sing-box version {_SINGBOX_VERSION}'\n".encode()
    archive = _tar_gz({"sing-box": binary})
    tag_url = _singbox_tag_api_url("v1.14.8")
    installer, layout, http = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive, api_url=tag_url),
    )
    result = installer.install_singbox(arch="amd64", version=requested)
    assert result.version == "1.14.8"
    assert layout.singbox_bin.read_bytes() == binary
    assert http.calls == [f"GET {tag_url}", f"GET {_singbox_archive_url('amd64')}"]


def test_install_singbox_rejects_unstable_explicit_version(tmp_path: Path) -> None:
    installer, _, _ = _installer(tmp_path, _version_runner(""), {})
    with pytest.raises(ValidationError):
        installer.install_singbox(arch="amd64", version="v1.15.0-alpha.17")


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


@pytest.mark.parametrize(
    ("archive", "expected_error"),
    [
        (_raw_tar_gz([("sing-box", "/etc/passwd")]), "archive member is a link"),
        (
            _raw_tar_gz([("a/sing-box", b"one"), ("b/sing-box", b"two")]),
            "duplicate members",
        ),
        (_raw_tar_gz([("README.md", b"no binary")]), "does not contain"),
        (b"not a tar.gz archive", "not a readable archive"),
    ],
    ids=["symlink", "duplicate-member", "missing-member", "corrupt-archive"],
)
def test_install_singbox_rejects_unsafe_archives(
    tmp_path: Path, archive: bytes, expected_error: str
) -> None:
    installer, layout, _ = _installer(
        tmp_path,
        _version_runner(f"sing-box version {_SINGBOX_VERSION}\n"),
        _singbox_responses(archive),
    )
    layout.singbox_bin.parent.mkdir(parents=True)
    layout.singbox_bin.write_bytes(b"old-binary")
    with pytest.raises(ConfigError, match=expected_error):
        installer.install_singbox(arch="amd64")
    assert layout.singbox_bin.read_bytes() == b"old-binary"
