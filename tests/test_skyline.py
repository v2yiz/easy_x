"""End-to-end contracts for Skyline Speeder, the Zabbly kernel and TCP resume."""

import hashlib
import io
import json
import tarfile
from collections.abc import Callable, Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import cast

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.skyline import SkylineManager
from easy_x.cli.app import main
from easy_x.cli.prompts import PromptIO
from easy_x.domain.constants import (
    SKYLINE_LATEST_RELEASE_URL,
    SKYLINE_RELEASE_BASE,
    STATE_SCHEMA_VERSION,
    ZABBLY_KEY_FINGERPRINT,
    ZABBLY_KEY_URL,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError
from easy_x.domain.models import SecretStr, State, SubscriptionConfig
from easy_x.domain.topology import ProtocolId
from easy_x.paths import PathLayout
from easy_x.ports.cloud import AwsCloudFrontGateway, CertbotGateway, CloudflareGateway
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows.container import SKYLINE_SETUP_UNIT, ServiceContainer
from easy_x.workflows.state_store import StateStore

_ETH0_ROUTE = "default via 203.0.113.1 dev eth0 proto static\n"
_RELEASE_TAG = "v0.6.0"
_FQ_QDISC = json.dumps([{"kind": "fq", "handle": "0:", "root": True, "refcnt": 2}])
_PFIFO_QDISC = json.dumps(
    [{"kind": "pfifo_fast", "handle": "0:", "root": True, "refcnt": 2}]
)
_GPG_KEY = (
    "tru::1:1700000000:0:3:1:5\n"
    "pub:-:4096:1:82CC8797C838DCFD:1700000000:::-:::scSC::::::23::0:\n"
    f"fpr:::::::::{ZABBLY_KEY_FINGERPRINT}:\n"
)


class _Runner:
    """CommandRunner double answering from a fixed table and recording argv."""

    def __init__(
        self, responder: Callable[[tuple[str, ...]], CommandResult] | None = None
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.timeouts: list[float | None] = []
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
        self.timeouts.append(timeout)
        self.envs.append(env)
        return self._responder(command)

    def issued(self, *prefix: str) -> list[tuple[str, ...]]:
        return [call for call in self.calls if call[: len(prefix)] == prefix]


class _Http:
    """HttpClient double serving canned bytes per url."""

    def __init__(self, responses: Mapping[str, bytes]) -> None:
        self._responses = dict(responses)
        self.urls: list[str] = []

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
        self.urls.append(url)
        if url not in self._responses:
            raise AssertionError(f"unexpected url requested: {url}")
        final_url = (
            f"{SKYLINE_RELEASE_BASE.rsplit('/releases/download', 1)[0]}/releases/tag/{_RELEASE_TAG}"
            if url == SKYLINE_LATEST_RELEASE_URL
            else url
        )
        return HttpResponse(status=200, headers={}, body=self._responses[url], final_url=final_url)


class _IO:
    """PromptIO double that fails loudly instead of blocking on stdin."""

    def read_line(self, label: str) -> str:
        raise AssertionError(f"unexpected prompt: {label}")

    def read_secret(self, label: str) -> str:
        raise AssertionError(f"unexpected prompt: {label}")

    def write(self, message: str) -> None:
        return None

    def is_tty(self) -> bool:
        return False

    def get_env(self, name: str) -> str | None:
        return None


def _success(argv: tuple[str, ...]) -> CommandResult:
    return CommandResult(0, "", "")


def _table(
    entries: Mapping[tuple[str, ...], CommandResult],
    default: CommandResult | None = None,
) -> Callable[[tuple[str, ...]], CommandResult]:
    fallback = CommandResult(0, "", "") if default is None else default

    def responder(argv: tuple[str, ...]) -> CommandResult:
        return entries.get(argv, fallback)

    return responder


def _healthy_host(
    *,
    qdisc: str = _FQ_QDISC,
    filters: str = "[]",
    kernel: str = "6.13.0-1-amd64",
    daemon_version: str = _RELEASE_TAG.removeprefix("v"),
) -> Callable[[tuple[str, ...]], CommandResult]:
    return _table(
        {
            ("uname", "-r"): CommandResult(0, kernel + "\n", ""),
            ("getconf", "GNU_LIBC_VERSION"): CommandResult(0, "glibc 2.39\n", ""),
            ("ip", "-o", "-4", "route", "show", "to", "default"): CommandResult(
                0, _ETH0_ROUTE, ""
            ),
            ("tc", "-j", "qdisc", "show", "dev", "eth0"): CommandResult(0, qdisc, ""),
            ("tc", "-j", "filter", "show", "dev", "eth0"): CommandResult(0, filters, ""),
            ("sysctl", "-n", "net.ipv4.tcp_congestion_control"): CommandResult(
                0, "skyline_cc\n", ""
            ),
            ("sysctl", "-n", "net.core.default_qdisc"): CommandResult(0, "fq\n", ""),
            ("skyline-speederd", "--version"): CommandResult(
                0, f"skyline-speederd {daemon_version}\n", ""
            ),
        }
    )


def _tarball(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, payload in files.items():
            info = tarfile.TarInfo(f"skyline-speeder-{_RELEASE_TAG}/{name}")
            info.size = len(payload)
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            bundle.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _source_archive() -> bytes:
    return _tarball({"install.sh": b"#!/bin/sh\nexit 0\n", "README.md": b"readme\n"})


def _artifact_archive() -> bytes:
    return _tarball({"usr/bin/skyline-speederd": b"binary\n"})


def _digest_document(data: bytes, name: str) -> bytes:
    return f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode()


def _release_asset_url(suffix: str) -> str:
    return f"{SKYLINE_RELEASE_BASE}/{_RELEASE_TAG}/skyline-speeder-{_RELEASE_TAG}-{suffix}.tar.gz"


def _archives(*, source_digest: bytes | None = None) -> dict[str, bytes]:
    """The latest-release redirect plus both assets and their published digests."""
    source = _source_archive()
    artifact = _artifact_archive()
    return {
        SKYLINE_LATEST_RELEASE_URL: b"",
        _release_asset_url("source"): source,
        f"{_release_asset_url('source')}.sha256": _digest_document(
            source_digest or source, "source"
        ),
        _release_asset_url("x86_64"): artifact,
        f"{_release_asset_url('x86_64')}.sha256": _digest_document(artifact, "x86_64"),
        f"{_release_asset_url('x86_64')}.sig": b"signature\n",
    }


def _write_kernel_requirements(root: Path) -> None:
    for relative in ("sys/kernel/btf/vmlinux", "sys/fs/cgroup/cgroup.controllers"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"1\n")


def _skyline(
    root: Path,
    responder: Callable[[tuple[str, ...]], CommandResult],
    *,
    archives: Mapping[str, bytes] | None = None,
) -> tuple[SkylineManager, _Runner]:
    paths = PathLayout.for_root(root)
    _write_kernel_requirements(root)
    runner = _Runner(responder)
    http = _Http(_archives() if archives is None else archives)
    return (
        SkylineManager(runner, http, AtomicFileStore(), paths, host_root=root),
        runner,
    )


def _state() -> State:
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        tcp_acceleration="skyline",
        vps_public_ipv4="203.0.113.10",
        cf_zone="example.com",
        cloudflare_zone_id="zone-1",
        sub_download_name="main",
        owner_token=SecretStr("owner-token-1234"),
        subscription_config=SubscriptionConfig(
            allowed_tokens={"owner": SecretStr("owner-token-1234")}, nodes=()
        ),
        mihomo_template_snapshot="mihomo-template-v1",
        scheduled_reboot_enabled=False,
        cf_node_domain="node.example.com",
        cf_node_prefix="edge",
        vless_uuid="0f0e0d0c-0b0a-4909-8807-060504030201",
        vless_path="/edge",
        direct_domain="direct.example.com",
        direct_node_name="direct-edge",
        reality_private_key=SecretStr("A" * 43),
        reality_public_key="B" * 43,
        reality_short_id="ab12cd34",
        subscription_domain="sub.example.com",
        cf_origin_domain="origin.example.com",
        aws_cloudfront_distribution_id="dist-1",
        aws_cloudfront_domain="d111.cloudfront.net",
        aws_acm_certificate_arn="arn:aws:acm:us-east-1:1:certificate/cert-1",
        cdn_traffic_protection_gb=985,
        origin_header_secret=SecretStr("origin-secret-qzxef-7"),
    )


def _container(
    root: Path, responder: Callable[[tuple[str, ...]], CommandResult]
) -> ServiceContainer:
    _write_kernel_requirements(root)
    return ServiceContainer.from_ports(
        paths=PathLayout.for_root(root),
        templates_dir=root / "templates",
        fs=AtomicFileStore(),
        runner=_Runner(responder),
        http=_Http(_archives()),
        lock=FlockLockProvider(),
        clock=SystemClock(),
        cloudflare=cast(CloudflareGateway, object()),
        cloudfront=cast(AwsCloudFrontGateway, object()),
        certbot=cast(CertbotGateway, object()),
        host_root=root,
    )


def _run_cli(
    argv: Sequence[str],
    *,
    container: ServiceContainer | None = None,
    is_root: bool = True,
) -> tuple[int, str, str]:
    out = StringIO()
    err = StringIO()
    prompt_io: PromptIO = _IO()
    code = main(
        list(argv),
        container=container,
        is_root=lambda: is_root,
        io=prompt_io,
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def test_amd64_with_new_glibc_installs_the_prebuilt_package(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    assert skyline.install_and_enable("amd64") == "active"
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    # 上游 install.sh 默认装 /releases/latest：必须把已校验的包指定给它并附上摘要。
    prebuilt_call = runner.issued("bash", script, "--prebuilt", "--no-enable")[0]
    env = runner.envs[runner.calls.index(prebuilt_call)]
    assert env is not None
    artifact = Path(env["SKYLINE_ARTIFACT_URL"])
    assert artifact.read_bytes() == _artifact_archive()
    assert (
        Path(f"{artifact}.sha256").read_text(encoding="utf-8").split()[0]
        == hashlib.sha256(_artifact_archive()).hexdigest()
    )
    assert Path(f"{artifact}.sig").read_bytes() == b"signature\n"
    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") in runner.calls
    assert runner.issued("systemctl", "enable", "--now", "skyline-speederd.service")
    sysctl_file = tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf"
    content = sysctl_file.read_text(encoding="utf-8")
    assert "net.core.default_qdisc = fq" in content
    assert "ip_local_port_range = 13000 60999" in content
    assert "bbr" not in content
    assert not PathLayout.for_root(tmp_path).kernel_reboot_marker.exists()
    assert skyline.status() == "active"


def test_a_daemon_version_other_than_the_release_is_refused_with_both_versions(
    tmp_path: Path,
) -> None:
    skyline, _ = _skyline(tmp_path, _healthy_host(daemon_version="0.5.1"))

    with pytest.raises(
        ExternalCommandError, match="skyline-speederd 版本与刚安装的 release 不一致"
    ):
        skyline.install_and_enable("amd64")

    source = PathLayout.for_root(tmp_path).skyline_source_dir
    assert not (source / ".easy-x-installed").exists()


def test_arm64_compiles_from_source_with_one_cargo_job(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    assert skyline.install_and_enable("arm64") == "active"
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    assert runner.issued("bash", script, "--source", "--no-enable")
    assert {"CARGO_BUILD_JOBS": "2"} in runner.envs


def test_rejects_a_source_archive_with_the_wrong_digest(tmp_path: Path) -> None:
    skyline, runner = _skyline(
        tmp_path, _healthy_host(), archives=_archives(source_digest=b"other")
    )

    with pytest.raises(ExternalCommandError):
        skyline.install_and_enable("amd64")
    assert not runner.issued("bash")


def test_old_kernel_installs_zabbly_and_defers_to_a_reboot(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text(
        'ID=ubuntu\nVERSION_CODENAME="noble"\n', encoding="utf-8"
    )
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    (tmp_path / "usr" / "sbin").mkdir(parents=True)
    (tmp_path / "usr" / "sbin" / "update-grub").write_text("#!/bin/sh\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
        }
    )
    skyline, runner = _skyline(
        tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"}
    )

    assert skyline.install_and_enable("amd64") == "pending_reboot"
    assert runner.issued("apt-get", "install", "-y", "--no-install-recommends", "linux-zabbly")
    assert runner.issued("update-grub")
    sources = (tmp_path / "etc" / "apt" / "sources.list.d" / "zabbly-kernel.sources").read_text(
        encoding="utf-8"
    )
    assert "Suites: noble" in sources
    assert (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").read_bytes() == b"key-material"
    assert root.kernel_reboot_marker.exists()
    tuning = (tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf").read_text(encoding="utf-8")
    assert "net.core.default_qdisc = fq" in tuning
    assert "bbr" not in tuning
    assert skyline.status() == "pending_reboot"


def test_secure_boot_refuses_the_zabbly_kernel(tmp_path: Path) -> None:
    efivars = tmp_path / "sys" / "firmware" / "efi" / "efivars"
    efivars.mkdir(parents=True)
    (
        efivars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    ).write_bytes(b"\x06\x00\x00\x00\x01")
    skyline, runner = _skyline(
        tmp_path,
        _table({("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", "")}),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    with pytest.raises(ConfigError, match="Secure Boot"):
        skyline.install_and_enable("amd64")
    assert not runner.issued("apt-get")


def test_replaces_a_classless_root_qdisc_with_fq_and_keeps_a_snapshot(
    tmp_path: Path,
) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host())

    skyline.ensure_physical_fq()

    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") in runner.calls
    snapshot = PathLayout.for_root(tmp_path).skyline_qdisc_backup_dir / "eth0.json"
    assert json.loads(snapshot.read_text(encoding="utf-8"))["qdisc"][0]["kind"] == "fq"


def test_rolls_back_when_the_root_qdisc_stays_pfifo_fast(tmp_path: Path) -> None:
    skyline, runner = _skyline(tmp_path, _healthy_host(qdisc=_PFIFO_QDISC))

    with pytest.raises(ExternalCommandError, match="未能切换为 fq"):
        skyline.ensure_physical_fq()

    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "pfifo_fast") in runner.calls
    assert skyline.physical_fq_active() is False


def test_refuses_a_physical_interface_carrying_tc_filters(tmp_path: Path) -> None:
    filters = json.dumps([{"kind": "u32", "chain": 0}])
    skyline, runner = _skyline(tmp_path, _healthy_host(filters=filters))

    with pytest.raises(ConfigError, match="过滤器"):
        skyline.ensure_physical_fq()
    assert ("tc", "qdisc", "replace", "dev", "eth0", "root", "fq") not in runner.calls


def _save_init_marker(host: object, mode: str) -> None:
    paths = host.paths  # type: ignore[attr-defined]
    fs = host.fs  # type: ignore[attr-defined]
    fs.write_atomic(
        paths.host_init_marker_file,
        json.dumps(
            {"schema_version": 1, "tcp_acceleration": mode, "ssh_port": None}
        ).encode("utf-8"),
        mode=0o600,
    )


def test_tcp_resume_finishes_the_install_and_drops_the_setup_unit(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    _save_init_marker(host, "skyline")
    host.fs.write_atomic(host.paths.kernel_reboot_marker, b"pending\n", mode=0o644)
    host.fs.write_atomic(
        host.paths.systemd_dir / SKYLINE_SETUP_UNIT, b"[Unit]\n", mode=0o644
    )

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "active"
    assert not (host.paths.systemd_dir / SKYLINE_SETUP_UNIT).exists()
    assert not host.paths.kernel_reboot_marker.exists()


def test_tcp_resume_refuses_to_upgrade_the_kernel_twice(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host(kernel="6.8.0-40-generic"))
    _save_init_marker(host, "skyline")
    host.fs.write_atomic(host.paths.kernel_reboot_marker, b"pending\n", mode=0o644)

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 4
    assert "6.12" in json.loads(out)["error"]
    assert err == ""


def test_tcp_resume_skips_when_the_kernel_marker_is_gone(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    _save_init_marker(host, "skyline")

    code, out, err = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "skipped"


def test_tcp_resume_refuses_without_a_host_init_marker(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(_state())

    code, out, _ = _run_cli(["tcp-resume", "--json"], container=host)

    assert code == 4
    assert "sudo easy_x init" in json.loads(out)["error"]


def test_status_reports_the_skyline_state(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(_state())
    assert host.skyline.install_and_enable("amd64") == "active"

    code, out, err = _run_cli(["status", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] == "active"


def test_status_omits_skyline_for_a_bbr_deployment(tmp_path: Path) -> None:
    host = _container(tmp_path, _healthy_host())
    StateStore(host.fs, host.paths).save_state(
        State.from_json_dict({**_state().to_json_dict(), "tcp_acceleration": "bbr"})
    )

    code, out, err = _run_cli(["status", "--json"], container=host)

    assert code == 0, err
    assert json.loads(out)["skyline_status"] is None


def test_init_rejects_no_bbr_together_with_an_explicit_mode() -> None:
    code, out, err = _run_cli(["init", "--no-bbr", "--tcp-acceleration", "bbr"])

    assert code == 2
    assert out == ""
    assert "--no-bbr" in err


def test_install_rejects_no_bbr_together_with_an_explicit_mode() -> None:
    code, out, err = _run_cli(["install", "--no-bbr", "--tcp-acceleration", "bbr"])

    assert code == 2
    assert out == ""
    assert "--no-bbr" in err


_ZABBLY_PUBLIC_KEY_BUNDLE = "\n".join(
    [
        "tru::1:1700000000:0:3:1:5",
        f"pub:-:4096:1:{ZABBLY_KEY_FINGERPRINT[-16:]}:1700000000:::scESC:::::::",
        f"fpr:::::::::{ZABBLY_KEY_FINGERPRINT}:",
        "uid:-::::1700000000::ABC::Zabbly Kernel:",
        "sub:-:4096:1:1111222233334444:1700000000::::::e::::::",
        "fpr:::::::::1111222233334444555566667777888899990000:",
    ]
)


def _zabbly_key_responder(colon_output: str) -> Callable[[tuple[str, ...]], CommandResult]:
    """Answer the kernel probe and the pinned-key inspection of one install attempt."""

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("gpg", "--batch"):
            return CommandResult(0, colon_output, "")
        if argv == ("uname", "-r"):
            return CommandResult(0, "6.8.0-40-generic\n", "")
        return CommandResult(0, "", "")

    return responder


def test_zabbly_kernel_accepts_a_public_key_with_subkeys(tmp_path: Path) -> None:
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    skyline, runner = _skyline(
        tmp_path,
        _zabbly_key_responder(_ZABBLY_PUBLIC_KEY_BUNDLE),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    skyline.ensure_zabbly_kernel()

    assert runner.issued("apt-get", "install", "-y", "--no-install-recommends", "linux-zabbly")


@pytest.mark.parametrize(
    "colon_output",
    [
        "\n".join(
            [
                _ZABBLY_PUBLIC_KEY_BUNDLE,
                "pub:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
        "\n".join(
            [
                _ZABBLY_PUBLIC_KEY_BUNDLE,
                "sec:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
        "\n".join(
            [
                "pub:-:4096:1:AAAABBBBCCCCDDDD:1700000000:::scESC:::::::",
                "fpr:::::::::AAAABBBBCCCCDDDD111122223333444455556666:",
            ]
        ),
    ],
    ids=["attacker-bundle", "secret-key-bundle", "wrong-key"],
)
def test_zabbly_kernel_refuses_a_key_it_did_not_pin(tmp_path: Path, colon_output: str) -> None:
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    skyline, runner = _skyline(
        tmp_path,
        _zabbly_key_responder(colon_output),
        archives={ZABBLY_KEY_URL: b"key-material"},
    )

    with pytest.raises(ExternalCommandError):
        skyline.ensure_zabbly_kernel()
    assert not runner.issued("apt-get", "install", "-y", "--no-install-recommends", "linux-zabbly")
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def test_zabbly_apt_failure_cleans_up_sources_and_uses_timeout(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc" / "os-release").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc" / "os-release").write_text("VERSION_CODENAME=noble\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0,
                f"pub:-:4096:1:82CC8797C838DCFD:1:::\nfpr:::::::::{ZABBLY_KEY_FINGERPRINT}:\n",
                "",
            ),
            ("apt-get", "update"): CommandResult(1, "", "timeout"),
        }
    )
    skyline, runner = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})
    with pytest.raises(ExternalCommandError):
        skyline.install_and_enable("amd64")
    update_index = runner.calls.index(("apt-get", "update"))
    assert runner.timeouts[update_index] == 120.0
    assert not (tmp_path / "etc" / "apt" / "sources.list.d" / "zabbly-kernel.sources").exists()
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def _manager(
    root: Path, responder: Callable[[tuple[str, ...]], CommandResult]
) -> tuple[SkylineManager, _Runner, _Http]:
    paths = PathLayout.for_root(root)
    _write_kernel_requirements(root)
    runner = _Runner(responder)
    http = _Http(_archives())
    return (
        SkylineManager(runner, http, AtomicFileStore(), paths, host_root=root),
        runner,
        http,
    )


def _installed_marker(root: Path) -> None:
    source = PathLayout.for_root(root).skyline_source_dir
    source.mkdir(parents=True, exist_ok=True)
    (source / ".easy-x-installed").write_text(f"{_RELEASE_TAG}\n", encoding="utf-8")
    (source / "install.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")


def test_ensure_applied_reuses_a_healthy_install_without_any_download(tmp_path: Path) -> None:
    skyline, runner, http = _manager(tmp_path, _healthy_host())
    _installed_marker(tmp_path)

    assert skyline.ensure_applied("amd64") == "active"
    assert http.urls == []
    assert runner.issued("bash") == []
    assert runner.issued("apt-get") == []
    assert ("systemctl", "enable", "--now", "skyline-speederd.service") in runner.calls


def test_ensure_applied_falls_back_to_a_reinstall_when_the_daemon_is_unhealthy(
    tmp_path: Path,
) -> None:
    healthy = _healthy_host()

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:4] == ("systemctl", "is-active", "--quiet", "skyline-speederd.service"):
            return CommandResult(1, "", "")
        return healthy(argv)

    skyline, runner, http = _manager(tmp_path, responder)
    _installed_marker(tmp_path)

    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64")
    assert SKYLINE_LATEST_RELEASE_URL in http.urls
    script = str(PathLayout.for_root(tmp_path).skyline_source_dir / "install.sh")
    assert any(call[:2] == ("bash", script) for call in runner.calls)


def test_ensure_physical_fq_keeps_the_pre_install_snapshot(tmp_path: Path) -> None:
    skyline, _, _ = _manager(tmp_path, _healthy_host())
    snapshot = PathLayout.for_root(tmp_path).skyline_qdisc_backup_dir / "eth0.json"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(
        json.dumps({"interface": "eth0", "qdisc": [{"kind": "fq_codel", "root": True}]}),
        encoding="utf-8",
    )

    skyline.ensure_physical_fq()

    assert json.loads(snapshot.read_text(encoding="utf-8"))["qdisc"][0]["kind"] == "fq_codel"


def test_ensure_applied_falls_back_when_the_units_fail_to_start(tmp_path: Path) -> None:
    healthy = _healthy_host()
    source = PathLayout.for_root(tmp_path).skyline_source_dir
    script = str(source / "install.sh")
    state = {"fallback": False}

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("systemctl", "disable"):
            state["fallback"] = True
            return CommandResult(0, "", "")
        if argv[:3] == ("systemctl", "enable", "--now"):
            # Only the first re-attach attempt fails; the fallback install may enable both.
            if state["fallback"]:
                return CommandResult(0, "", "")
            return CommandResult(1, "", "unit failed")
        if argv[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(3, "", "")
        return healthy(argv)

    skyline, runner, _ = _manager(tmp_path, responder)
    _installed_marker(tmp_path)
    (source / ".easy-x-release").write_text(f"{_RELEASE_TAG}\n", encoding="utf-8")

    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64")
    assert any(call[:2] == ("bash", script) for call in runner.calls)
    assert ("systemctl", "disable", "--now", "skyline-speederd.service") in runner.calls


def test_health_check_rollback_keeps_the_ipv6_baseline(tmp_path: Path) -> None:
    healthy = _healthy_host()

    def responder(argv: tuple[str, ...]) -> CommandResult:
        if argv[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(3, "", "")
        return healthy(argv)

    skyline, runner, _ = _manager(tmp_path, responder)
    _installed_marker(tmp_path)
    with pytest.raises(ExternalCommandError, match="运行态验收未通过"):
        skyline.ensure_applied("amd64")
    tuning = tmp_path / "etc" / "sysctl.d" / "99-easy_x.conf"
    content = tuning.read_text(encoding="utf-8")
    for key in (
        "net.ipv6.conf.all.disable_ipv6 = 1",
        "net.ipv6.conf.default.disable_ipv6 = 1",
        "net.ipv6.conf.lo.disable_ipv6 = 1",
    ):
        assert key in content
    assert not any(call[:2] == ("sysctl", "-w") for call in runner.calls)


def test_zabbly_kernel_failure_after_install_rolls_the_package_back(
    tmp_path: Path,
) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text(
        "VERSION_CODENAME=noble\n", encoding="utf-8"
    )
    (tmp_path / "boot").mkdir()
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
        }
    )
    skyline, runner = _skyline(
        tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"}
    )

    with pytest.raises(ExternalCommandError, match="Zabbly 内核镜像"):
        skyline.install_and_enable("amd64")

    assert runner.issued("apt-get", "remove", "-y", "linux-zabbly")
    assert not (tmp_path / "etc" / "apt" / "keyrings" / "zabbly.asc").exists()


def test_zabbly_kernel_surfaces_a_failing_update_grub(tmp_path: Path) -> None:
    root = PathLayout.for_root(tmp_path)
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text(
        "VERSION_CODENAME=noble\n", encoding="utf-8"
    )
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "vmlinuz-6.12.9-zabbly-amd64").write_bytes(b"kernel")
    (tmp_path / "boot" / "initrd.img-6.12.9-zabbly-amd64").write_bytes(b"initrd")
    (tmp_path / "usr" / "sbin").mkdir(parents=True)
    (tmp_path / "usr" / "sbin" / "update-grub").write_text("#!/bin/sh\n", encoding="utf-8")
    key_path = str(root.var_lib_dir / "zabbly-key.asc")
    responder = _table(
        {
            ("uname", "-r"): CommandResult(0, "6.8.0-40-generic\n", ""),
            ("gpg", "--batch", "--show-keys", "--with-colons", key_path): CommandResult(
                0, _GPG_KEY, ""
            ),
            ("update-grub",): CommandResult(1, "", "grub-mkconfig failed"),
        }
    )
    skyline, _ = _skyline(tmp_path, responder, archives={ZABBLY_KEY_URL: b"key-material"})

    with pytest.raises(ExternalCommandError, match="update-grub"):
        skyline.install_and_enable("amd64")

    assert not root.kernel_reboot_marker.exists()
