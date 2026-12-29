"""End-to-end contracts for Skyline Speeder, the Zabbly kernel and TCP resume."""

import hashlib
import io
import json
import tarfile
from collections.abc import Callable, Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import cast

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
)
from easy_x.domain.models import SecretStr, State, SubscriptionConfig
from easy_x.domain.topology import ProtocolId
from easy_x.paths import PathLayout
from easy_x.ports.cloud import AwsCloudFrontGateway, CertbotGateway, CloudflareGateway
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows.container import ServiceContainer

_ETH0_ROUTE = "default via 203.0.113.1 dev eth0 proto static\n"

_RELEASE_TAG = "v0.6.0"

_FQ_QDISC = json.dumps([{"kind": "fq", "handle": "0:", "root": True, "refcnt": 2}])

_PFIFO_QDISC = json.dumps([{"kind": "pfifo_fast", "handle": "0:", "root": True, "refcnt": 2}])

_GPG_KEY = (
    "tru::1:1700000000:0:3:1:5\n"
    "pub:-:4096:1:82CC8797C838DCFD:1700000000:::-:::scSC::::::23::0:\n"
    f"fpr:::::::::{ZABBLY_KEY_FINGERPRINT}:\n"
)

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

"""End-to-end contracts for Skyline Speeder, the Zabbly kernel and TCP resume."""


class _Runner:
    """CommandRunner double answering from a fixed table and recording argv."""

    def __init__(self, responder: Callable[[tuple[str, ...]], CommandResult] | None = None) -> None:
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

    def read_line(self, label: str, *, flush_pending: bool = True) -> str:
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
            ("ip", "-o", "-4", "route", "show", "to", "default"): CommandResult(0, _ETH0_ROUTE, ""),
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
        # 单用户节点：唯一用户名沿用旧共享 UUID 不轮换（与 apply 的迁移结果一致）。
        user_vless_uuids={"owner": "0f0e0d0c-0b0a-4909-8807-060504030201"},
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


def _save_init_marker(host: object, mode: str) -> None:
    paths = host.paths  # type: ignore[attr-defined]
    fs = host.fs  # type: ignore[attr-defined]
    fs.write_atomic(
        paths.host_init_marker_file,
        json.dumps({"schema_version": 1, "tcp_acceleration": mode, "ssh_port": None}).encode(
            "utf-8"
        ),
        mode=0o600,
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
