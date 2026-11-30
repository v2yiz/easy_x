"""CLI contracts: exit codes, privilege gating, secret masking and workflow dispatch."""

import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path

import pytest

from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.mangle import TrafficCounters
from easy_x.adapters.probe_log import PROBE_LOG_PREFIX
from easy_x.cli.app import main
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_LOCAL_CDN_BACKEND,
    PORT_PUBLIC_HTTPS,
    STATE_SCHEMA_VERSION,
    TOKEN_VALUE_RE,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError
from easy_x.domain.models import (
    InstallProgress,
    SecretStr,
    State,
    SubscriptionConfig,
    VlessXhttpNode,
)
from easy_x.domain.topology import ProtocolId
from easy_x.paths import PathLayout
from easy_x.ports.cloud import (
    AcmCertificateSummary,
    CertbotCertInfo,
    CloudFrontDistribution,
    DnsRecord,
    ZoneSettingsSnapshot,
)
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATES = _REPO_ROOT / "src" / "easy_x" / "templates"
_CF_TOKEN = "cf-token-abcdefghijklmnopqrst"
_OWNER_TOKEN = "owner-token-1234"
_ALICE_TOKEN = "alice-token-1234"
_AWS_KEY = "AKIAVAPNELVJJ9335XY"
_AWS_SECRET = "aws-secret-value-do-not-persist"
_REALITY_PRIVATE_KEY = "A" * 43
_REALITY_PUBLIC_KEY = "B" * 43
_ORIGIN_SECRET = "origin-secret-qzxef-7"
_VLESS_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_REALITY_STDOUT = (
    f"PrivateKey: {_REALITY_PRIVATE_KEY}\nPassword: {_REALITY_PUBLIC_KEY}\nHash32: {'c' * 8}\n"
)


class _Calls:
    """Shared call log so privilege gating can assert the container was untouched."""

    def __init__(self) -> None:
        self.entries: list[str] = []

    def add(self, label: str) -> None:
        self.entries.append(label)


class _FakeIO:
    """PromptIO double: scripted answers, isolated environment, no stdin access."""

    def __init__(
        self,
        *,
        tty: bool = False,
        env: Mapping[str, str] | None = None,
        lines: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        self._tty = tty
        self._env = dict(env or {})
        self._lines = list(lines)
        self._secrets = list(secrets)
        self.written: list[str] = []

    def read_line(self, label: str) -> str:
        self.written.append(label)
        if not self._lines:
            raise AssertionError(f"unexpected text prompt: {label}")
        return self._lines.pop(0)

    def read_secret(self, label: str) -> str:
        self.written.append(label)
        if not self._secrets:
            raise AssertionError(f"unexpected secret prompt: {label}")
        return self._secrets.pop(0)

    def write(self, message: str) -> None:
        self.written.append(message)

    def is_tty(self) -> bool:
        return self._tty

    def get_env(self, name: str) -> str | None:
        return self._env.get(name)


class _Store:
    """FileStore over the real filesystem that virtualises kernel pseudo files."""

    def __init__(self, calls: _Calls) -> None:
        self._real = AtomicFileStore()
        self._calls = calls
        self.read_error: BaseException | None = None
        self.virtual: dict[Path, str] = {
            Path("/proc/meminfo"): "MemTotal:       524288 kB\n",
            Path("/proc/swaps"): "Filename Type Size Used Priority\n",
        }

    def read_bytes(self, path: Path) -> bytes:
        self._calls.add(f"fs.read_bytes:{path}")
        return self._real.read_bytes(path)

    def read_text(self, path: Path) -> str:
        self._calls.add(f"fs.read_text:{path}")
        if self.read_error is not None:
            raise self.read_error
        if path in self.virtual:
            return self.virtual[path]
        return self._real.read_text(path)

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None:
        self._calls.add(f"fs.write_atomic:{path}")
        self._real.write_atomic(path, data, mode=mode)

    def exists(self, path: Path) -> bool:
        return path in self.virtual or self._real.exists(path)

    def remove(self, path: Path) -> None:
        self._calls.add(f"fs.remove:{path}")
        self.virtual.pop(path, None)
        self._real.remove(path)

    def remove_tree(self, path: Path) -> None:
        self._real.remove_tree(path)

    def chmod(self, path: Path, mode: int) -> None:
        self._real.chmod(path, mode)


class _Runner:
    """CommandRunner double answering the host commands the CLI reaches."""

    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.listen_ports: set[int] = {443, 9443, 10086}
        self.journalctl_returncode = 0
        self.journalctl_stdout = ""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = (),
    ) -> CommandResult:
        args = tuple(argv)
        self._calls.add("runner:" + " ".join(args))
        if args[:2] == ("ss", "-ltnH"):
            listing = "\n".join(
                f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*" for port in sorted(self.listen_ports)
            )
            return CommandResult(0, listing + "\n", "")
        if args[0] == "journalctl":
            return CommandResult(self.journalctl_returncode, self.journalctl_stdout, "")
        if args[:2] == ("sshd", "-T"):
            return CommandResult(0, "port 22\n", "")
        if args[1:] == ("x25519",):
            return CommandResult(0, _REALITY_STDOUT, "")
        return CommandResult(0, "", "")


class _Systemd:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.active = True
        self.units: dict[str, str] = {}

    def render_service_unit(self, *, description: str, exec_start: str, **options: object) -> str:
        return f"[Unit]\nDescription={description}\n[Service]\nExecStart={exec_start}\n"

    def render_timer_unit(self, *, description: str, unit: str, **options: object) -> str:
        return f"[Unit]\nDescription={description}\n[Timer]\nUnit={unit}\n"

    def install_unit(self, name: str, content: str) -> Path:
        return self.install_units(((name, content),))[0]

    def install_units(self, units: Sequence[tuple[str, str]]) -> tuple[Path, ...]:
        targets: list[Path] = []
        for name, content in units:
            self._calls.add(f"systemd.install_unit:{name}")
            self.units[name] = content
            targets.append(Path("/run") / name)
        return tuple(targets)

    def enable_and_start(self, unit: str) -> None:
        self._calls.add(f"systemd.enable:{unit}")

    def enable(self, unit: str) -> None:
        self._calls.add(f"systemd.enable_only:{unit}")

    def reload_or_restart(self, unit: str) -> None:
        self._calls.add(f"systemd.reload:{unit}")

    def is_active(self, unit: str) -> bool:
        return self.active

    def stop_and_disable(self, unit: str) -> None:
        self._calls.add(f"systemd.stop:{unit}")

    def remove_unit(self, unit: str) -> None:
        self._calls.add(f"systemd.remove:{unit}")


class _Firewall:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.fail_delete: BaseException | None = None

    def save_preinstall_snapshot(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.save_snapshot")

    def disable_ipv6(self) -> None:
        self._calls.add("firewall.disable_ipv6")

    def allow_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        self._calls.add(f"firewall.allow:{port}")

    def enable(self) -> None:
        self._calls.add("firewall.enable")

    def validate_snapshot(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.validate_snapshot")

    def verify_initialized(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.verify_initialized")

    def recover_corrupt_snapshot(self, snapshot_path: Path) -> str:
        self._calls.add("firewall.recover_snapshot")
        return "snapshot rebuilt"

    def delete_stale_rules(
        self, *, reserved_ports: Sequence[int] = (), only_port: int | None = None
    ) -> None:
        self._calls.add(f"firewall.delete:{only_port}")
        if self.fail_delete is not None:
            raise self.fail_delete


class _HostInit:
    def __init__(self, calls: _Calls, drop_in: Path) -> None:
        self._calls = calls
        self.drop_in = drop_in

    def ensure_swap(self, **options: object) -> bool:
        self._calls.add("host.swap")
        return False

    def install_apt_packages(self, packages: Sequence[str]) -> None:
        self._calls.add("host.apt")

    def configure_ipv4_and_bbr(self, *, enable_bbr: bool = True) -> None:
        self._calls.add(f"host.sysctl:{enable_bbr}")

    @property
    def sshd_dropin_path(self) -> Path:
        return self.drop_in

    def verify_initialized(self, marker: object, *, ssh_ports: Sequence[int]) -> None:
        self._calls.add("host.verify")

    def configure_ssh_port(self, port: int) -> None:
        self._calls.add(f"host.ssh:{port}")

    def assert_ssh_port_changeable(self) -> None:
        self._calls.add("host.ssh_socket_check")

    def configure_fail2ban(self, *, ssh_port: int) -> None:
        self._calls.add(f"host.fail2ban:{ssh_port}")


class _Cores:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls

    def _result(self, core: CoreName, version: str, arch: str) -> CoreInstallResult:
        resolved: ArchName = "arm64" if arch == "arm64" else "amd64"
        return CoreInstallResult(
            core=core, version=version, binary_path=Path("/fake") / core, arch=resolved
        )

    def install_xray(self, *, arch: str) -> CoreInstallResult:
        self._calls.add(f"cores.xray:{arch}")
        return self._result("xray", "25.9.11", arch)

    def install_caddy(self, *, arch: str) -> CoreInstallResult:
        self._calls.add(f"cores.caddy:{arch}")
        return self._result("caddy", "2.11.9", arch)


class _Mangle:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.uplink_bytes = 1000
        self.downlink_bytes = 2000

    def ensure_rules(self) -> None:
        self._calls.add("mangle.ensure")

    def read_counters(self) -> TrafficCounters:
        return TrafficCounters(uplink_bytes=self.uplink_bytes, downlink_bytes=self.downlink_bytes)

    def remove_rules(self) -> None:
        self._calls.add("mangle.remove")


class _ProbeLog:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls

    def install(self) -> None:
        self._calls.add("probe_log.install")

    def ensure_rule(self) -> None:
        self._calls.add("probe_log.ensure_rule")

    def remove(self) -> None:
        self._calls.add("probe_log.remove")


class _Cloudflare:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.ssl_mode = "strict"
        self.records: tuple[DnsRecord, ...] = ()
        self.fail_verify: BaseException | None = None
        self.foreign: set[str] = set()

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        self._calls.add("cloudflare.verify")
        if self.fail_verify is not None:
            raise self.fail_verify
        return "zone-1"

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot:
        self._calls.add("cloudflare.zone_settings")
        return ZoneSettingsSnapshot(ssl_mode=self.ssl_mode)

    def list_dns_records(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str | None = None,
        record_type: str | None = None,
    ) -> tuple[DnsRecord, ...]:
        self._calls.add("cloudflare.list_dns")
        return self.records

    def delete_own_transform_rules(
        self, token: SecretStr, zone_id: str, scope: Sequence[str]
    ) -> tuple[str, ...]:
        self._calls.add("cloudflare.delete_transform_rules")
        return ()

    def upsert_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record_type: str,
        name: str,
        content: str,
        proxied: bool,
        ttl: int = 1,
        comment: str = "",
        confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    ) -> DnsRecord:
        self._calls.add(f"cloudflare.upsert:{name}")
        if name in self.foreign:
            owned_elsewhere = DnsRecord(
                id=f"rec-{name}",
                record_type=record_type,
                name=name,
                content="192.0.2.9",
                proxied=proxied,
                ttl=ttl,
                comment="easy_all-managed",
            )
            if confirm_takeover is None or not confirm_takeover(owned_elsewhere, content):
                raise CloudApiError(f"cloudflare record {name} 不属于 easy_x，拒绝覆盖")
        return DnsRecord(
            id=f"rec-{name}",
            record_type=record_type,
            name=name,
            content=content,
            proxied=proxied,
            ttl=ttl,
        )

    def delete_dns_record(self, token: SecretStr, zone_id: str, record_id: str) -> None:
        self._calls.add(f"cloudflare.delete:{record_id}")

    def delete_owned_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record: DnsRecord,
        expected_comment_prefix: str = "easy_x",
    ) -> bool:
        self._calls.add(f"cloudflare.delete_owned:{record.name}")
        return True

    def ensure_transform_rule_header(
        self, token: SecretStr, zone_id: str, hostname: str, header_secret: SecretStr
    ) -> tuple[str, str]:
        self._calls.add("cloudflare.transform_rule")
        return ("rs-1", "rule-1")

    def delete_ruleset_rule(
        self, token: SecretStr, zone_id: str, phase: str, ruleset_id: str, rule_id: str
    ) -> None:
        self._calls.add(f"cloudflare.delete_rule:{ruleset_id}")


class _CloudFront:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.acm_certificates: tuple[AcmCertificateSummary, ...] = ()
        self.credentials: list[tuple[str, str]] = []

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        self._calls.add("cloudfront.acm")
        return (
            "arn:aws:acm:us-east-1:1:certificate/cert-1",
            ((f"_validate.{domain_name}", "_acme.validation.example"),),
        )

    def wait_acm_issued(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        cert_arn: str,
        *,
        timeout_seconds: float = 300.0,
    ) -> None:
        self._calls.add("cloudfront.wait_acm")

    def delete_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> None:
        self._calls.add(f"cloudfront.delete_acm:{cert_arn}")

    def list_distributions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[CloudFrontDistribution, ...]:
        self._calls.add("cloudfront.list")
        self.credentials.append((access_key_id, secret_access_key.reveal()))
        return ()

    def list_acm_certificates(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[AcmCertificateSummary, ...]:
        self._calls.add("cloudfront.list_acm")
        self.credentials.append((access_key_id, secret_access_key.reveal()))
        return self.acm_certificates

    def ensure_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        alias: str,
        origin_domain: str,
        acm_certificate_arn: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> CloudFrontDistribution:
        self._calls.add("cloudfront.ensure_distribution")
        return CloudFrontDistribution(
            distribution_id="dist-1",
            domain_name="d111.cloudfront.net",
            status="Deployed",
            enabled=True,
            aliases=(alias,),
            origin_domain=origin_domain,
            acm_certificate_arn=acm_certificate_arn,
            etag="etag-1",
        )

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None:
        self._calls.add(f"cloudfront.delete:{distribution_id}")


class _Certbot:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.domains: dict[str, tuple[str, ...]] = {}
        self.lineages: dict[str, CertbotCertInfo] = {}

    def issue_or_renew_dns_cf(
        self,
        lineage: str,
        domains: Sequence[str],
        *,
        cf_token: SecretStr,
        staging: bool = False,
    ) -> CertbotCertInfo:
        self._calls.add(f"certbot.issue:{lineage}")
        self.domains[lineage] = tuple(domains)
        return self.lineages.setdefault(
            lineage,
            CertbotCertInfo(
                lineage=lineage,
                cert_path=Path("/fake/fullchain.pem"),
                privkey_path=Path("/fake/privkey.pem"),
                fullchain_path=Path("/fake/fullchain.pem"),
                domains=tuple(domains),
                not_after_utc=datetime(2027, 1, 1, tzinfo=timezone.utc),
                sha256_fingerprint="ab" * 32,
            ),
        )

    def delete_lineage(self, lineage: str) -> None:
        self._calls.add(f"certbot.delete:{lineage}")
        self.lineages.pop(lineage, None)

    def read_cert_info(self, lineage: str) -> CertbotCertInfo | None:
        self._calls.add(f"certbot.read:{lineage}")
        return self.lineages.get(lineage)

    def verify_tls_handshake_fingerprint(
        self,
        host: str,
        port: int,
        *,
        expected_sha256: str,
        resolve_ip: str | None = None,
        timeout: float = 15.0,
    ) -> str:
        self._calls.add(f"certbot.fingerprint:{host}")
        return expected_sha256


class _Http:
    """HttpClient double serving the local acceptance probes the workflows issue."""

    def __init__(self, camouflage_dir: Path) -> None:
        self._index = camouflage_dir / "index.html"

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
        if "subscribe?token=" in url:
            return HttpResponse(status=403, headers={"X-Robots-Tag": "noindex"}, body=b"")
        if "__easy_x_404_check__" in url:
            return HttpResponse(status=404, headers={}, body=b"")
        payload = self._index.read_bytes() if self._index.exists() else b""
        return HttpResponse(status=200, headers={}, body=payload)


class _Host:
    """One isolated CLI invocation target: tmp paths plus fake ports and managers."""

    def __init__(self, root: Path, *, templates_dir: Path = _TEMPLATES) -> None:
        self.root = root
        self.paths = PathLayout.for_root(root)
        self.calls = _Calls()
        self.fs = _Store(self.calls)
        self.runner = _Runner(self.calls)
        self.systemd = _Systemd(self.calls)
        self.firewall = _Firewall(self.calls)
        self.host_init = _HostInit(
            self.calls, root / 'etc' / 'ssh' / 'sshd_config.d' / '99-easy_x-port.conf'
        )
        self.cores = _Cores(self.calls)
        self.mangle = _Mangle(self.calls)
        self.probe_log = _ProbeLog(self.calls)
        self.cloudflare = _Cloudflare(self.calls)
        self.cloudfront = _CloudFront(self.calls)
        self.certbot = _Certbot(self.calls)
        # 已安装的主机总有证书 lineage：验收会校验指纹，缺失即视为故障。
        for lineage in (CERTBOT_LINEAGE_DIRECT, CERTBOT_LINEAGE_CDN):
            self.certbot.lineages[lineage] = CertbotCertInfo(
                lineage=lineage,
                cert_path=Path(f"/fake/{lineage}/fullchain.pem"),
                privkey_path=Path(f"/fake/{lineage}/privkey.pem"),
                fullchain_path=Path(f"/fake/{lineage}/fullchain.pem"),
                domains=(),
                not_after_utc=datetime(2027, 1, 1, tzinfo=timezone.utc),
                sha256_fingerprint="ab" * 32,
            )
        self.http = _Http(self.paths.camouflage_dir)
        self.state_store = StateStore(self.fs, self.paths)
        base = ServiceContainer.from_ports(
            paths=self.paths,
            templates_dir=templates_dir,
            fs=self.fs,
            runner=self.runner,
            http=self.http,
            lock=FlockLockProvider(),
            clock=SystemClock(),
            cloudflare=self.cloudflare,
            cloudfront=self.cloudfront,
            certbot=self.certbot,
            host_root=root,
        )
        self.container = replace(
            base,
            systemd=self.systemd,  # type: ignore[arg-type]
            firewall=self.firewall,  # type: ignore[arg-type]
            host_init=self.host_init,  # type: ignore[arg-type]
            mangle=self.mangle,  # type: ignore[arg-type]
            probe_log=self.probe_log,  # type: ignore[arg-type]
            core_installer=self.cores,  # type: ignore[arg-type]
        )


def _run(
    argv: Sequence[str],
    *,
    host: _Host | None = None,
    is_root: bool = True,
    tty: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str]:
    out = StringIO()
    err = StringIO()
    code = main(
        list(argv),
        container=None if host is None else host.container,
        is_root=lambda: is_root,
        io=_FakeIO(tty=tty, env=env),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def _mihomo_template() -> str:
    return (_TEMPLATES / "mihomo.yaml").read_text(encoding="utf-8")


def _seed_camouflage(host: _Host) -> None:
    """Materialise the camouflage leaf an already-installed node serves locally."""
    host.paths.camouflage_dir.mkdir(parents=True, exist_ok=True)
    (host.paths.camouflage_dir / "index.html").write_bytes(b"<html>installed</html>\n")


def _subscription_config() -> SubscriptionConfig:
    return SubscriptionConfig(
        allowed_tokens={"alice": SecretStr(_ALICE_TOKEN), "owner": SecretStr(_OWNER_TOKEN)},
        nodes=(
            VlessXhttpNode(
                name="extra",
                host="extra.example.com",
                uuid=_VLESS_UUID,
                sni="extra.example.com",
                path="/xhttp",
            ),
        ),
    )


def _mode1_state() -> State:
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        tcp_acceleration="bbr",
        vps_public_ipv4="203.0.113.10",
        cf_zone="example.com",
        cloudflare_zone_id="zone-1",
        sub_download_name="main",
        owner_token=SecretStr(_OWNER_TOKEN),
        subscription_config=_subscription_config(),
        mihomo_template_snapshot=_mihomo_template(),
        scheduled_reboot_enabled=False,
        cf_node_domain="node.example.com",
        cf_node_prefix="edge",
        vless_uuid=_VLESS_UUID,
        vless_path="/edge",
        direct_domain="direct.example.com",
        direct_node_name="direct-edge",
        reality_private_key=SecretStr(_REALITY_PRIVATE_KEY),
        reality_public_key=_REALITY_PUBLIC_KEY,
        reality_short_id="ab12cd34",
        subscription_domain="sub.example.com",
        cf_origin_domain="origin.example.com",
        aws_cloudfront_distribution_id="dist-1",
        aws_cloudfront_domain="d111.cloudfront.net",
        aws_acm_certificate_arn="arn:aws:acm:us-east-1:1:certificate/cert-1",
        cdn_traffic_protection_gb=985,
        origin_header_secret=SecretStr(_ORIGIN_SECRET),
    )


def _mode2_state() -> State:
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFLARE,
        tcp_acceleration="bbr",
        vps_public_ipv4="203.0.113.10",
        cf_zone="example.com",
        cloudflare_zone_id="zone-1",
        sub_download_name="main",
        owner_token=SecretStr(_OWNER_TOKEN),
        subscription_config=_subscription_config(),
        mihomo_template_snapshot=_mihomo_template(),
        scheduled_reboot_enabled=False,
        cf_node_domain="node.example.com",
        cf_node_prefix="edge",
        vless_uuid=_VLESS_UUID,
        vless_path="/edge",
        direct_domain="direct.example.com",
        direct_node_name="direct-edge",
        reality_private_key=SecretStr(_REALITY_PRIVATE_KEY),
        reality_public_key=_REALITY_PUBLIC_KEY,
        reality_short_id="ab12cd34",
        origin_header_secret=SecretStr(_ORIGIN_SECRET),
        cloudflare_transform_ruleset_id="rs-1",
        cloudflare_transform_rule_id="rule-1",
    )


def _progress(steps: tuple[str, ...]) -> InstallProgress:
    return InstallProgress(
        schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        stage="local",
        completed_local_steps=steps,
        retained_cloud_inventory=(),
    )


def _probe_log_text() -> str:
    def line(source: str) -> str:
        return (
            f"Jan  1 00:00:00 node kernel: {PROBE_LOG_PREFIX}IN=eth0 OUT= SRC={source} "
            f"DST=203.0.113.10 LEN=60 DPT={PORT_PUBLIC_HTTPS}"
        )

    sources = ("1.1.1.1", "1.1.1.1", "8.8.8.8", "8.8.8.8", "8.8.8.8", "9.9.9.9")
    return "\n".join(line(source) for source in sources) + "\n"


def _install_argv(*extra: str) -> list[str]:
    return [
        "install",
        "--ipv4",
        "203.0.113.10",
        "--cf-zone",
        "example.com",
        "--cf-node-domain",
        "node.example.com",
        "--cf-node-prefix",
        "edge",
        "--sub-download-name",
        "main",
        *extra,
        "--json",
    ]


def _init_host(host: _Host, *, mode: str = "bbr", ssh_port: int | None = None) -> None:
    argv = ["init", "--tcp-acceleration", mode, "--json"]
    if ssh_port is not None:
        argv.extend(["--ssh-port", str(ssh_port)])
    code, out, err = _run(argv, host=host)
    assert code == 0, err or out


def _install_env() -> dict[str, str]:
    return {
        "EASY_X_CF_TOKEN": _CF_TOKEN,
        "EASY_X_OWNER_TOKEN": _OWNER_TOKEN,
        "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
        "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
    }


def _subscription_document(node_name: str) -> str:
    return json.dumps(
        {
            "allowedTokens": {"alice": _ALICE_TOKEN},
            "nodes": [
                {
                    "type": "vless",
                    "name": node_name,
                    "host": "extra.example.com",
                    "port": 443,
                    "security": "reality",
                    "network": "tcp",
                    "uuid": _VLESS_UUID,
                    "sni": "www.example.org",
                    "pbk": _REALITY_PUBLIC_KEY,
                    "sid": "ab12cd34",
                }
            ],
        }
    )


def _subprocess_completed(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(_REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
    )


@pytest.mark.parametrize("argv", [["--help"], ["--version"], ["hellogfw", "-h"]])
def test_module_entrypoint_answers_without_root(argv: list[str]) -> None:
    completed = _subprocess_completed([sys.executable, "-m", "easy_x", *argv])
    assert completed.returncode == 0, completed.stderr


def test_module_entrypoint_prints_the_version_banner() -> None:
    completed = _subprocess_completed([sys.executable, "-m", "easy_x", "--version"])
    assert completed.returncode == 0
    assert completed.stdout.startswith("easy_x ")


def test_bootstrap_script_syntax_and_help_are_rootless() -> None:
    syntax = _subprocess_completed(["bash", "-n", "bootstrap.sh"])
    assert syntax.returncode == 0, syntax.stderr
    listing = _subprocess_completed(["bash", "bootstrap.sh", "--help"])
    assert listing.returncode == 0, listing.stderr
    assert "用法" in listing.stdout
    bad_repo = _subprocess_completed(["bash", "bootstrap.sh", "--repo", "-bad"])
    assert bad_repo.returncode == 2
    unknown_flag = _subprocess_completed(["bash", "bootstrap.sh", "--unknown"])
    assert unknown_flag.returncode == 2
    if os.geteuid() != 0:
        non_root = _subprocess_completed(["bash", "bootstrap.sh"])
        assert non_root.returncode == 3
        assert "root" in non_root.stderr


@pytest.mark.parametrize(
    "argv",
    [
        ["status"],
        ["install"],
        ["apply"],
        ["uninstall", "--yes"],
        ["hellogfw"],
        ["subscription"],
    ],
)
def test_root_required_commands_refuse_without_root(tmp_path: Path, argv: list[str]) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(argv, host=host, is_root=False)
    assert code == 3
    assert out == ""
    assert "root" in err
    assert host.calls.entries == []


@pytest.mark.parametrize("inject_container", [True, False])
def test_hellogfw_reads_a_log_file_without_root(tmp_path: Path, inject_container: bool) -> None:
    log_file = tmp_path / "kern.log"
    log_file.write_text(_probe_log_text(), encoding="utf-8")
    host = _Host(tmp_path / "root") if inject_container else None
    code, out, err = _run(
        ["hellogfw", "--log-file", str(log_file), "--my-ip", "1.1.1.1", "--json"],
        host=host,
        is_root=False,
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["total_events"] == 4
    assert payload["unique_ips"] == 2
    assert payload["top_sources"] == [["8.8.8.8", 3], ["9.9.9.9", 1]]
    assert payload["excluded_ips"] == ["1.1.1.1"]


def test_hellogfw_rejects_a_missing_log_file(tmp_path: Path) -> None:
    missing = tmp_path / "absent.log"
    code, out, err = _run(["hellogfw", "--log-file", str(missing)], is_root=False)
    assert code == 2
    assert out == ""
    assert "无法读取" in err


def test_state_error_maps_to_exit_code_four(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, _, err = _run(["status"], host=host)
    assert code == 4
    assert "state.json" in err


def test_config_error_maps_to_exit_code_four(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root", templates_dir=tmp_path / "absent-templates")
    host.state_store.save_state(_mode1_state())
    code, _, err = _run(["apply"], host=host)
    assert code == 4
    assert "模板" in err


def test_validation_error_maps_to_exit_code_two(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    config = tmp_path / "subscription.json"
    config.write_text("{not json", encoding="utf-8")
    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)
    assert code == 2
    assert "JSON" in err


def test_external_command_error_maps_to_exit_code_five(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.runner.journalctl_returncode = 1
    code, _, err = _run(["hellogfw"], host=host)
    assert code == 5
    assert "journalctl" in err


def test_cloud_api_error_maps_to_exit_code_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.fail_verify = CloudApiError("zone 校验失败")
    code, out, err = _run(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        host=host,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 6
    assert "zone 校验失败" in json.loads(out)["error"]


def test_json_failures_are_structured_documents(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 4
    assert err == ""
    assert "state.json" in json.loads(out)["error"]


def test_status_ignores_a_stray_traffic_checkpoint_on_mode_two(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text("{not json", encoding="utf-8")
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["traffic_usage"] is None


def test_verification_error_maps_to_exit_code_seven(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    host.systemd.active = False
    code, _, err = _run(["apply"], host=host)
    assert code == 7
    assert "验收" in err


def test_rollback_error_maps_to_exit_code_eight(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(_progress(("ufw_rules",)))
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, _, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 8
    assert "ufw" in err


def test_unexpected_error_maps_to_exit_code_one_without_leaking_details(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.fs.read_error = RuntimeError(_CF_TOKEN)
    code, _, err = _run(["status"], host=host)
    assert code == 1
    assert "RuntimeError" in err
    assert _CF_TOKEN not in err


def test_status_json_masks_every_persisted_secret(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    host.state_store.save_cf_token(SecretStr(_CF_TOKEN))
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 0, err
    for secret in (
        _CF_TOKEN,
        _OWNER_TOKEN,
        _ALICE_TOKEN,
        _REALITY_PRIVATE_KEY,
        _ORIGIN_SECRET,
        _VLESS_UUID,
    ):
        assert secret not in out
    payload = json.loads(out)
    masked = payload["state"]
    assert masked["owner_token"] == "***"
    assert masked["reality_private_key"] == "***"
    assert masked["origin_header_secret"] == "***"
    assert masked["vless_uuid"] == "***"
    assert masked["vless_path"] == "***"
    assert masked["subscription_config"]["allowedTokens"] == {
        "alice": "***",
        "owner": "***",
    }
    assert masked["subscription_config"]["nodes"][0]["name"] == "extra"
    assert {node["uuid"] for node in masked["subscription_config"]["nodes"]} == {"***"}


def test_show_outputs_usable_subscription_urls_directly(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    code, out, err = _run(["show", "--json"], host=host)
    assert code == 0, err
    urls = json.loads(out)["subscription_urls"]
    assert set(urls) == {"alice", "owner"}
    assert _ALICE_TOKEN in urls["alice"]
    assert not any(url.endswith("?token=***") for url in urls.values())


def test_show_alias_subscription_dispatches(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    code, out, err = _run(["subscription", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["protocol"] == "reality-cloudfront"


def test_install_mode_two_hides_secrets(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 0, err
    assert _CF_TOKEN not in out
    assert _OWNER_TOKEN not in out
    assert _AWS_SECRET not in out
    payload = json.loads(out)
    assert payload["protocol"] == "reality-cloudflare"
    assert payload["domains"]["cf_node_domain"] == "node.example.com"
    assert payload["next"] == "easy_x show"
    assert host.paths.state_file.exists()
    assert "cloudflare.transform_rule" in host.calls.entries
    assert "firewall.allow:443" in host.calls.entries
    assert (host.paths.subscription_dir / "mihomo.yaml").exists()
    # 单 Token 路径保持逐字节兼容：allowedTokens 仍是 {"owner": <token>}
    assert host.state_store.load_state().subscription_config.allowed_tokens == {
        "owner": SecretStr(_OWNER_TOKEN)
    }


@pytest.mark.parametrize(
    ("answer", "expected_code"),
    [("y", 0), ("n", 6)],
    ids=["take-over", "keep-the-record"],
)
def test_install_asks_before_taking_over_a_foreign_dns_record(
    tmp_path: Path, answer: str, expected_code: int
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.foreign = {"node.example.com"}
    io = _FakeIO(
        tty=True,
        lines=[
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            answer,
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == expected_code, err.getvalue() or out.getvalue()
    assert any(
        "node.example.com" in message and "接管并覆盖为 203.0.113.10" in message
        for message in io.written
    )
    assert host.paths.state_file.exists() is (expected_code == 0)
    if expected_code != 0:
        assert "不属于 easy_x" in json.loads(out.getvalue())["error"]


def test_install_refuses_a_foreign_dns_record_without_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.foreign = {"node.example.com"}
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 6, err or out
    assert "不属于 easy_x" in json.loads(out)["error"]


def test_apply_cloud_asks_before_taking_over_a_foreign_dns_record(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.cloudflare.foreign = {"node.example.com"}
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, lines=["y"])
    out = StringIO()
    err = StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert any(
        "node.example.com" in message and "接管并覆盖为 203.0.113.10" in message
        for message in io.written
    )


def test_apply_cloud_non_interactive_never_asks_about_takeover(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.cloudflare.foreign = {"node.example.com"}
    # tty=True 且无脚本化答案：任何提示都会抛 AssertionError，故退出码 6 即证明未提问。
    code, out, err = _run(
        ["apply-cloud", "--non-interactive", "--json"],
        host=host,
        tty=True,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 6, err or out
    assert "不属于 easy_x" in json.loads(out)["error"]


def test_install_requires_tokens_without_prompting(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
    )
    assert code == 2
    assert "非交互模式缺少必填项" in json.loads(out)["error"]
    assert not any(
        entry.startswith(("host.apt", "cloudflare", "certbot", "cores"))
        for entry in host.calls.entries
    )


def test_install_rejects_non_interactive_flag_and_invalid_protocol_in_chinese(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["install", "--non-interactive"], host=host)
    assert code == 2
    assert out == ""
    assert "--non-interactive" in capsys.readouterr().err

    code, out, _ = _run(
        _install_argv("--protocol", "reality-foo"),
        host=host,
        env=_install_env(),
    )
    assert code == 2
    error = json.loads(out)["error"]
    assert "部署模式无效" in error
    assert "unknown protocol" not in error


def test_install_auto_initializes_uninitialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
            "--tcp-acceleration",
            "bbr",
            "--ssh-port",
            "22222",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 0, err or out
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    assert marker.ssh_port == 22222
    assert "host.apt" in host.calls.entries
    assert "host.ssh:22222" in host.calls.entries
    assert host.paths.state_file.exists()


def test_install_checks_the_host_before_asking_for_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text("{}", encoding="utf-8")

    # tty=True 且没有脚本化答案：任何提问都会抛 AssertionError，故成功断言即证明未提问。
    code, out, err = _run(_install_argv("--protocol", "reality-cloudflare"), host=host, tty=True)

    assert code == 2, err or out
    assert "未显式指定 TCP 加速模式" in json.loads(out)["error"]
    assert not host.paths.install_progress_file.exists()


def test_install_reports_the_ssh_drop_in_port_before_asking_for_credentials(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")

    code, out, err = _run(_install_argv("--protocol", "reality-cloudflare"), host=host, tty=True)

    assert code == 2, err or out
    assert "--ssh-port 22222" in json.loads(out)["error"]


def test_install_interactive_displays_available_modes(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "1. reality-cloudfront" in rendered
    assert "2. reality-cloudflare" in rendered
    assert rendered.index("1. reality-cloudfront") < rendered.index("部署模式（1-2 或协议名）")
    assert rendered.index("直连域名") < rendered.index("CDN 节点域名")
    assert rendered.index("CDN 节点域名") < rendered.index("直连节点名称")
    assert rendered.index("直连节点名称") < rendered.index("CDN 节点名称")
    assert rendered.index("订阅名称") < rendered.index("订阅访问密码")
    assert rendered.index("订阅访问密码") < rendered.index("VPS 公网 IPv4")
    assert rendered.index("VPS 公网 IPv4") < rendered.index("Cloudflare API Token")
    assert json.loads(out.getvalue())["protocol"] == "reality-cloudflare"


def test_install_interactive_mode_one_skips_cf_node_domain_auto_detects_ip_and_retries(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")

    class _IpDetectHttp(_Http):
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
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"203.0.113.10\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_IpDetectHttp(host.paths.camouflage_dir))
    io = _FakeIO(
        tty=True,
        lines=[
            "9",  # invalid mode number -> retries
            "reality-foo",  # unknown protocol name -> retries in Chinese
            "1",  # reality-cloudfront
            "bad-zone",  # invalid fqdn -> retries
            "example.com",
            "direct.example.com",
            "direct.example.com",  # conflicts with direct_domain -> retries
            "sub.example.com",
            "",  # accept default direct node name ("reality")
            "",  # accept default cdn node prefix ("cdn")
            "",  # accept default sub download name ("easy_x")
            "short",  # invalid owner token -> retries
            _OWNER_TOKEN,
            "",  # accept auto-detected IPv4 ("203.0.113.10")
            _AWS_KEY,
        ],
        secrets=[_CF_TOKEN, _AWS_SECRET],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "CDN 节点域名" not in rendered
    assert "回源域名" not in rendered
    assert "VPS 公网 IPv4（默认 203.0.113.10）" in rendered
    assert "部署模式无效（请输入 1、2 或协议名）" in rendered
    assert "unknown protocol" not in rendered
    assert "Cloudflare 根域名格式无效（请填写合法域名，如 example.com）" in rendered
    assert "cf_zone" not in rendered
    assert "Owner Token 格式无效" in rendered
    assert "owner_token" not in rendered
    assert "订阅域名不能与直连域名（direct.example.com）相同" in rendered
    assert "输入无效" in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert state.vps_public_ipv4 == "203.0.113.10"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert state.direct_node_name == "reality"
    assert state.cf_node_domain == "sub.example.com"
    assert state.cf_origin_domain == "direct.example.com"


def test_install_interactive_ignores_private_detected_ipv4(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")

    class _PrivateIpHttp(_Http):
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
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"10.0.0.1\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_PrivateIpHttp(host.paths.camouflage_dir))
    io = _FakeIO(
        tty=True,
        lines=[
            "2",
            "example.com",
            "direct.example.com",
            "node.example.com",
            "reality",
            "cdn",
            "easy_x",
            _OWNER_TOKEN,
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "VPS 公网 IPv4（默认" not in rendered
    assert "10.0.0.1" not in rendered
    assert host.state_store.load_state().vps_public_ipv4 == "203.0.113.10"


def test_install_interactive_mode_one_accepts_all_defaults_and_autogenerates_owner_token(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")

    class _IpDetectHttp(_Http):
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
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"203.0.113.10\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_IpDetectHttp(host.paths.camouflage_dir))
    io = _FakeIO(
        tty=True,
        lines=[
            "",  # default mode 1 (reality-cloudfront)
            "example.com",  # cf_zone
            "",  # default direct_domain ("direct.example.com")
            "",  # default subscription_domain ("sub.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            "",  # auto-generate owner_token
            "",  # default detected ipv4 ("203.0.113.10")
            _AWS_KEY,
        ],
        secrets=[_CF_TOKEN, _AWS_SECRET],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "部署模式（1-2 或协议名）（默认 1）" in rendered
    assert "直连域名（一级子域名，如 direct.example.com）（默认 direct.example.com）" in rendered
    assert "默认 sub.example.com" in rendered
    assert "直连节点名称（客户端显示名，如 reality）（默认 reality）" in rendered
    assert "CDN 节点名称（客户端显示名，如 cdn）（默认 cdn）" in rendered
    assert (
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）"
        "（默认 EASY-X）" in rendered
    )
    assert "直接回车自动生成" in rendered
    assert "回源域名" not in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert state.direct_domain == "direct.example.com"
    assert state.cf_origin_domain == "direct.example.com"
    assert state.subscription_domain == "sub.example.com"
    assert state.cf_node_domain == "sub.example.com"
    assert state.direct_node_name == "reality"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert state.vps_public_ipv4 == "203.0.113.10"
    generated_token = state.owner_token.reveal()
    assert TOKEN_VALUE_RE.match(generated_token) is not None
    assert generated_token not in out.getvalue()
    assert generated_token not in rendered


def test_install_interactive_mode_two_accepts_subdomain_and_token_defaults(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            "",  # auto-generate owner token
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "CDN 节点域名（一级子域名，如 node.example.com）（默认 node.example.com）" in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFLARE
    assert state.direct_domain == "direct.example.com"
    assert state.cf_node_domain == "node.example.com"
    assert state.direct_node_name == "reality"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert TOKEN_VALUE_RE.match(state.owner_token.reveal()) is not None


def test_install_interactive_accepts_multi_user_token_json(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            '{"alice": "' + _OWNER_TOKEN + '", "alice": "' + _ALICE_TOKEN + '"}',  # 重复用户名
            "{",
            "",  # 空行结束未闭合的粘贴 -> 报错重来
            *json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN}, indent=2).splitlines(),
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅访问密码含重复用户名" in rendered
    assert "订阅访问密码的 JSON 未闭合" in rendered
    assert "> " in rendered  # 多行粘贴使用续读提示
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.subscription_config.allowed_tokens["bob"].reveal() == _ALICE_TOKEN
    assert state.subscription_config.nodes == ()
    assert state.owner_token.reveal() == _OWNER_TOKEN  # 字典序最小用户名 alice 的 token
    shown_code, shown, shown_err = _run(["show", "--json"], host=host)
    assert shown_code == 0, shown_err
    assert set(json.loads(shown)["subscription_urls"]) == {"alice", "bob"}
    for secret in (_OWNER_TOKEN, _ALICE_TOKEN):
        assert secret not in out.getvalue()
        assert secret not in err.getvalue()


def test_install_non_interactive_accepts_multi_user_owner_token_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    env = dict(_install_env())
    env["EASY_X_OWNER_TOKEN"] = json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN})
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=env,
    )
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.subscription_config.nodes == ()
    assert state.owner_token.reveal() == _OWNER_TOKEN
    assert _ALICE_TOKEN not in out
    assert _OWNER_TOKEN not in out


def test_install_interactive_env_token_table_skips_the_owner_token_prompt(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        env={"EASY_X_ALLOWED_TOKENS": json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN})},
        lines=[
            "2",
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "订阅访问密码" not in "".join(io.written)
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.owner_token.reveal() == _OWNER_TOKEN


def test_install_interactive_rejects_trailing_comma_json_without_paste_prompt(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            '{"alice": "' + _ALICE_TOKEN + '",}',  # 尾逗号：完整但畸形，不得当成未闭合
            _OWNER_TOKEN,
            "203.0.113.10",
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["install", "--tcp-acceleration", "bbr", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅访问密码解析失败" in rendered
    assert "JSON 未闭合" not in rendered
    assert host.state_store.load_state().subscription_config.allowed_tokens == {
        "owner": SecretStr(_OWNER_TOKEN)
    }


def test_install_non_interactive_accepts_allowed_tokens_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    env = {
        "EASY_X_CF_TOKEN": _CF_TOKEN,
        "EASY_X_ALLOWED_TOKENS": json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN}),
    }
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=env,
    )
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.owner_token.reveal() == _OWNER_TOKEN


def test_install_rejects_two_token_env_vars_without_leaking_values(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        ["install", "--json"],
        host=host,
        env={
            "EASY_X_OWNER_TOKEN": _OWNER_TOKEN,
            "EASY_X_ALLOWED_TOKENS": json.dumps({"alice": _ALICE_TOKEN}),
        },
    )
    assert code == 2
    assert "不能同时设置" in json.loads(out)["error"]
    for secret in (_OWNER_TOKEN, _ALICE_TOKEN):
        assert secret not in out
        assert secret not in err


def test_install_rejects_single_token_in_allowed_tokens_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        ["install", "--json"],
        host=host,
        env={"EASY_X_ALLOWED_TOKENS": _OWNER_TOKEN},
    )
    assert code == 2
    error = json.loads(out)["error"]
    assert "EASY_X_ALLOWED_TOKENS" in error
    assert _OWNER_TOKEN not in out
    assert _OWNER_TOKEN not in err


def test_install_mode_one_non_interactive_defaults_cf_origin_domain_to_direct_domain(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    argv = [
        "install",
        "--protocol",
        "reality-cloudfront",
        "--ipv4",
        "203.0.113.10",
        "--cf-zone",
        "example.com",
        "--direct-domain",
        "direct.example.com",
        "--direct-node-name",
        "direct-edge",
        "--subscription-domain",
        "sub.example.com",
        "--cf-node-prefix",
        "edge",
        "--sub-download-name",
        "main",
        "--json",
    ]
    code, out, err = _run(argv, host=host, env=_install_env())
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert state.cf_origin_domain == "direct.example.com"
    assert state.cf_node_domain == "sub.example.com"


def test_install_mode_one_reboot_hour_and_secrecy(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    argv = _install_argv(
        "--protocol",
        "reality-cloudfront",
        "--direct-domain",
        "direct.example.com",
        "--direct-node-name",
        "direct-edge",
        "--subscription-domain",
        "sub.example.com",
        "--cf-origin-domain",
        "origin.example.com",
        "--reboot-hour",
        "4",
    )
    code, out, err = _run(argv, host=host, env=_install_env())
    assert code == 0, err
    assert _CF_TOKEN not in out
    assert _OWNER_TOKEN not in out
    assert _AWS_SECRET not in out
    assert json.loads(out)["protocol"] == "reality-cloudfront"
    state = host.state_store.load_state()
    assert state.scheduled_reboot_enabled is True
    assert state.scheduled_reboot_hour == 4
    assert "cloudfront.ensure_distribution" in host.calls.entries
    assert "certbot.issue:easy_x" in host.calls.entries
    assert "probe_log.install" in host.calls.entries
    assert "mangle.ensure" in host.calls.entries
    assert (host.paths.camouflage_dir / "index.html").exists()


def test_apply_publishes_local_products(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    _seed_camouflage(host)
    code, out, err = _run(["apply", "--json"], host=host)
    assert code == 0, err
    assert "base64.txt" in json.loads(out)["written_files"]


def test_apply_cloud_converges_the_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    code, out, err = _run(
        ["apply-cloud", "--non-interactive", "--json"],
        host=host,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 0, err
    assert json.loads(out)["cloudflare_zone_id"] == "zone-1"


def test_edit_sub_publishes_an_external_node(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    _seed_camouflage(host)
    config = tmp_path / "subscription.json"
    config.write_text(_subscription_document("external-node"), encoding="utf-8")
    code, out, err = _run(["edit-sub", "--config-file", str(config), "--json"], host=host)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["external_nodes"] == ["external-node"]
    assert payload["allowed_tokens"] == ["alice"]


def test_edit_sub_rejects_a_local_node_name_collision(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    config = tmp_path / "subscription.json"
    config.write_text(_subscription_document("edge"), encoding="utf-8")
    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)
    assert code == 2
    assert "local node" in err


def test_edit_sub_accepts_the_shipped_aggregation_template(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    _seed_camouflage(host)
    code, out, err = _run(
        ["edit-sub", "--config-file", str(_TEMPLATES / "aggregation.example.json"), "--json"],
        host=host,
    )
    assert code == 0, err
    assert json.loads(out)["external_nodes"] == ["另一台 Reality 节点", "另一台 XHTTP 节点"]


def test_renew_cert_renews_the_single_mode_one_lineage(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    code, out, err = _run(["renew-cert", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    assert code == 0, err
    assert json.loads(out)["lineages"] == ["easy_x"]
    assert "certbot.issue:easy_x" in host.calls.entries


def test_renew_cert_renews_both_mode_two_lineages_in_order(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.calls.entries.clear()

    code, out, err = _run(["renew-cert", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})

    assert code == 0, err
    assert json.loads(out)["lineages"] == ["easy_x", "easy_x-cdn"]
    issued = [entry for entry in host.calls.entries if entry.startswith("certbot.issue:")]
    assert issued == ["certbot.issue:easy_x", "certbot.issue:easy_x-cdn"]
    assert host.certbot.domains == {
        "easy_x": ("direct.example.com",),
        "easy_x-cdn": ("node.example.com",),
    }
    issue_positions = [
        index
        for index, entry in enumerate(host.calls.entries)
        if entry.startswith("certbot.issue:")
    ]
    reload_positions = [
        index
        for index, entry in enumerate(host.calls.entries)
        if entry == "systemd.reload:easy_x-caddy.service"
    ]
    assert len(reload_positions) == 1
    assert reload_positions[0] > max(issue_positions)


def _checkpoint(host: _Host) -> tuple[bool, bool]:
    document = json.loads(host.paths.traffic_state_file.read_text(encoding="utf-8"))
    return bool(document["blocked"]), bool(document["enforced"])


def _xray_tags(host: _Host) -> list[str]:
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    return [str(inbound["tag"]) for inbound in config["inbounds"]]


def test_apply_blocked_and_unblock_round_trip(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    _seed_camouflage(host)
    host.calls.entries.clear()

    blocked_code, blocked_out, blocked_err = _run(["apply", "--blocked", "--json"], host=host)

    assert blocked_code == 0, blocked_err
    assert json.loads(blocked_out)["written_files"]
    assert _checkpoint(host) == (True, True)
    assert _xray_tags(host) == ["vless-reality-in"]
    assert "respond 503" in host.paths.caddy_config.read_text(encoding="utf-8")

    unblocked_code, unblocked_out, unblocked_err = _run(
        ["apply", "--unblock", "--json"], host=host
    )

    assert unblocked_code == 0, unblocked_err
    assert json.loads(unblocked_out)["written_files"]
    assert _checkpoint(host) == (False, True)
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "respond 503" not in caddyfile
    assert f"reverse_proxy 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}" in caddyfile
    assert not any(
        entry.startswith(("cloudflare.", "cloudfront.", "certbot.issue:"))
        for entry in host.calls.entries
    )


def test_apply_blocked_refuses_mode_two_without_side_effects(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.calls.entries.clear()

    code, out, err = _run(["apply", "--blocked"], host=host)

    assert code == 4
    assert out == ""
    assert "不使用 CDN 流量保护" in err

    unblock_code, unblock_out, unblock_err = _run(["apply", "--unblock"], host=host)

    assert unblock_code == 4
    assert unblock_out == ""
    assert "不使用 CDN 流量保护" in unblock_err
    assert not host.paths.traffic_state_file.exists()
    assert not host.paths.xray_config.exists()
    assert not any(
        entry.startswith(("cloudflare.", "cloudfront.", "certbot.issue:"))
        for entry in host.calls.entries
    )


def test_purge_cloud_passes_aws_credentials_to_both_listings(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    orphan_arn = "arn:aws:acm:us-east-1:1:certificate/orphan"
    host.cloudfront.acm_certificates = (
        AcmCertificateSummary(
            arn=orphan_arn,
            domain_name="sub.example.com",
            in_use_by=(),
            tags={"easy_x-managed": "true"},
        ),
    )

    code, out, err = _run(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        host=host,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )

    assert code == 0, err
    assert f"aws:acm:{orphan_arn}" in json.loads(out)["deleted"]
    assert "cloudfront.list" in host.calls.entries
    assert "cloudfront.list_acm" in host.calls.entries
    assert f"cloudfront.delete_acm:{orphan_arn}" in host.calls.entries
    assert host.cloudfront.credentials == [(_AWS_KEY, _AWS_SECRET), (_AWS_KEY, _AWS_SECRET)]
    assert _AWS_KEY not in out
    assert _AWS_SECRET not in out
    assert _AWS_SECRET not in err


def test_cdn_traffic_sync_records_a_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    code, out, err = _run(["cdn-traffic-sync", "--json"], host=host)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["transition"] == "none"
    assert payload["blocked"] is False
    assert host.paths.traffic_state_file.exists()

    settled_code, settled_out, settled_err = _run(["status", "--json"], host=host)
    assert settled_code == 0, settled_err
    settled = json.loads(settled_out)["traffic_usage"]
    assert settled["blocked"] is False
    assert settled["enforced"] is True

    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":10,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    pending_code, pending_out, pending_err = _run(["status", "--json"], host=host)
    assert pending_code == 0, pending_err
    pending = json.loads(pending_out)["traffic_usage"]
    assert pending["blocked"] is True
    assert pending["enforced"] is False


def test_update_core_installs_the_latest_xray_and_pinned_caddy(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    code, out, err = _run(["update-core", "--arch", "amd64", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["versions"] == ["2.11.9", "25.9.11"]


def test_cleanup_partial_reverts_a_half_install(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(_progress(("ufw_rules",)))
    code, out, err = _run(["cleanup-partial", "--yes", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["reverted_steps"] == ["ufw_rules"]


def test_purge_cloud_deletes_scoped_records(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.records = (
        DnsRecord(
            id="rec-1",
            record_type="A",
            name="node.example.com",
            content="203.0.113.10",
            proxied=False,
            ttl=1,
            comment="easy_x-managed",
        ),
    )
    code, out, err = _run(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        host=host,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 0, err
    assert json.loads(out)["deleted"] == ["cloudflare:dns:node.example.com"]


def test_uninstall_cleans_cloud_then_local_state(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    code, out, err = _run(
        ["uninstall", "--yes", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert code == 0, err
    payload = json.loads(out)
    assert "cloudflare:ruleset:rs-1" in payload["cloud_deleted"]
    assert payload["reverted_steps"]
    assert not host.paths.state_file.exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["uninstall"],
        ["purge-cloud", "--zone", "example.com"],
        ["cleanup-partial"],
    ],
)
def test_destructive_commands_refuse_without_confirmation(tmp_path: Path, argv: list[str]) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run([*argv, "--non-interactive"], host=host)
    assert code == 2
    assert out == ""
    assert "--yes" in err
    assert host.calls.entries == []


def test_apply_rejects_blocked_and_unblock_together_before_root_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["apply", "--blocked", "--unblock"], host=host, is_root=False)
    assert code == 2
    assert out == ""
    assert "--unblock" in capsys.readouterr().err


def test_uninstall_returns_6_when_cloud_cleanup_errors(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    code, out, _ = _run(["uninstall", "--yes", "--json"], host=host, env={})
    assert code == 6
    assert json.loads(out)["cloud_errors"]


def _run_capturing_prompts(
    argv: Sequence[str],
    *,
    host: _Host,
    tty: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[int, list[str]]:
    io = _FakeIO(tty=tty, env=env)
    out = StringIO()
    err = StringIO()
    code = main(
        list(argv),
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    return code, io.written


def test_apply_cloud_mode_two_never_prompts_for_aws_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    code, prompts = _run_capturing_prompts(
        ["apply-cloud", "--json"], host=host, tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert code == 0
    assert not any("AWS" in label for label in prompts)


def test_apply_cloud_mode_one_prompts_for_aws_and_converges(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode1_state())
    io = _FakeIO(
        tty=True,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": "test-access-key-id",
        },
        secrets=["aws-secret-value"],
    )
    out = StringIO()
    err = StringIO()
    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue()
    assert any("AWS Secret Access Key" in label for label in io.written)


def test_cleanup_partial_rollback_error_prints_the_cloud_inventory(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="local",
            completed_local_steps=("ufw_rules",),
            retained_cloud_inventory=("aws:cloudfront:E1",),
        )
    )
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 8
    assert "已建云端资源：aws:cloudfront:E1" in out
    assert "purge-cloud" in out
    assert "ufw" in err


def test_cleanup_partial_reports_retained_cloud_inventory(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="cloud",
            completed_local_steps=(),
            retained_cloud_inventory=("cloudflare:dns:origin.example.com", "aws:cloudfront:E1"),
        )
    )
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 0, err
    assert "aws:cloudfront:E1" in out
    assert "sudo easy_x purge-cloud" in out
    assert "uninstall" not in out


def test_probe_log_apply_restores_the_rule(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(["probe-log-apply", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out) == {"restored": True}
    assert "probe_log.ensure_rule" in host.calls.entries


def test_cleanup_partial_json_reports_a_structured_rollback_error(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="local",
            completed_local_steps=("ufw_rules",),
            retained_cloud_inventory=("aws:cloudfront:E1",),
        )
    )
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")

    code, out, err = _run(["cleanup-partial", "--yes", "--json"], host=host)

    assert code == 8
    payload = json.loads(out)
    assert payload["retained_cloud_inventory"] == ["aws:cloudfront:E1"]
    assert "ufw 不可用" in payload["error"]


def test_edit_sub_rejects_an_invalid_document_without_touching_state(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, _, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 0, err
    before = host.paths.state_file.read_bytes()
    config = tmp_path / "subscription.json"
    config.write_text(
        json.dumps({"allowedTokens": {"bob": "bob-token-12345"}, "nodes": [{"type": "vless"}]}),
        encoding="utf-8",
    )

    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)

    assert code in {2, 4}
    assert err
    assert host.paths.state_file.read_bytes() == before
