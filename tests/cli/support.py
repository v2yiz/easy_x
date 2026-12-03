"""CLI contracts: exit codes, privilege gating, secret masking and workflow dispatch."""



import json
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path

from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.mangle import TrafficCounters
from easy_x.adapters.probe_log import PROBE_LOG_PREFIX
from easy_x.cli.app import main
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    CF_MANAGED_COMMENT,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_PUBLIC_HTTPS,
    STATE_SCHEMA_VERSION,
)
from easy_x.domain.errors import CloudApiError, ConfigError, ValidationError
from easy_x.domain.gcore_ip_pool import TcpProbeSample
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
    GcoreCdnResource,
    GcoreEdgeCertStatus,
    GcoreOriginGroup,
    GcoreOriginIpList,
    GcoreWaitResult,
    ZoneSettingsSnapshot,
)
from easy_x.ports.probe import GlobalpingQuota, TcpProbeRequest
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_REPO_ROOT = Path(__file__).resolve().parents[2]

_TEMPLATES = _REPO_ROOT / "src" / "easy_x" / "templates"

_CF_TOKEN = "cf-token-abcdefghijklmnopqrst"

_GCORE_TOKEN = "gcore-token-2026-abcdef"

_GLOBALPING_TOKEN = "globalping-token-2026"

_GCORE_ACCOUNT_CNAME = "cl-test.gcdn.co"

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

"""CLI contracts: exit codes, privilege gating, secret masking and workflow dispatch."""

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

    def read_line(self, label: str, *, flush_pending: bool = True) -> str:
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

    def assert_all_lines_consumed(self) -> None:
        """Fail when a prompt was removed or reordered and answers went unused."""
        assert not self._lines, f"unused scripted answers: {self._lines}"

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
        self.sshd_ports: tuple[int, ...] = (22,)
        self.journalctl_returncode = 0
        self.journalctl_stdout = ""
        self.bootstrap_returncode = 0
        self.bootstrap_stdout = ""
        self.bootstrap_stderr = ""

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
        if args[0] == "bash":
            return CommandResult(
                self.bootstrap_returncode, self.bootstrap_stdout, self.bootstrap_stderr
            )
        if args[:2] == ("sshd", "-T"):
            return CommandResult(0, "".join(f"port {port}\n" for port in self.sshd_ports), "")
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
        self.allowed: set[int] = set()
        self.denied: set[int] = set()
        self.fail_delete: BaseException | None = None

    def save_preinstall_snapshot(self, snapshot_path: Path) -> None:
        self._calls.add("firewall.save_snapshot")

    def disable_ipv6(self) -> None:
        self._calls.add("firewall.disable_ipv6")

    def allow_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        self._calls.add(f"firewall.allow:{port}")
        self.allowed.add(port)

    def managed_allow_ports(self) -> set[int]:
        return set(self.allowed)

    def managed_deny_ports(self) -> set[int]:
        return set(self.denied)

    def deny_tcp_port(self, port: int) -> None:
        self._calls.add(f"firewall.deny:{port}")
        # 真实 ufw 会把该端口的放行规则就地换成拒绝。
        self.allowed.discard(port)
        self.denied.add(port)

    def open_ports(self) -> set[int]:
        """Every port that any rule still keeps open."""
        return set(self.allowed)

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
        if only_port is not None:
            self.allowed.discard(only_port)
        if self.fail_delete is not None:
            raise self.fail_delete

class _Skyline:
    """Skyline adapter double: records the applied mode instead of touching the host."""

    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.status = "active"

    def ensure_applied(
        self, *, arch: str, on_step: Callable[[str], None] | None = None
    ) -> str:
        self._calls.add(f"skyline:{arch}")
        return self.status


class _HostInit:
    def __init__(self, calls: _Calls, drop_in: Path, runner: "_Runner") -> None:
        self._calls = calls
        self.drop_in = drop_in
        self._runner = runner
        # Setting this makes the invariant check fail, the way drifted host state does.
        self.verify_error: str | None = None

    def ensure_swap(self, **options: object) -> bool:
        self._calls.add("host.swap")
        return False

    def install_apt_packages(
        self,
        packages: Sequence[str],
        *,
        choose_grub_pc: Callable[[], str | None] | None = None,
        on_step: Callable[[str], None] | None = None,
    ) -> tuple[str, ...]:
        self._calls.add("host.apt")
        return ()

    def configure_ipv4_and_bbr(self, *, enable_bbr: bool = True) -> None:
        self._calls.add(f"host.sysctl:{enable_bbr}")

    @property
    def sshd_dropin_path(self) -> Path:
        return self.drop_in

    def verify_initialized(self, marker: object, *, ssh_ports: Sequence[int]) -> None:
        self._calls.add("host.verify")
        if self.verify_error is not None:
            raise ConfigError(self.verify_error)

    def configure_timezone_and_time_sync(self) -> None:
        self._calls.add("host.time_sync")

    def configure_ssh_port(self, port: int) -> None:
        self._calls.add(f"host.ssh:{port}")
        self._runner.sshd_ports = (port,)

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
        self.zones: tuple[tuple[str, str], ...] = (("zone-1", "example.com"),)
        # 依次读出：模拟操作者在重试提示期间把 SSL 模式改回 strict。
        self.ssl_mode_sequence: list[str] = []

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        self._calls.add("cloudflare.verify")
        if self.fail_verify is not None:
            raise self.fail_verify
        return "zone-1"

    def list_active_zones(self, token: SecretStr) -> tuple[tuple[str, str], ...]:
        self._calls.add("cloudflare.list_zones")
        return self.zones

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot:
        self._calls.add("cloudflare.zone_settings")
        if self.ssl_mode_sequence:
            self.ssl_mode = self.ssl_mode_sequence.pop(0)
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
                comment="third-party-managed",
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

    def ensure_ns_delegation(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str,
        nameservers: Sequence[str],
        ttl: int = 1,
        comment: str = CF_MANAGED_COMMENT,
    ) -> tuple[DnsRecord, ...]:
        self._calls.add(f"cloudflare.ns_delegation:{name}")
        return tuple(
            DnsRecord(
                id=f"rec-{name}-{index}",
                record_type="NS",
                name=name,
                content=target,
                proxied=False,
                ttl=ttl,
                comment=comment,
            )
            for index, target in enumerate(nameservers)
        )

class _CloudFront:
    def __init__(self, calls: _Calls) -> None:
        self._calls = calls
        self.acm_certificates: tuple[AcmCertificateSummary, ...] = ()
        self.distributions: dict[str, CloudFrontDistribution] = {}
        self.credentials: list[tuple[str, str]] = []
        self.acm_arn = "arn:aws:acm:us-east-1:1:certificate/cert-1"

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        self._calls.add("cloudfront.acm")
        return (
            self.acm_arn,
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
        return tuple(self.distributions.values())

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

    def wait_distribution_deployed(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None:
        self._calls.add(f"cloudfront.wait_deployed:{distribution_id}")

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


class _Gcore:
    """GcoreGateway double: canned IDs, captured tokens and an optional never-ready wait."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.deleted: list[str] = []
        self.tokens: list[str] = []
        self.resources: dict[int, GcoreCdnResource] = {}
        self.origin_groups: dict[int, GcoreOriginGroup] = {}
        self.issued_certs: set[int] = set()
        self.account_cname = _GCORE_ACCOUNT_CNAME
        self.cert_id = 9001
        self.origin_ipv4_cidrs: tuple[str, ...] = ("203.0.113.0/24",)
        self.geofeed_csv = ""
        self.ready = True

    def verify_token_and_get_account_cname(self, token: SecretStr) -> str:
        self.calls.append("verify")
        self.tokens.append(token.reveal())
        return self.account_cname

    def ensure_origin_group(
        self, token: SecretStr, *, name: str, origin_domain: str, origin_port: int = 443
    ) -> GcoreOriginGroup:
        self.calls.append(f"origin_group:{name}")
        for group in self.origin_groups.values():
            if group.name == name:
                return group
        group = GcoreOriginGroup(
            group_id=101, name=name, origin_domain=origin_domain, origin_port=origin_port
        )
        self.origin_groups[group.group_id] = group
        return group

    def list_origin_groups(self, token: SecretStr) -> tuple[GcoreOriginGroup, ...]:
        return tuple(self.origin_groups.values())

    def delete_origin_group(self, token: SecretStr, group_id: int) -> None:
        if group_id not in self.origin_groups:
            raise CloudApiError(f"gcore DELETE /cdn/origin_groups/{group_id} returned http 404")
        del self.origin_groups[group_id]
        self.deleted.append(f"gcore:origin_group:{group_id}")

    def ensure_cdn_resource(
        self,
        token: SecretStr,
        *,
        user_cname: str,
        origin_group_id: int,
        origin_domain: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> GcoreCdnResource:
        self.calls.append(f"cdn_resource:{user_cname}")
        for resource in self.resources.values():
            if resource.user_cname == user_cname:
                return resource
        resource = GcoreCdnResource(
            resource_id=4242,
            user_cname=user_cname,
            account_cname=self.account_cname,
            origin_group_id=origin_group_id,
            status="processed",
            ssl_enabled=True,
            ssl_data=None,
            origin_header_present=True,
        )
        self.resources[resource.resource_id] = resource
        return resource

    def get_cdn_resource(
        self, token: SecretStr, resource_id: int
    ) -> GcoreCdnResource | None:
        return self.resources.get(resource_id)

    def list_cdn_resources(self, token: SecretStr) -> tuple[GcoreCdnResource, ...]:
        return tuple(self.resources.values())

    def delete_cdn_resource(self, token: SecretStr, resource_id: int) -> None:
        if resource_id not in self.resources:
            raise CloudApiError(f"gcore DELETE /cdn/resources/{resource_id} returned http 404")
        del self.resources[resource_id]
        self.deleted.append(f"gcore:cdn_resource:{resource_id}")

    def issue_edge_le_certificate(
        self, token: SecretStr, resource_id: int, *, user_cname: str
    ) -> GcoreEdgeCertStatus:
        self.issued_certs.add(self.cert_id)
        resource = self.resources.get(resource_id)
        if resource is not None:
            self.resources[resource_id] = replace(resource, ssl_data=self.cert_id)
        return GcoreEdgeCertStatus(
            cert_id=self.cert_id, status="PENDING", use_dns01_le_challenge=True
        )

    def get_edge_cert_status(
        self, token: SecretStr, resource_id: int, *, cert_id: int | None = None
    ) -> GcoreEdgeCertStatus:
        return GcoreEdgeCertStatus(
            cert_id=cert_id if cert_id is not None else self.cert_id,
            status="ACTIVE" if self.ready else "PENDING",
            use_dns01_le_challenge=True,
        )

    def retry_edge_le_certificate(
        self, token: SecretStr, resource_id: int, *, cert_id: int, user_cname: str
    ) -> GcoreEdgeCertStatus:
        self.issued_certs.add(cert_id)
        return GcoreEdgeCertStatus(
            cert_id=cert_id, status="PENDING", use_dns01_le_challenge=True
        )

    def delete_edge_certificate(self, token: SecretStr, cert_id: int) -> None:
        if cert_id not in self.issued_certs:
            raise CloudApiError(f"gcore DELETE /cdn/sslData/{cert_id} returned http 404")
        self.issued_certs.discard(cert_id)
        self.deleted.append(f"gcore:edge_cert:{cert_id}")

    def wait_edge_ready(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        user_cname: str,
        cert_id: int,
        max_attempts: int = 90,
        interval_seconds: float = 10.0,
        on_progress: Callable[[int, int, float, str], None] | None = None,
    ) -> GcoreWaitResult:
        status = "active" if self.ready else "processed"
        if on_progress is not None:
            on_progress(1, 1, 0.0, status)
        return GcoreWaitResult(
            ready=self.ready,
            elapsed_seconds=0.0,
            attempts=1,
            resource_status=status,
            cert_status="ACTIVE" if self.ready else "PENDING",
            cert_id=cert_id,
            warning=None if self.ready else "not ready",
        )

    def purge_resource_cache(
        self, token: SecretStr, resource_id: int, *, paths: Sequence[str] = ()
    ) -> None:
        self.calls.append(f"purge:{resource_id}")

    def fetch_origin_ip_list(self) -> GcoreOriginIpList:
        return GcoreOriginIpList(
            ipv4_cidrs=self.origin_ipv4_cidrs,
            ipv6_cidrs=(),
            fetched_at_utc="2026-05-01T12:00:00Z",
        )

    def fetch_public_edge_ips(self) -> tuple[str, ...]:
        return ()

    def fetch_geofeed_csv(self) -> str:
        return self.geofeed_csv


class _Globalping:
    """GlobalpingGateway double spending credits and returning one sample per carrier."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.tokens: list[str] = []
        self.remaining: int | None = 500

    def measure_tcp(
        self,
        request: TcpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        self.calls.append((request.target_ip, tuple(request.carrier_asns)))
        self.tokens.append(token.reveal())
        cost = len(request.carrier_asns) * request.probe_limit_per_carrier
        if self.remaining is not None:
            self.remaining = max(0, self.remaining - cost)
        octet = int(request.target_ip.rsplit(".", 1)[-1])
        samples = tuple(
            TcpProbeSample(
                target_ip=request.target_ip,
                carrier_asn=asn,
                probe_city="",
                probe_country="CN",
                rtts_ms=(float(octet), float(octet) + 2.0),
                loss_ratio=0.0,
            )
            for asn in request.carrier_asns
        )
        return samples, GlobalpingQuota(
            remaining=self.remaining, limit=500, reset_seconds=None
        )


class _OriginIpSet:
    """OriginIpSetGateway double recording what would have been loaded."""

    def __init__(self) -> None:
        self.applied: list[tuple[str, str, tuple[str, ...]]] = []
        self.removed: list[str] = []
        self.snapshots: list[Path] = []
        self.fail = False

    def apply_origin_cidrs(
        self, table_name: str, set_name: str, cidrs: Sequence[str], *, port: int = 443
    ) -> None:
        if self.fail:
            raise ValidationError("injected nft failure")
        self.applied.append((table_name, set_name, tuple(cidrs)))

    def apply_snapshot_file(self, snapshot_path: Path) -> None:
        self.snapshots.append(snapshot_path)

    def remove_table(self, table_name: str) -> None:
        self.removed.append(table_name)

    def read_set_count(self, table_name: str, set_name: str) -> int | None:
        return len(self.applied[-1][2]) if self.applied else None


class _Http:
    """HttpClient double serving the local acceptance probes the workflows issue."""

    def __init__(self, camouflage_dir: Path) -> None:
        self._index = camouflage_dir / "index.html"
        self.public_probe_status = 403
        # 未部署订阅时 /subscribe 与未知路径一样 404，验收探针会据此断言端点已关闭。
        self.subscribe_closed = False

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
            if self.subscribe_closed:
                return HttpResponse(status=404, headers={}, body=b"")
            status = 403 if resolve_ip is not None else self.public_probe_status
            return HttpResponse(
                status=status, headers={"X-Robots-Tag": "noindex"}, body=b""
            )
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
        self.skyline = _Skyline(self.calls)
        self.host_init = _HostInit(
            self.calls,
            root / 'etc' / 'ssh' / 'sshd_config.d' / '99-easy_x-port.conf',
            self.runner,
        )
        self.cores = _Cores(self.calls)
        self.mangle = _Mangle(self.calls)
        self.probe_log = _ProbeLog(self.calls)
        self.cloudflare = _Cloudflare(self.calls)
        self.cloudfront = _CloudFront(self.calls)
        self.gcore = _Gcore()
        self.globalping = _Globalping()
        self.origin_ip_set = _OriginIpSet()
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
            gcore=self.gcore,
            globalping=self.globalping,
            origin_ip_set=self.origin_ip_set,
            host_root=root,
        )
        self.container = replace(
            base,
            systemd=self.systemd,  # type: ignore[arg-type]
            firewall=self.firewall,  # type: ignore[arg-type]
            host_init=self.host_init,  # type: ignore[arg-type]
            skyline=self.skyline,  # type: ignore[arg-type]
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

def _mode4_state() -> State:
    """Installed ``reality-gcore`` state: subscription domain doubles as the node domain."""
    return State(
        schema_version=STATE_SCHEMA_VERSION,
        protocol=ProtocolId.REALITY_GCORE,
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
        subscription_domain="node.example.com",
        cf_origin_domain="origin.example.com",
        origin_header_secret=SecretStr(_ORIGIN_SECRET),
        gcore_origin_group_id=101,
        gcore_cdn_resource_id=4242,
        gcore_cdn_cname=_GCORE_ACCOUNT_CNAME,
        gcore_edge_cert_id=9001,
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

def _init_host(host: _Host, *, mode: str = "bbr", ssh_port: int | None = None) -> None:
    """Run the interactive `init` flow with scripted answers."""
    answers = [{"skyline": "1", "bbr": "2", "default": "3"}[mode]]
    answers += ["3", str(ssh_port)] if ssh_port is not None else ["2"]
    out = StringIO()
    err = StringIO()
    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=True, lines=answers),
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue() or out.getvalue()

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

def _checkpoint(host: _Host) -> tuple[bool, bool]:
    document = json.loads(host.paths.traffic_state_file.read_text(encoding="utf-8"))
    return bool(document["blocked"]), bool(document["enforced"])

def _xray_tags(host: _Host) -> list[str]:
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    return [str(inbound["tag"]) for inbound in config["inbounds"]]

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
