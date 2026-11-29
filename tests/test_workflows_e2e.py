"""End-to-end workflow tests with fake ports, a fake host root and isolated tmp paths."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_DIRECT,
    CF_MANAGED_COMMENT,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    ORIGIN_KEY_HEADER,
    PORT_LOCAL_CDN_BACKEND,
)
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    ExternalCommandError,
    RollbackError,
    StateError,
    UserInputError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.models import (
    InstallIdentity,
    InstallProgress,
    SecretStr,
    State,
    SubscriptionConfig,
)
from easy_x.domain.topology import ProtocolId, get_topology, required_listen_ports
from easy_x.paths import PathLayout
from easy_x.ports.cloud import (
    AcmCertificateSummary,
    CertbotCertInfo,
    CloudFrontDistribution,
    DnsRecord,
    ZoneSettingsSnapshot,
)
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows import (
    cloud_purge,
    host_init,
    install,
    lifecycle,
    traffic_guard,
    uninstall,
    verification,
)
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.journal import APPLICATION_STEP_ORDER
from easy_x.workflows.state_store import StateStore

_TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "easy_x" / "templates"
_CF_TOKEN = "cf-token-abcdefghijklmnopqrst"
_OWNER_TOKEN = "owner-token-1234"
_ALICE_TOKEN = "alice-token-1234"
_BOB_TOKEN = "bob-token-12345"
_AWS_KEY = "AKIAVAPNELVJJ9335XY"
_AWS_SECRET = "aws-secret-value-do-not-persist"
_RESUME_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_CAMOUFLAGE_BYTES = b"<html>custom camouflage</html>\n"
_REALITY_STDOUT = f"PrivateKey: {'A' * 43}\nPassword: {'B' * 43}\nHash32: {'c' * 8}\n"
_FINGERPRINT = "ab" * 32
_GIB = 1024**3
_SSHD_DEFAULT_PORT = 22


class _Store:
    """AtomicFileStore that virtualises kernel pseudo files and records chmod calls."""

    def __init__(self) -> None:
        self._real = AtomicFileStore()
        self.virtual: dict[Path, str] = {
            Path("/proc/meminfo"): "MemTotal:       524288 kB\n",
            Path("/proc/swaps"): "Filename Type Size Used Priority\n",
        }
        self.chmod_calls: list[tuple[Path, int]] = []
        self.failed_writes: set[Path] = set()

    def read_bytes(self, path: Path) -> bytes:
        return self._real.read_bytes(path)

    def read_text(self, path: Path) -> str:
        if path in self.virtual:
            return self.virtual[path]
        return self._real.read_text(path)

    def write_atomic(self, path: Path, data: bytes, *, mode: int = 0o600) -> None:
        if path in self.failed_writes:
            raise OSError(f"injected write failure: {path}")
        self._real.write_atomic(path, data, mode=mode)

    def exists(self, path: Path) -> bool:
        return path in self.virtual or self._real.exists(path)

    def remove(self, path: Path) -> None:
        self.virtual.pop(path, None)
        self._real.remove(path)

    def remove_tree(self, path: Path) -> None:
        self._real.remove_tree(path)

    def chmod(self, path: Path, mode: int) -> None:
        self.chmod_calls.append((path, mode))


class _Runner:
    """CommandRunner double that answers the host commands the workflows issue."""

    def __init__(
        self,
        unit_dir: Path,
        xray_config: Path,
        sshd_dropin: Path,
        *,
        store: _Store,
        sysctl_file: Path,
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.active: set[str] = set()
        self.enabled: set[str] = set()
        self.fail_matches: list[str] = []
        self.listen_ports: set[int] = set()
        self.uplink_bytes = 1000
        self.downlink_bytes = 1000
        self.ufw_active = False
        self.ufw_rules: list[int] = []
        # What ``sysctl -n`` reports, kept apart from the drop-in file on disk so a value
        # that never reached the running kernel shows up as drift instead of a copy.
        self.sysctl_runtime: dict[str, str] = {
            "net.ipv6.conf.all.disable_ipv6": "0",
            "net.ipv6.conf.default.disable_ipv6": "0",
            "net.ipv6.conf.lo.disable_ipv6": "0",
            "net.core.default_qdisc": "fq_codel",
            "net.ipv4.tcp_congestion_control": "cubic",
        }
        # Debian and Ubuntu images ship the implicit ``Port 22``; ``sshd -T`` reports it.
        self.sshd_base_ports: tuple[int, ...] = (_SSHD_DEFAULT_PORT,)
        self._store = store
        self._sysctl_file = sysctl_file
        self._unit_dir = unit_dir
        self._xray_config = xray_config
        self._sshd_dropin = sshd_dropin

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
        self.calls.append(args)
        key = " ".join(args)
        if any(match in key for match in self.fail_matches):
            return CommandResult(1, "", "injected failure")
        if args[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(0 if args[3] in self.active else 3, "", "")
        if args[:4] == ("systemctl", "show", "-p", "LoadState"):
            installed = (self._unit_dir / args[-1]).exists()
            return CommandResult(0, "loaded\n" if installed else "not-found\n", "")
        if args[:3] == ("systemctl", "is-enabled", "--quiet"):
            return CommandResult(0 if args[3] in self.enabled else 1, "", "")
        if args[:2] == ("systemctl", "enable"):
            self.enabled.add(args[-1])
            if "--now" in args:
                self.active.add(args[-1])
                self._sync_proxy_ports(args[-1])
            return CommandResult(0, "", "")
        if args[:2] == ("systemctl", "start"):
            self.active.add(args[2])
            self._sync_proxy_ports(args[2])
            return CommandResult(0, "", "")
        if args[:2] == ("systemctl", "reload-or-restart"):
            self.active.add(args[2])
            self._sync_proxy_ports(args[2])
            return CommandResult(0, "", "")
        if args[:3] == ("iptables", "-t", "mangle") and "easy_x-cdn" in args:
            if "-L" in args:
                return CommandResult(0, self._mangle_listing(), "")
            return CommandResult(0, "", "")
        if args[0] == "iptables":
            return CommandResult(0, "", "")
        if args[:2] == ("ss", "-ltnH"):
            listing = "".join(
                f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:*\n" for port in sorted(self.listen_ports)
            )
            return CommandResult(0, listing, "")
        if args[:2] == ("sshd", "-T"):
            ports = [*self._dropin_ports(), *self.sshd_base_ports]
            return CommandResult(0, "".join(f"port {port}\n" for port in dict.fromkeys(ports)), "")
        if args[:3] == ("ufw", "status", "verbose"):
            state = "active" if self.ufw_active else "inactive"
            return CommandResult(0, f"Status: {state}\n", "")
        if args[:3] == ("ufw", "status", "numbered"):
            listing = "".join(
                f"[{index}] {port}/tcp ALLOW IN Anywhere  # easy_x-managed\n"
                for index, port in enumerate(self.ufw_rules, start=1)
            )
            return CommandResult(0, listing, "")
        if args[:3] == ("ufw", "--force", "enable"):
            self.ufw_active = True
            return CommandResult(0, "", "")
        if args[0] == "ufw" and args[1:2] == ("allow",):
            port = int(args[2].split("/")[0])
            if port not in self.ufw_rules:
                self.ufw_rules.append(port)
            return CommandResult(0, "", "")
        if args[:3] == ("ufw", "--force", "delete"):
            self.ufw_rules.pop(int(args[3]) - 1)
            return CommandResult(0, "", "")
        if args[0] == "ufw":
            return CommandResult(0, "", "")
        if args[0] == "swapon":
            swaps = self._store.virtual[Path("/proc/swaps")]
            self._store.virtual[Path("/proc/swaps")] = f"{swaps}/swapfile file 1572864 0 -2\n"
            return CommandResult(0, "", "")
        if args[:2] == ("sysctl", "--system"):
            if self._sysctl_file.exists():
                text = self._sysctl_file.read_text(encoding="utf-8")
                for line in text.splitlines():
                    name, _, value = line.partition("=")
                    if name.strip() and not name.lstrip().startswith(("#", ";")):
                        self.sysctl_runtime[name.strip()] = value.strip()
            return CommandResult(0, "", "")
        if args[:2] == ("sysctl", "-w"):
            name, _, value = args[2].partition("=")
            self.sysctl_runtime[name.strip()] = value.strip()
            return CommandResult(0, "", "")
        if args[:2] == ("sysctl", "-n"):
            return CommandResult(0, f"{self.sysctl_runtime.get(args[2], '')}\n", "")
        binary = Path(args[0]).name
        if binary == "xray" and args[1:] == ("x25519",):
            return CommandResult(0, _REALITY_STDOUT, "")
        return CommandResult(0, "", "")

    def count(self, *prefix: str) -> int:
        return sum(1 for call in self.calls if call[: len(prefix)] == prefix)

    def _dropin_ports(self) -> list[int]:
        """The ports the easy_x drop-in asks sshd to listen on, in file order."""
        if not self._sshd_dropin.exists():
            return []
        ports: list[int] = []
        for line in self._sshd_dropin.read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0].lower() == "port" and fields[1].isdigit():
                ports.append(int(fields[1]))
        return ports

    def effective_ssh_port(self) -> int:
        """The port the easy_x drop-in reports, falling back to the image default."""
        ports = self._dropin_ports()
        return ports[0] if ports else _SSHD_DEFAULT_PORT

    def _sync_proxy_ports(self, unit: str) -> None:
        """Mirror a successful xray activation onto the loopback CDN listener."""
        if unit != "easy_x-xray.service" or not self._xray_config.exists():
            return
        config = json.loads(self._xray_config.read_text(encoding="utf-8"))
        tags = [inbound.get("tag") for inbound in config.get("inbounds", [])]
        if "vless-cdn-in" in tags:
            self.listen_ports.add(PORT_LOCAL_CDN_BACKEND)
        else:
            self.listen_ports.discard(PORT_LOCAL_CDN_BACKEND)

    def _mangle_listing(self) -> str:
        return (
            "Chain easy_x-cdn (1 references)\n"
            "    pkts      bytes target     prot opt in     out     source    destination\n"
            f"       1 {self.uplink_bytes}    tcp  --  any    any     anywhere  anywhere  "
            f"tcp dpt:{PORT_LOCAL_CDN_BACKEND}\n"
            f"       2 {self.downlink_bytes}    tcp  --  any    any     anywhere  anywhere  "
            f"tcp spt:{PORT_LOCAL_CDN_BACKEND}\n"
        )


class _Http:
    """HttpClient double that answers the acceptance probes from the local files."""

    def __init__(self, store: _Store, root: Path) -> None:
        self.calls: list[tuple[str, Mapping[str, str] | None]] = []
        self._store = store
        self._root = root
        self.override: Mapping[str, int] | None = None
        self.camouflage_body: bytes | None = None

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
        self.calls.append((url, headers))
        override = self.override or {}
        for fragment, status in override.items():
            if fragment in url:
                return HttpResponse(status=status, headers={}, body=b"")
        if "token=invalid" in url:
            return HttpResponse(status=403, headers={"X-Robots-Tag": "noindex"}, body=b"denied")
        if "/__easy_x_404_check__" in url:
            return HttpResponse(status=404, headers={}, body=b"missing")
        return HttpResponse(status=200, headers={}, body=self._camouflage())

    def _camouflage(self) -> bytes:
        if self.camouflage_body is not None:
            return self.camouflage_body
        index = self._root / "var" / "www" / "easy_x" / "camouflage" / "index.html"
        return self._store.read_bytes(index) if self._store.exists(index) else b""

    def sub_probe_headers(self) -> list[Mapping[str, str] | None]:
        return [headers for url, headers in self.calls if "token=invalid" in url]


class _Cloudflare:
    """CloudflareGateway double with recorded ownership-aware deletions."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.records: dict[str, DnsRecord] = {}
        self.deleted: list[str] = []
        self.failures: set[str] = set()
        self.ssl_mode = "strict"

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        self.calls.append(f"verify:{zone_name}")
        return "zone-1"

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot:
        self.calls.append("settings")
        return ZoneSettingsSnapshot(ssl_mode=self.ssl_mode)

    def list_dns_records(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str | None = None,
        record_type: str | None = None,
    ) -> tuple[DnsRecord, ...]:
        self.calls.append("list_dns")
        return tuple(self.records.values())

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
        comment: str = "easy_x-managed",
    ) -> DnsRecord:
        self.calls.append(f"upsert:{name}")
        record = DnsRecord(
            id=f"rec-{len(self.records)}",
            record_type=record_type,
            name=name,
            content=content,
            proxied=proxied,
            ttl=ttl,
            comment=comment,
        )
        self.records[name] = record
        return record

    def delete_dns_record(self, token: SecretStr, zone_id: str, record_id: str) -> None:
        self.calls.append(f"delete:{record_id}")
        for name, record in list(self.records.items()):
            if record.id == record_id:
                del self.records[name]
                self.deleted.append(name)

    def delete_owned_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record: DnsRecord,
        expected_comment_prefix: str = "easy_x",
    ) -> bool:
        if "delete_owned" in self.failures:
            raise CloudApiError("injected dns failure")
        if not record.comment.startswith(expected_comment_prefix):
            return False
        self.delete_dns_record(token, zone_id, record.id)
        return True

    def delete_ruleset_rule(
        self, token: SecretStr, zone_id: str, phase: str, ruleset_id: str, rule_id: str
    ) -> None:
        self.calls.append(f"delete_rule:{ruleset_id}")

    def delete_own_transform_rules(
        self, token: SecretStr, zone_id: str, scope: Sequence[str]
    ) -> tuple[str, ...]:
        self.calls.append("delete_transform_rules")
        if "transform_rules" in self.failures:
            raise CloudApiError(
                "cloudflare GET /zones/zone-1/rulesets returned http 403: 10000: "
                "Authentication error"
            )
        return ()

    def ensure_transform_rule_header(
        self, token: SecretStr, zone_id: str, hostname: str, header_secret: SecretStr
    ) -> tuple[str, str]:
        self.calls.append(f"transform_rule:{hostname}")
        return ("ruleset-transform", "rule-transform")


class _CloudFront:
    """AwsCloudFrontGateway double with one canned distribution per alias."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.distributions: dict[str, CloudFrontDistribution] = {}
        self.deleted: list[str] = []
        self.failures: set[str] = set()

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        self.calls.append(f"acm:{domain_name}")
        validation = ((f"_validate.{domain_name}", "_x.acm-validations.aws."),)
        return f"arn:acm:{domain_name}", validation

    def wait_acm_issued(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        cert_arn: str,
        *,
        timeout_seconds: float = 300.0,
    ) -> None:
        self.calls.append(f"wait:{cert_arn}")

    def delete_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> None:
        if "acm" in self.failures:
            raise CloudApiError("injected acm failure")
        self.calls.append(f"delete_acm:{cert_arn}")
        self.deleted.append(cert_arn)

    def list_distributions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[CloudFrontDistribution, ...]:
        self.calls.append("list_distributions")
        return tuple(self.distributions.values())

    def list_acm_certificates(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[AcmCertificateSummary, ...]:
        self.calls.append("list_acm_certificates")
        certificates: list[AcmCertificateSummary] = []
        for distribution in self.distributions.values():
            arn = distribution.acm_certificate_arn
            if not arn or any(entry.arn == arn for entry in certificates):
                continue
            certificates.append(
                AcmCertificateSummary(
                    arn=arn,
                    domain_name=distribution.aliases[0] if distribution.aliases else "",
                    in_use_by=(distribution.distribution_id,),
                    tags={"easy_x-managed": "true"},
                )
            )
        return tuple(certificates)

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
        self.calls.append(f"distribution:{alias}")
        distribution = CloudFrontDistribution(
            distribution_id=f"E{alias.upper()[:8]}",
            domain_name=f"d{alias}.cloudfront.net",
            status="Deployed",
            enabled=True,
            aliases=(alias,),
            origin_domain=origin_domain,
            acm_certificate_arn=acm_certificate_arn,
            comment="easy_x-managed",
        )
        self.distributions[distribution.distribution_id] = distribution
        return distribution

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None:
        if "distribution" in self.failures:
            raise CloudApiError("injected distribution failure")
        self.calls.append(f"delete_distribution:{distribution_id}")
        self.distributions.pop(distribution_id, None)
        self.deleted.append(distribution_id)


class _Certbot:
    """CertbotGateway double backed by an in-memory lineage registry."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.lineages: dict[str, CertbotCertInfo] = {}
        self.deleted: list[str] = []
        self.fingerprint = _FINGERPRINT

    def issue_or_renew_dns_cf(
        self,
        lineage: str,
        domains: Sequence[str],
        *,
        cf_token: SecretStr,
        staging: bool = False,
    ) -> CertbotCertInfo:
        self.calls.append(f"issue:{lineage}")
        info = CertbotCertInfo(
            lineage=lineage,
            cert_path=Path(f"/certs/{lineage}/cert.pem"),
            privkey_path=Path(f"/certs/{lineage}/privkey.pem"),
            fullchain_path=Path(f"/certs/{lineage}/fullchain.pem"),
            domains=tuple(domains),
            not_after_utc=datetime(2030, 1, 1, tzinfo=timezone.utc),
            sha256_fingerprint=self.fingerprint,
        )
        self.lineages[lineage] = info
        return info

    def delete_lineage(self, lineage: str) -> None:
        if lineage not in self.lineages:
            raise CloudApiError(f"lineage {lineage} is missing")
        self.calls.append(f"delete:{lineage}")
        del self.lineages[lineage]
        self.deleted.append(lineage)

    def read_cert_info(self, lineage: str) -> CertbotCertInfo | None:
        self.calls.append(f"read:{lineage}")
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
        self.calls.append(f"fingerprint:{host}:{port}")
        if expected_sha256 != self.fingerprint:
            raise CloudApiError("injected fingerprint mismatch")
        return expected_sha256


class _Cores:
    """CoreInstaller double that writes fake binaries instead of downloading releases."""

    def __init__(self, etc_dir: Path) -> None:
        self.calls: list[str] = []
        self.fail_on: set[str] = set()
        self._etc = etc_dir
        self._store = AtomicFileStore()

    def install_caddy(self, *, arch: str) -> CoreInstallResult:
        return self._install("caddy", arch)

    def install_xray(self, *, arch: str) -> CoreInstallResult:
        return self._install("xray", arch)

    def _install(self, core: CoreName, arch: str) -> CoreInstallResult:
        self.calls.append(core)
        if core in self.fail_on:
            raise ExternalCommandError(f"injected {core} install failure")
        binary = self._etc / core / core
        self._store.write_atomic(binary, b"binary", mode=0o755)
        resolved_arch: ArchName = "arm64" if arch == "arm64" else "amd64"
        return CoreInstallResult(core, "1.14.4", binary, resolved_arch)


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)

    def now_utc(self) -> datetime:
        return self.now

    def monotonic(self) -> float:
        return 0.0

    def sleep(self, seconds: float) -> None:
        return None


class _Host:
    """Everything one isolated end-to-end run needs."""

    def __init__(self, root: Path) -> None:
        self.paths = PathLayout.for_root(root)
        self.root = root
        self.store = _Store()
        self.runner = _Runner(
            self.paths.systemd_dir,
            self.paths.xray_config,
            root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf",
            store=self.store,
            sysctl_file=root / "etc" / "sysctl.d" / "99-easy_x.conf",
        )
        self.http = _Http(self.store, root)
        self.cloudflare = _Cloudflare()
        self.cloudfront = _CloudFront()
        self.certbot = _Certbot()
        self.clock = _Clock()
        self.cores = _Cores(self.paths.etc_dir)
        base = ServiceContainer.from_ports(
            paths=self.paths,
            templates_dir=_TEMPLATES,
            fs=self.store,
            runner=self.runner,
            http=self.http,
            lock=FlockLockProvider(),
            clock=self.clock,
            cloudflare=self.cloudflare,
            cloudfront=self.cloudfront,
            certbot=self.certbot,
            host_root=root,
        )
        self.container: ServiceContainer = replace(
            base,
            core_installer=self.cores,  # type: ignore[arg-type]
        )
        self.state_store = StateStore(self.store, self.paths)


def _subscription() -> SubscriptionConfig:
    return SubscriptionConfig(allowed_tokens={"alice": SecretStr(_ALICE_TOKEN)}, nodes=())


def _external_node_document() -> dict[str, object]:
    """An edit-sub document that adds one aggregated node and rotates the token."""
    return {
        "allowedTokens": {"bob": _BOB_TOKEN},
        "nodes": [
            {
                "type": "vless",
                "name": "external-node",
                "host": "extra.example.com",
                "port": 443,
                "security": "reality",
                "network": "tcp",
                "uuid": _RESUME_UUID,
                "sni": "www.example.org",
                "pbk": "B" * 43,
                "sid": "ab12cd34",
            }
        ],
    }


def _request(protocol: ProtocolId, **overrides: object) -> install.InstallRequest:
    payload: dict[str, object] = {
        "protocol": protocol,
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cf_node_domain": "node.example.com",
        "cf_node_prefix": "edge",
        "cf_token": SecretStr(_CF_TOKEN),
        "sub_download_name": "main",
        "owner_token": SecretStr(_OWNER_TOKEN),
        "subscription_config": _subscription(),
    }
    payload["direct_domain"] = "direct.example.com"
    payload["direct_node_name"] = "direct-node"
    if protocol is ProtocolId.REALITY_CLOUDFRONT:
        payload["subscription_domain"] = "sub.example.com"
        payload["cf_origin_domain"] = "origin.example.com"
        payload["aws_access_key_id"] = _AWS_KEY
        payload["aws_secret_access_key"] = SecretStr(_AWS_SECRET)
    payload.update(overrides)
    return install.InstallRequest(**payload)  # type: ignore[arg-type]


def _init(host: _Host, *, tcp_acceleration: str = "bbr", ssh_port: int | None = None) -> None:
    host_init.run_init(
        host.container,
        tcp_acceleration=tcp_acceleration,  # type: ignore[arg-type]
        ssh_port=ssh_port,
    )


def _install(host: _Host, protocol: ProtocolId, **overrides: object) -> install.InstallResult:
    init_overrides = {
        key: overrides.pop(key) for key in ("tcp_acceleration", "ssh_port") if key in overrides
    }
    if not host.paths.host_init_marker_file.exists():
        _init(host, **init_overrides)  # type: ignore[arg-type]
    host.runner.listen_ports = set(required_listen_ports(protocol))
    return install.run_install(host.container, _request(protocol, **overrides))


def _subscription_products(host: _Host) -> list[str]:
    directory = host.paths.subscription_dir
    if not directory.exists():
        return []
    return sorted(path.name for path in directory.iterdir() if path.is_file())


def _caddy_is_blocked(host: _Host) -> bool:
    """Whether the published Caddyfile carries the 503 CDN-blocking route."""
    return "respond 503" in host.paths.caddy_config.read_text(encoding="utf-8")


def _xray_tags(host: _Host) -> list[str]:
    config = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    return [str(inbound["tag"]) for inbound in config["inbounds"]]


def _progress(protocol: ProtocolId, steps: tuple[str, ...]) -> InstallProgress:
    return InstallProgress(
        schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
        protocol=protocol,
        stage="local",
        completed_local_steps=steps,
        retained_cloud_inventory=(),
    )


@pytest.mark.parametrize("protocol", list(ProtocolId))
def test_install_every_topology_end_to_end(tmp_path: Path, protocol: ProtocolId) -> None:
    host = _Host(tmp_path)
    result = _install(host, protocol)

    assert result.state.protocol is protocol
    assert result.state.tcp_acceleration == "bbr"
    persisted = json.loads(host.paths.state_file.read_text(encoding="utf-8"))
    assert persisted["protocol"] == protocol.value
    assert State.from_json_dict(persisted).protocol is protocol
    assert host.paths.state_file.stat().st_mode & 0o777 == 0o600

    assert host.paths.caddy_config.exists()
    assert host.container.proxy_config_path(result.state).exists()
    expected_products = 6
    assert len(_subscription_products(host)) == expected_products
    assert (host.paths.systemd_dir / "easy_x-caddy.service").exists()
    assert (host.paths.systemd_dir / host.container.proxy_unit(result.state)).exists()
    if protocol is ProtocolId.REALITY_CLOUDFRONT:
        # 首次触发靠 OnBootSec；只有 OnUnitActiveSec 时该 timer 永不同期（service 从未激活）。
        guard_timer = (host.paths.systemd_dir / "easy_x-cdn-traffic-guard.timer").read_text(
            encoding="utf-8"
        )
        assert "OnBootSec=15s" in guard_timer
        assert "OnUnitActiveSec=15s" in guard_timer
        assert "AccuracySec=1s" in guard_timer

    apt_install = [call for call in host.runner.calls if call[:2] == ("apt-get", "install")]
    assert len(apt_install) == 2
    baseline, application = apt_install
    assert {"curl", "openssl", "ufw", "iptables", "iproute2", "fail2ban"} <= set(baseline)
    assert "certbot" in application
    assert "openvpn" not in application
    assert ("awscli" in application) is (protocol is ProtocolId.REALITY_CLOUDFRONT)
    assert host.paths.host_init_marker_file.exists()

    fstab = (host.paths.etc_dir.parent / "fstab").read_text(encoding="utf-8")
    assert "/swapfile none swap sw 0 0" in fstab
    assert host.store.chmod_calls
    assert not host.paths.install_progress_file.exists()
    assert not host.paths.install_identity_file.exists()
    assert host.paths.ufw_snapshot_file.exists()

    written = b"".join(path.read_bytes() for path in host.root.rglob("*") if path.is_file())
    assert _AWS_SECRET.encode() not in written

    assert get_topology(protocol).edge_guard == "origin_secret"
    probes = host.http.sub_probe_headers()
    assert probes
    for headers in probes:
        assert headers is not None and ORIGIN_KEY_HEADER in headers


def test_install_derives_edge_rules_per_topology(tmp_path: Path) -> None:
    host = _Host(tmp_path / "origin-rule")
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert host.cloudflare.calls.count("settings") == 1
    assert "transform_rule:node.example.com" in host.cloudflare.calls
    state = host.state_store.load_state()
    assert state.cloudflare_transform_ruleset_id == "ruleset-transform"
    assert state.cloudflare_transform_rule_id == "rule-transform"
    assert state.origin_header_secret is not None


def test_install_rejects_unsafe_cloudflare_preflight(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudflare.ssl_mode = "full"
    with pytest.raises(ConfigError):
        _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert not host.paths.state_file.exists()


def test_install_rolls_back_local_steps_without_touching_the_cloud(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cores.fail_on.add("xray")
    with pytest.raises(ExternalCommandError):
        _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert not host.paths.state_file.exists()
    assert not host.paths.install_progress_file.exists()
    assert not host.paths.install_identity_file.exists()
    assert host.certbot.deleted == [CERTBOT_LINEAGE_DIRECT]
    assert host.cloudflare.deleted == []
    assert host.cloudfront.deleted == []
    assert not host.paths.caddy_bin.exists()
    assert host.runner.count("sysctl", "--system") >= 1


def test_cleanup_partial_refuses_installed_nodes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ("ufw_snapshot",)))
    with pytest.raises(StateError):
        uninstall.run_cleanup_partial(host.container)


def test_cleanup_partial_reverts_only_the_interrupted_steps(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.camouflage_dir.mkdir(parents=True)
    (host.paths.camouflage_dir / "index.html").write_bytes(_CAMOUFLAGE_BYTES)
    (host.paths.camouflage_dir / "user-page.html").write_bytes(b"mine")
    manifest = {
        "schema_version": 1,
        "archetype": "studio",
        "files": [
            {
                "path": "index.html",
                "sha256": hashlib.sha256(_CAMOUFLAGE_BYTES).hexdigest(),
            }
        ],
    }
    host.store.write_atomic(
        host.paths.camouflage_manifest, json.dumps(manifest).encode("utf-8"), mode=0o600
    )
    host.store.write_atomic(host.paths.caddy_bin, b"binary", mode=0o755)
    steps = ("ufw_snapshot", "ipv4_bbr", "core_services", "camouflage")
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, steps))

    report = uninstall.run_cleanup_partial(host.container)

    assert report.reverted_steps == tuple(
        step for step in reversed(APPLICATION_STEP_ORDER) if step in steps
    )
    assert not (host.paths.camouflage_dir / "index.html").exists()
    assert (host.paths.camouflage_dir / "user-page.html").exists()
    assert not host.paths.caddy_bin.exists()
    assert not host.paths.install_progress_file.exists()


def test_install_repairs_incomplete_managed_camouflage_and_keeps_custom_site(
    tmp_path: Path,
) -> None:
    partial_host = _Host(tmp_path / "partial")
    partial_host.paths.camouflage_dir.mkdir(parents=True)
    (partial_host.paths.camouflage_dir / "index.html").write_bytes(b"<html>stale</html>\n")
    partial_manifest = {
        "schema_version": 1,
        "archetype": "studio",
        "files": [
            {"path": "index.html", "sha256": hashlib.sha256(b"<html>stale</html>\n").hexdigest()},
            {"path": "assets/site.css", "sha256": "deadbeef"},
        ],
    }
    partial_host.store.write_atomic(
        partial_host.paths.camouflage_manifest,
        json.dumps(partial_manifest).encode("utf-8"),
        mode=0o600,
    )

    _install(partial_host, ProtocolId.REALITY_CLOUDFLARE)

    for rel in ("index.html", "assets/site.css", "favicon.svg"):
        assert (partial_host.paths.camouflage_dir / rel).exists()

    custom_host = _Host(tmp_path / "custom")
    custom_host.paths.camouflage_dir.mkdir(parents=True)
    custom_index = b"<html>user custom site</html>\n"
    (custom_host.paths.camouflage_dir / "index.html").write_bytes(custom_index)

    _install(custom_host, ProtocolId.REALITY_CLOUDFLARE)

    assert (custom_host.paths.camouflage_dir / "index.html").read_bytes() == custom_index
    assert not custom_host.paths.camouflage_manifest.exists()


def test_apply_local_never_calls_the_cloud(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cloudflare.calls.clear()
    host.cloudfront.calls.clear()
    host.certbot.calls.clear()
    host.http.calls.clear()
    published = lifecycle.apply_local(host.container)
    assert published.written_files
    assert host.cloudflare.calls == []
    assert host.cloudfront.calls == []
    assert [call for call in host.certbot.calls if call.startswith(("issue:", "delete:"))] == []
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == 1


def test_edit_subscription_publishes_then_persists(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"bob"}
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert f"'{_BOB_TOKEN}'" in caddyfile


def test_edit_subscription_rolls_back_when_caddy_reload_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    before_caddy = host.paths.caddy_config.read_bytes()
    before_state = host.paths.state_file.read_bytes()
    host.runner.fail_matches.append("reload-or-restart easy_x-caddy.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )
    assert host.paths.caddy_config.read_bytes() == before_caddy
    assert host.paths.state_file.read_bytes() == before_state


def test_edit_subscription_keeps_a_steady_traffic_block(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    steady = traffic_guard.read_traffic_usage(host.container)
    assert steady is not None and steady.blocked and steady.enforced
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)
    reloads_before = host.runner.count(
        "systemctl", "reload-or-restart", "easy_x-xray.service"
    )

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert _caddy_is_blocked(host)
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")
    assert _xray_tags(host) == ["vless-reality-in"]
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    assert (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
        == reloads_before
    )


def test_edit_subscription_completes_a_pending_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    pending = traffic_guard.read_traffic_usage(host.container)
    assert pending is not None and not pending.blocked and not pending.enforced
    assert PORT_LOCAL_CDN_BACKEND not in host.runner.listen_ports
    assert _caddy_is_blocked(host)
    host.runner.fail_matches.clear()

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    assert not _caddy_is_blocked(host)
    assert "reverse_proxy 127.0.0.1:10086" in host.paths.caddy_config.read_text(
        encoding="utf-8"
    )
    settled = traffic_guard.read_traffic_usage(host.container)
    assert settled is not None and not settled.blocked and settled.enforced
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_edit_subscription_does_not_persist_a_pending_failure(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    host.runner.fail_matches.clear()
    state_before = host.paths.state_file.read_bytes()
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")

    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )

    assert host.paths.state_file.read_bytes() == state_before
    still_pending = traffic_guard.read_traffic_usage(host.container)
    assert still_pending is not None
    assert not still_pending.blocked and not still_pending.enforced

    host.runner.fail_matches.clear()
    lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    recovered = traffic_guard.read_traffic_usage(host.container)
    assert recovered is not None and not recovered.blocked and recovered.enforced


def test_edit_subscription_state_write_failure_requires_a_retry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state_before = host.paths.state_file.read_bytes()
    host.store.failed_writes.add(host.paths.state_file)

    with pytest.raises(OSError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )

    # The publish already ran; only the state document is still the old snapshot.
    assert host.paths.state_file.read_bytes() == state_before
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")

    host.store.failed_writes.clear()
    lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_edit_subscription_rolls_back_a_pending_publish_when_caddy_reload_fails(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    host.runner.fail_matches.clear()
    state_before = host.paths.state_file.read_bytes()
    products_before = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    host.runner.fail_matches.append("reload-or-restart easy_x-caddy.service")

    with pytest.raises(ExternalCommandError):
        lifecycle.edit_subscription(host.container, _external_node_document())

    assert host.paths.state_file.read_bytes() == state_before
    assert _caddy_is_blocked(host)
    assert {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    } == products_before
    still_pending = traffic_guard.read_traffic_usage(host.container)
    assert still_pending is not None
    assert not still_pending.blocked and not still_pending.enforced

    host.runner.fail_matches.clear()
    lifecycle.edit_subscription(host.container, _external_node_document())

    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}
    published = {
        name: (host.paths.subscription_dir / name).read_bytes()
        for name in _subscription_products(host)
    }
    assert published != products_before
    recovered = traffic_guard.read_traffic_usage(host.container)
    assert recovered is not None and not recovered.blocked and recovered.enforced
    assert not _caddy_is_blocked(host)


def test_apply_local_rebuilds_the_persisted_state_after_a_failed_state_write(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.store.failed_writes.add(host.paths.state_file)
    with pytest.raises(OSError):
        lifecycle.edit_subscription(
            host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
        )
    assert f"'{_BOB_TOKEN}'" in host.paths.caddy_config.read_text(encoding="utf-8")
    host.store.failed_writes.clear()

    lifecycle.apply_local(host.container)

    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert f"'{_ALICE_TOKEN}'" in caddyfile
    assert f"'{_BOB_TOKEN}'" not in caddyfile


def test_edit_subscription_ignores_a_stray_checkpoint_in_mode_two(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":10,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    before = host.paths.traffic_state_file.read_bytes()

    result = lifecycle.edit_subscription(
        host.container, {"allowedTokens": {"bob": _BOB_TOKEN}, "nodes": []}
    )

    assert result.written_files == tuple(_subscription_products(host))
    assert host.paths.traffic_state_file.read_bytes() == before
    assert not _caddy_is_blocked(host)
    assert set(host.state_store.load_state().subscription_config.allowed_tokens) == {"bob"}


def test_renew_certificates_renews_the_single_mode_one_lineage_and_reloads_caddy(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.certbot.calls.clear()
    host.runner.calls.clear()
    renewed = lifecycle.renew_certificates(host.container)
    assert renewed == (CERTBOT_LINEAGE_DIRECT,)
    assert host.certbot.calls == [f"issue:{CERTBOT_LINEAGE_DIRECT}"]
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service") == 1


def test_traffic_guard_state_machine(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    host.state_store.save_state(replace(state, cdn_traffic_protection_gb=1))
    limit = 1 * _GIB

    host.runner.downlink_bytes = 1000
    reloads_before_first = host.runner.count(
        "systemctl", "reload-or-restart", "easy_x-xray.service"
    )
    first = traffic_guard.sync_cdn_traffic(host.container, state)
    assert (first.usage.used_bytes, first.transition) == (0, "none")
    # A first sample writes the finished checkpoint without switching any runtime.
    assert first.usage.enforced is True
    baseline = traffic_guard.read_traffic_usage(host.container)
    assert baseline is not None
    assert baseline.blocked is False and baseline.enforced is True
    assert (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
        == reloads_before_first
    )

    host.runner.downlink_bytes = 4000
    second = traffic_guard.sync_cdn_traffic(host.container, state)
    assert second.usage.used_bytes == 3000
    assert second.usage.blocked is False

    host.runner.downlink_bytes = 500
    rebooted = traffic_guard.sync_cdn_traffic(host.container, state)
    assert rebooted.usage.used_bytes == 3500

    host.runner.downlink_bytes = limit + 10
    blocked = traffic_guard.sync_cdn_traffic(host.container, state)
    assert blocked.transition == "blocked"
    assert blocked.usage.blocked is True
    assert blocked.usage.enforced is True
    assert blocked.limit_bytes == limit
    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    assert f"download={blocked.usage.used_bytes}" in userinfo
    assert f"total={limit}" in userinfo
    assert len(_subscription_products(host)) == 6
    proxy_config = json.loads(host.container.proxy_config_path(state).read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in proxy_config["inbounds"]] == ["vless-reality-in"]

    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    host.runner.downlink_bytes = 700
    rolled = traffic_guard.sync_cdn_traffic(host.container, state)
    assert rolled.transition == "unblocked_new_period"
    assert rolled.usage.blocked is False
    assert rolled.usage.used_bytes == 0
    restored = json.loads(host.container.proxy_config_path(state).read_text(encoding="utf-8"))
    assert restored["inbounds"]


def test_traffic_guard_fails_closed_and_keeps_the_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    host.runner.downlink_bytes = 2000
    traffic_guard.sync_cdn_traffic(host.container, state)
    host.runner.fail_matches.append("iptables -t mangle -w 5 -L easy_x-cdn")
    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked is True
    assert usage.last_downlink == 2000


def test_uninstall_cleans_cloud_then_local(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.cloud_errors == ()
    assert any(entry.startswith("cloudflare:dns:") for entry in report.cloud_deleted)
    assert any(entry.startswith("aws:cloudfront:") for entry in report.cloud_deleted)
    assert not host.paths.state_file.exists()
    assert not (host.paths.etc_dir / "cloudflare.token").exists()
    assert not (host.paths.systemd_dir / "easy_x-caddy.service").exists()
    assert host.certbot.lineages == {}


def test_uninstall_keeps_state_when_cloud_cleanup_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudflare.failures.add("delete_owned")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.cloud_errors
    assert host.paths.state_file.exists()
    assert (host.paths.etc_dir / "cloudflare.token").exists()


def test_uninstall_keeps_state_when_a_critical_step_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.runner.fail_matches.append("iptables -t mangle")
    with pytest.raises(RollbackError):
        uninstall.run_uninstall(
            host.container,
            aws_access_key_id=_AWS_KEY,
            aws_secret_access_key=SecretStr(_AWS_SECRET),
        )
    assert host.paths.state_file.exists()
    assert host.paths.host_init_marker_file.exists()


def test_purge_cloud_only_deletes_owned_records(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudflare.records["manual.example.com"] = DnsRecord(
        id="rec-manual",
        record_type="A",
        name="manual.example.com",
        content="203.0.113.99",
        proxied=False,
        ttl=1,
        comment="user owned",
    )
    host.state_store.remove_state()
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com", "origin.example.com"),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.errors == ()
    assert "cloudflare:dns:origin.example.com" in report.deleted
    assert "cloudflare:dns:sub.example.com" in report.deleted
    assert "cloudflare:dns:manual.example.com" not in report.deleted
    assert any(entry.startswith("aws:cloudfront:") for entry in report.deleted)
    assert host.cloudflare.calls[0] == "verify:example.com"


def test_verify_local_rejects_bad_status_and_camouflage_bytes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.http.override = {"token=invalid": 200}
    with pytest.raises(VerificationError):
        verification.verify_local_deployment(host.container, result.state)
    host.http.override = {"token=invalid": 403}
    host.http.camouflage_body = b"tampered"
    with pytest.raises(VerificationError):
        verification.verify_local_deployment(host.container, result.state)


def test_verify_public_rejects_unexpected_fingerprint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)
    verification.verify_public_deployment(host.container, result.state)
    with pytest.raises(VerificationError):
        verification.verify_public_deployment(
            host.container, result.state, expected_cert_sha256="cd" * 32
        )


def test_status_and_show_are_masked(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    status = lifecycle.get_status(host.container)
    assert status.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert status.caddy_service_active is True
    masked = json.dumps(status.masked_state, ensure_ascii=False)
    assert _OWNER_TOKEN not in masked
    assert _ALICE_TOKEN not in masked
    show = lifecycle.get_show_info(host.container)
    assert show.subscription_urls["alice"].endswith(f"token={_ALICE_TOKEN}")
    assert show.node_uris


def test_install_resumes_a_crashed_identity(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    result = _install(host, protocol)
    assert result.state.vless_uuid == _RESUME_UUID
    assert result.state.vless_path == "/resumed"


def test_cleanup_partial_reports_non_critical_failures(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.store.write_atomic(host.paths.caddy_bin, b"binary", mode=0o755)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ("core_services",)))
    host.runner.fail_matches.append("systemctl show -p LoadState")
    report = uninstall.run_cleanup_partial(host.container)
    assert report.reverted_steps == ("core_services",)
    assert {step for step, _ in report.non_critical_errors} == {"core_services"}
    assert not host.paths.caddy_bin.exists()


def test_apply_cloud_converges_dns_and_edge_rules(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFLARE)
    host.cloudflare.calls.clear()
    state = lifecycle.apply_cloud(host.container)
    assert "upsert:node.example.com" in host.cloudflare.calls
    assert "transform_rule:node.example.com" in host.cloudflare.calls
    assert state.cloudflare_transform_ruleset_id == "ruleset-transform"
    assert host.state_store.load_state().cloudflare_transform_rule_id == "rule-transform"
    assert result.state.cloudflare_transform_ruleset_id == "ruleset-transform"


def test_update_cores_reinstalls_and_restarts_services(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cores.calls.clear()
    host.runner.calls.clear()
    versions = lifecycle.update_cores(host.container)
    assert host.cores.calls == ["caddy", "xray"]
    assert len(versions) == 2
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service") == 1
    assert host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service") == 1


def test_purge_cloud_ignores_other_distributions_in_the_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unrelated = CloudFrontDistribution(
        distribution_id="EOTHER123",
        domain_name="dother.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("other.example.com",),
        origin_domain="other-origin.example.com",
        acm_certificate_arn="arn:acm:other.example.com",
    )
    host.cloudfront.distributions[unrelated.distribution_id] = unrelated
    host.state_store.remove_state()

    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert report.errors == ()
    assert "aws:cloudfront:EOTHER123" not in report.deleted
    assert "arn:acm:other.example.com" not in host.cloudfront.deleted
    assert unrelated.distribution_id in host.cloudfront.distributions
    assert "cloudflare:dns:origin.example.com" not in report.deleted
    assert "cloudflare:dns:sub.example.com" in report.deleted


def test_reality_topologies_upsert_the_direct_domain_record(tmp_path: Path) -> None:
    for name, protocol in (
        ("mode1", ProtocolId.REALITY_CLOUDFRONT),
        ("mode2", ProtocolId.REALITY_CLOUDFLARE),
    ):
        host = _Host(tmp_path / name)
        _install(host, protocol)
        record = host.cloudflare.records["direct.example.com"]
        assert record.record_type == "A"
        assert record.proxied is False
        assert record.content == "203.0.113.10"

        host.cloudflare.calls.clear()
        if protocol is ProtocolId.REALITY_CLOUDFRONT:
            lifecycle.apply_cloud(
                host.container,
                aws_access_key_id=_AWS_KEY,
                aws_secret_access_key=SecretStr(_AWS_SECRET),
            )
        else:
            lifecycle.apply_cloud(host.container)
        assert "upsert:direct.example.com" in host.cloudflare.calls


def test_direct_domain_record_is_not_upserted_twice_when_it_matches_the_origin(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(
        host,
        ProtocolId.REALITY_CLOUDFRONT,
        cf_origin_domain="direct.example.com",
    )
    assert host.cloudflare.calls.count("upsert:direct.example.com") == 1


def test_uninstall_deletes_the_direct_domain_record(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    assert "direct.example.com" in host.cloudflare.records
    report = uninstall.run_uninstall(host.container)
    assert report.cloud_errors == ()
    assert "cloudflare:dns:direct.example.com" in report.cloud_deleted
    assert "direct.example.com" not in host.cloudflare.records


class _Skyline:
    """Skyline double reporting the outcome the workflow must react to."""

    def __init__(
        self, outcome: str, sysctl_file: Path | None = None, runner: _Runner | None = None
    ) -> None:
        self.outcome = outcome
        self.archs: list[str] = []
        self.applied = False
        self._sysctl_file = sysctl_file
        self._runner = runner

    def install_and_enable(self, arch: str) -> str:
        self.archs.append(arch)
        self._write_tuning()
        return self.outcome

    def ensure_applied(self, arch: str) -> str:
        self.archs.append(arch)
        self.applied = True
        self._write_tuning()
        return self.outcome

    def _write_tuning(self) -> None:
        if self._sysctl_file is None:
            return
        self._sysctl_file.parent.mkdir(parents=True, exist_ok=True)
        self._sysctl_file.write_text(
            "net.ipv6.conf.all.disable_ipv6 = 1\n"
            "net.ipv6.conf.default.disable_ipv6 = 1\n"
            "net.ipv6.conf.lo.disable_ipv6 = 1\n"
            "net.core.default_qdisc = fq\n",
            encoding="utf-8",
        )
        # The real manager applies its drop-in right away; only then do the sysctl
        # runtime values match the file again.
        if self._runner is not None:
            self._runner.run(["sysctl", "--system"])


def test_init_with_skyline_records_the_mode_and_drops_no_setup_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "active", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]

    result = host_init.run_init(host.container, tcp_acceleration="skyline")

    assert result.marker.tcp_acceleration == "skyline"
    assert skyline.applied is True
    assert skyline.archs == ["amd64"]
    assert not (host.paths.systemd_dir / "easy_x-skyline-setup.service").exists()
    tuning = (host.root / "etc" / "sysctl.d" / "99-easy_x.conf").read_text(encoding="utf-8")
    assert "net.ipv6.conf.all.disable_ipv6 = 1" in tuning
    assert "tcp_congestion_control = bbr" not in tuning


def test_init_with_skyline_defers_through_the_setup_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]

    result = host_init.run_init(host.container, tcp_acceleration="skyline")

    assert result.marker.tcp_acceleration == "skyline"
    assert any("重启" in warning and "tcp-resume" in warning for warning in result.warnings)
    unit = host.paths.systemd_dir / "easy_x-skyline-setup.service"
    lines = unit.read_text(encoding="utf-8").splitlines()
    assert f"ConditionPathExists={host.paths.host_init_marker_file}" in lines
    assert f"ConditionPathExists={host.paths.kernel_reboot_marker}" in lines
    assert ("systemctl", "enable", "easy_x-skyline-setup.service") in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-skyline-setup.service") not in host.runner.calls


def test_init_opens_ssh_port_enables_ufw_and_keeps_the_snapshot(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text(
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}',
        encoding="utf-8",
    )
    host.runner.calls.clear()

    _init(host, ssh_port=22222)

    assert ("ufw", "allow", "22222/tcp", "comment", "easy_x-managed") in host.runner.calls
    assert ("ufw", "--force", "enable") in host.runner.calls
    assert ("ufw", "allow", "443/tcp", "comment", "easy_x-managed") not in host.runner.calls
    assert host.paths.ufw_snapshot_file.read_text(encoding="utf-8") == (
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}'
    )

    _install(host, ProtocolId.REALITY_CLOUDFLARE)

    assert ("ufw", "allow", "443/tcp", "comment", "easy_x-managed") in host.runner.calls


def test_apply_local_preserves_active_traffic_block(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container)

    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_install_enables_caddy_with_runtime_directory(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    _install(host, ProtocolId.REALITY_CLOUDFLARE)

    caddy_unit = (host.paths.systemd_dir / "easy_x-caddy.service").read_text(encoding="utf-8")
    assert "RuntimeDirectory=easy_x-caddy" in caddy_unit
    assert ("systemctl", "enable", "--now", "easy_x-xray.service") in host.runner.calls
    assert ("systemctl", "enable", "--now", "easy_x-caddy.service") in host.runner.calls


def test_apply_local_unblock_clears_traffic_block_and_rebuilds(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":1000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container, unblock=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert not usage.blocked
    assert usage.enforced
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in", "vless-cdn-in"]


def test_apply_local_unblock_checkpoint_first_and_blocks_over_quota(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-11","used_bytes":1000,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)
    # The checkpoint is written before the runtime changes, so a crash/failure leaves the
    # user's intent on disk instead of a stale ``blocked+enforced`` pair.
    unblocked = traffic_guard.read_traffic_usage(host.container)
    assert unblocked is not None
    assert not unblocked.blocked and not unblocked.enforced

    host.runner.fail_matches.clear()
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":9999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="流量上限"):
        lifecycle.apply_local(host.container, unblock=True)


def test_apply_local_unblock_rolls_over_a_finished_billing_period(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-04","used_bytes":9999999999999,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":true}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container, unblock=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.period == "2026-05"
    assert usage.used_bytes == 0
    assert not usage.blocked and usage.enforced
    limit_bytes = (
        host.state_store.load_state().cdn_traffic_protection_gb or 985
    ) * (1024**3)
    assert host.container.userinfo_file().read_text(encoding="utf-8") == (
        f"upload=0; download=0; total={limit_bytes}; expire=0\n"
    )


def test_apply_local_unblock_rejects_mode2_and_blocked_persists_checkpoint(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    with pytest.raises(ConfigError):
        lifecycle.apply_local(host.container, unblock=True)

    host_cf = _Host(tmp_path / "m1")
    state = _install(host_cf, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host_cf.container, state)
    lifecycle.apply_local(host_cf.container, blocked=True)
    usage = traffic_guard.read_traffic_usage(host_cf.container)
    assert usage is not None
    assert usage.blocked and usage.enforced


def test_traffic_guard_read_failure_marks_blocked_before_enforcing_and_short_circuits(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    host.runner.fail_matches.extend(
        ["-j easy_x-cdn", "reload-or-restart easy_x-xray.service"]
    )

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked
    assert not usage.enforced
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]

    host.runner.fail_matches.clear()
    outcome = traffic_guard.sync_cdn_traffic(host.container, state)
    assert outcome.usage.blocked and outcome.usage.enforced

    reloads_before = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
    host.runner.fail_matches.append("iptables -t mangle -w 5 -L easy_x-cdn")
    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)
    reloads_after = host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service")
    assert reloads_after == reloads_before


def test_purge_cloud_skips_unowned_cloudfront_distributions(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudfront.distributions["EUSER123"] = CloudFrontDistribution(
        distribution_id="EUSER123",
        domain_name="duser.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("sub.example.com",),
        origin_domain="origin.example.com",
        acm_certificate_arn="arn:acm:sub.example.com",
        comment="user-created-distribution",
    )
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.deleted == ()
    assert "EUSER123" in host.cloudfront.distributions


def test_purge_cloud_enforces_state_progress_and_shared_acm_guards(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    with pytest.raises(StateError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )
    host.state_store.remove_state()
    host.state_store.save_progress(
        InstallProgress(
            schema_version=1,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="cloud",
            completed_local_steps=(),
            retained_cloud_inventory=(),
        )
    )
    with pytest.raises(StateError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )
    host.state_store.remove_progress()
    with pytest.raises(ValidationError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="_bad.example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )

    shared_arn = "arn:aws:acm:us-east-1:1:certificate/shared"
    host.cloudfront.distributions["EOWNED"] = CloudFrontDistribution(
        distribution_id="EOWNED",
        domain_name="downed.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("sub.example.com",),
        origin_domain="origin.example.com",
        acm_certificate_arn=shared_arn,
        comment=CF_MANAGED_COMMENT,
    )
    host.cloudfront.distributions["EOTHER"] = CloudFrontDistribution(
        distribution_id="EOTHER",
        domain_name="dother.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("other.example.com",),
        origin_domain="other-origin.example.com",
        acm_certificate_arn=shared_arn,
        comment="other-app",
    )
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert "aws:cloudfront:EOWNED" in report.deleted
    assert f"aws:acm:{shared_arn}" not in report.deleted


@pytest.mark.parametrize("field", ["cf_origin_domain", "direct_domain"])
def test_install_mode_one_rejects_subscription_domain_collisions(
    tmp_path: Path, field: str
) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="订阅域名"):
        _install(host, ProtocolId.REALITY_CLOUDFRONT, **{field: "sub.example.com"})
    assert host.cloudflare.calls == []
    assert not host.paths.install_progress_file.exists()


def test_install_mode_one_allows_direct_equal_to_origin(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(
        host, ProtocolId.REALITY_CLOUDFRONT, direct_domain="origin.example.com"
    )
    assert result.state.direct_domain == "origin.example.com"
    assert result.state.cf_origin_domain == "origin.example.com"
    converged = lifecycle.apply_cloud(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert converged.subscription_domain == "sub.example.com"


def test_uninstall_mode_one_keeps_the_unused_node_domain_records(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    for name in ("node.example.com", "app.node.example.com"):
        host.cloudflare.records[name] = DnsRecord(
            id=f"rec-{name}",
            record_type="A",
            name=name,
            content="203.0.113.77",
            proxied=False,
            ttl=1,
            comment="easy_x",
        )
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.cloud_errors == ()
    assert "cloudflare:dns:origin.example.com" in report.cloud_deleted
    assert "cloudflare:dns:node.example.com" not in report.cloud_deleted
    assert "cloudflare:dns:app.node.example.com" not in report.cloud_deleted


def test_uninstall_mode_two_still_deletes_the_node_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)
    report = uninstall.run_uninstall(host.container)
    assert report.cloud_errors == ()
    assert "cloudflare:dns:node.example.com" in report.cloud_deleted


def test_apply_local_blocked_creates_a_checkpoint_without_cdn_traffic_json(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert not host.paths.traffic_state_file.exists()
    lifecycle.apply_local(host.container, blocked=True)
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert usage.last_downlink == host.runner.downlink_bytes
    assert usage.period == "2026-05"


def test_apply_local_blocked_persists_the_checkpoint_before_the_runtime(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    before = traffic_guard.read_traffic_usage(host.container)
    assert before is not None and not before.blocked
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, blocked=True)
    partial = traffic_guard.read_traffic_usage(host.container)
    assert partial is not None and partial.blocked and not partial.enforced

    host.runner.fail_matches.clear()
    traffic_guard.sync_cdn_traffic(host.container, state)
    enforced = traffic_guard.read_traffic_usage(host.container)
    assert enforced is not None and enforced.blocked and enforced.enforced

    lifecycle.apply_local(host.container)
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_local_without_flags_replays_the_persisted_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    traffic_guard.sync_cdn_traffic(host.container, state)
    lifecycle.apply_local(host.container, blocked=True)
    host.runner.fail_matches.append("reload-or-restart easy_x-xray.service")
    with pytest.raises(ExternalCommandError):
        lifecycle.apply_local(host.container, unblock=True)

    host.runner.fail_matches.clear()
    lifecycle.apply_local(host.container)
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == [
        "vless-reality-in",
        "vless-cdn-in",
    ]


def test_sync_retries_a_failed_cross_month_unblock(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()
    host.runner.fail_matches.append("reload-or-restart easy_x-caddy.service")

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    split = traffic_guard.read_traffic_usage(host.container)
    assert split is not None and split.period == "2026-06"
    assert not split.blocked and not split.enforced
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    assert _caddy_is_blocked(host)

    host.runner.fail_matches.clear()
    retried = traffic_guard.sync_cdn_traffic(host.container, state)
    assert retried.transition == "none"
    assert not retried.usage.blocked and retried.usage.enforced
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert not _caddy_is_blocked(host)
    settled = traffic_guard.read_traffic_usage(host.container)
    assert settled is not None and not settled.blocked and settled.enforced

    reloads = (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )
    steady = traffic_guard.sync_cdn_traffic(host.container, state)
    assert steady.transition == "none"
    assert reloads == (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )


def test_sync_unblocks_a_pending_block_from_the_previous_period(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    lifecycle.apply_local(host.container, blocked=True)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-04","used_bytes":4096,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()

    outcome = traffic_guard.sync_cdn_traffic(host.container, state)

    assert outcome.transition == "unblocked_new_period"
    assert outcome.usage.period == "2026-06"
    assert not outcome.usage.blocked and outcome.usage.enforced
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert not _caddy_is_blocked(host)


def test_sync_keeps_a_steady_unblock_across_the_month_boundary(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":4096,'
        '"last_uplink":1000,"last_downlink":2000,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )
    host.clock.now = datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc)
    state = host.state_store.load_state()
    reloads = (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )

    outcome = traffic_guard.sync_cdn_traffic(host.container, state)

    assert outcome.transition == "none"
    assert outcome.usage.period == "2026-06"
    assert outcome.usage.used_bytes == 0
    assert outcome.usage.blocked is False
    assert outcome.usage.enforced is True
    persisted = traffic_guard.read_traffic_usage(host.container)
    assert persisted is not None
    assert persisted.blocked is False and persisted.enforced is True
    assert reloads == (
        host.runner.count("systemctl", "reload-or-restart", "easy_x-xray.service"),
        host.runner.count("systemctl", "reload-or-restart", "easy_x-caddy.service"),
    )


def test_install_resume_rejects_changed_used_domains(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="sub.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    with pytest.raises(StateError, match="cleanup-partial"):
        _install(host, protocol, subscription_domain="other.example.com")


def test_install_resume_accepts_a_legacy_identity_without_cloudfront_domains(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    result = _install(host, protocol)
    assert result.state.vless_uuid == _RESUME_UUID


def test_install_resume_allows_a_mode_one_node_domain_change(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    protocol = ProtocolId.REALITY_CLOUDFRONT
    host.state_store.save_identity(
        InstallIdentity(
            protocol=protocol,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_RESUME_UUID,
            vless_path="/resumed",
            direct_domain="direct.example.com",
            reality_short_id="abcd1234",
            subscription_domain="sub.example.com",
            cf_origin_domain="origin.example.com",
        )
    )
    host.state_store.save_progress(_progress(protocol, ()))
    result = _install(host, protocol, cf_node_domain="other-node.example.com")
    assert result.state.vless_uuid == _RESUME_UUID


def test_install_registers_and_uninstall_removes_the_probe_log_unit(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    content = unit.read_text(encoding="utf-8")
    assert "probe-log-apply" in content
    assert "After=ufw.service" in content
    assert ("systemctl", "enable", "easy_x-probe-log.service") in host.runner.calls

    uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert not unit.exists()


def test_apply_local_backfills_the_probe_log_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    unit.unlink()
    lifecycle.apply_local(host.container)
    assert unit.exists()


def test_uninstall_keeps_every_host_initialization_artifact(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)
    tuning = host.root / "etc" / "sysctl.d" / "99-easy_x.conf"
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    marker_before = host.paths.host_init_marker_file.read_bytes()
    snapshot_before = host.paths.ufw_snapshot_file.read_bytes()
    assert tuning.exists() and jail.exists() and drop_in.exists()

    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert report.cloud_errors == ()
    assert not host.paths.state_file.exists()
    assert tuning.exists() and jail.exists() and drop_in.exists()
    assert host.paths.host_init_marker_file.read_bytes() == marker_before
    assert host.paths.ufw_snapshot_file.read_bytes() == snapshot_before
    assert 443 not in host.runner.ufw_rules
    assert 22222 in host.runner.ufw_rules
    assert "port = 22222" in jail.read_text(encoding="utf-8")


def test_apply_local_calls_skyline_ensure_applied_and_drops_the_setup_unit(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.container = replace(
        host.container,
        skyline=_Skyline(  # type: ignore[arg-type]
            "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
        ),
    )
    _install(host, ProtocolId.REALITY_CLOUDFRONT, tcp_acceleration="skyline")
    unit = host.paths.systemd_dir / "easy_x-skyline-setup.service"
    assert unit.exists()

    skyline = _Skyline("active")
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]
    lifecycle.apply_local(host.container)
    assert skyline.applied is True
    assert not unit.exists()


def test_install_rejects_an_ssh_port_migration_before_any_cloud_call(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.runner.enabled.add("ssh.socket")
    with pytest.raises(ConfigError, match="ssh.socket"):
        _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)
    assert host.cloudflare.calls == []
    assert not host.paths.install_progress_file.exists()


def test_install_migrates_a_non_socket_ssh_port(tmp_path: Path) -> None:
    host = _Host(tmp_path)

    result = _install(host, ProtocolId.REALITY_CLOUDFRONT, ssh_port=22222)

    dropin = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    assert ("sshd", "-T") in host.runner.calls
    assert ("ufw", "allow", "22222/tcp", "comment", "easy_x-managed") in host.runner.calls
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    assert "port = 22222" in jail.read_text(encoding="utf-8")
    assert host.state_store.load_state().protocol is result.state.protocol
    assert host.paths.state_file.exists()


def test_install_rollback_keeps_the_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host, ssh_port=22222)
    host.cores.fail_on.add("xray")

    with pytest.raises(ExternalCommandError):
        _install(host, ProtocolId.REALITY_CLOUDFRONT)

    dropin = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    assert dropin.exists()
    assert dropin.read_text(encoding="utf-8") == "Port 22222\n"
    assert host.runner.effective_ssh_port() == 22222
    assert host.paths.host_init_marker_file.exists()
    assert not host.paths.state_file.exists()
    assert not host.paths.install_progress_file.exists()


def test_purge_cloud_reports_missing_aws_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    report = cloud_purge.run_purge_cloud(
        host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
    )
    assert any("缺 AWS 凭据" in entry for entry in report.skipped)


def test_purge_cloud_refuses_while_install_progress_exists(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ()))
    with pytest.raises(StateError, match="install-progress.json"):
        cloud_purge.run_purge_cloud(
            host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
        )


def test_uninstall_keeps_removing_units_after_one_removal_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    probe_unit = host.paths.systemd_dir / "easy_x-probe-log.service"
    host.runner.fail_matches.append("disable --now easy_x-cdn-traffic-guard.timer")
    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert [step for step, _ in report.local_rollback.non_critical_errors] == [
        "maintenance_timers"
    ]
    assert not probe_unit.exists()
    assert not host.paths.state_file.exists()


def test_cdn_traffic_usage_reports_download_only(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    host.runner.uplink_bytes = 4096
    host.runner.downlink_bytes = 2048

    traffic_guard.sync_cdn_traffic(host.container, state)

    userinfo = host.container.userinfo_file().read_text(encoding="utf-8")
    assert userinfo.startswith("upload=0; download=")
    assert "upload=4096" not in userinfo


def test_first_counter_read_failure_blocks_without_a_previous_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    state = _install(host, ProtocolId.REALITY_CLOUDFRONT).state
    host.paths.traffic_state_file.unlink(missing_ok=True)
    host.runner.fail_matches.append("iptables -t mangle")

    with pytest.raises(ExternalCommandError):
        traffic_guard.sync_cdn_traffic(host.container, state)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert usage.used_bytes == 0
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_purge_cloud_removes_tagged_orphan_certificates(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    host.state_store.remove_cf_token()
    orphan = AcmCertificateSummary(
        arn="arn:acm:orphan",
        domain_name="sub.example.com",
        in_use_by=(),
        tags={"easy_x-managed": "true"},
    )
    host.cloudfront.distributions.clear()
    host.cloudfront.list_acm_certificates = lambda *args: (orphan,)  # type: ignore[method-assign]

    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert "aws:acm:arn:acm:orphan" in report.deleted
    assert report.errors == ()


def test_apply_converges_a_blocked_but_unenforced_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    assert PORT_LOCAL_CDN_BACKEND in host.runner.listen_ports
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":4096,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )

    lifecycle.apply_local(host.container)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None
    assert usage.blocked and usage.enforced
    assert _xray_tags(host) == ["vless-reality-in"]
    assert _caddy_is_blocked(host)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"camouflage_seed": 0}, "camouflage_seed"),
        ({"scheduled_reboot_enabled": True, "scheduled_reboot_hour": 24}, "小时"),
        ({"aws_access_key_id": "   "}, "AWS"),
    ],
    ids=["camouflage-seed", "reboot-hour", "blank-aws-key"],
)
def test_install_rejects_invalid_static_arguments_before_touching_apt(
    tmp_path: Path, kwargs: dict[str, object], message: str
) -> None:
    host = _Host(tmp_path)

    with pytest.raises(ValidationError, match=message):
        install.run_install(
            host.container, _request(ProtocolId.REALITY_CLOUDFRONT, **kwargs)
        )

    assert not any(call[:2] == ("apt-get", "update") for call in host.runner.calls)


def test_production_container_resolves_the_packaged_templates() -> None:
    """模板随包发布：production() 的默认目录必须真实存在（不依赖安装目录下的 templates）。"""
    container = ServiceContainer.production()
    assert (container.templates_dir / "mihomo.yaml").is_file()


def test_init_is_idempotent_and_force_rebuilds_a_missing_drop_in(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    first = host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)
    marker_before = host.paths.host_init_marker_file.read_bytes()
    calls_before = len(host.runner.calls)

    again = host_init.run_init(host.container)

    assert first.status == "initialized"
    assert again.status == "already_initialized"
    assert again.marker == first.marker
    assert host.paths.host_init_marker_file.read_bytes() == marker_before
    assert not any(
        call[:2] == ("apt-get", "update") for call in host.runner.calls[calls_before:]
    )

    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    drop_in.unlink()
    jail.unlink()

    replayed = host_init.run_init(host.container, force=True)

    assert replayed.status == "initialized"
    assert replayed.marker.ssh_port == 22222
    assert drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    assert "port = 22222" in jail.read_text(encoding="utf-8")
    assert host.paths.host_init_marker_file.read_bytes() == marker_before


def test_init_refuses_to_switch_the_acceleration_mode_even_with_force(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")

    with pytest.raises(UserInputError, match="不支持通过 init 切换"):
        host_init.run_init(host.container, tcp_acceleration="skyline", force=True)

    assert json.loads(host.paths.host_init_marker_file.read_text(encoding="utf-8"))[
        "tcp_acceleration"
    ] == "bbr"


def test_install_rejects_an_undecodable_marker_and_force_can_rebuild_it(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.store.write_atomic(host.paths.host_init_marker_file, b"\xff\xfe{}", mode=0o600)

    with pytest.raises(StateError, match="初始化标记无效"):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    rebuilt = host_init.run_init(host.container, tcp_acceleration="bbr", force=True)

    assert rebuilt.status == "initialized"
    assert json.loads(host.paths.host_init_marker_file.read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "tcp_acceleration": "bbr",
        "ssh_port": None,
    }


def test_init_requires_an_explicit_mode_when_state_is_corrupt(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.state_file.write_text("{truncated", encoding="utf-8")

    with pytest.raises(UserInputError, match="未显式指定 TCP 加速模式"):
        host_init.run_init(host.container)

    assert not host.paths.host_init_marker_file.exists()


def test_require_initialized_reports_a_drifted_invariant_with_the_force_hint(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    (host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf").unlink()

    with pytest.raises(ConfigError) as excinfo:
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    message = str(excinfo.value)
    assert message.startswith("服务器初始化校验失败：Fail2ban jail")
    assert message.endswith("请执行 sudo easy_x init --force 修复后重试")
    assert not host.paths.state_file.exists()


def test_init_claims_a_host_installed_before_the_marker_existed(tmp_path: Path) -> None:
    """A 0.1.1 host carries state.json and the ssh drop-in but no initialization marker."""
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE, ssh_port=22222)
    state = host.state_store.load_state()
    host.paths.host_init_marker_file.unlink()

    with pytest.raises(StateError, match="已存在 state.json"):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))
    with pytest.raises(UserInputError, match="以认领或修复"):
        host_init.run_init(host.container)

    claimed = host_init.run_init(host.container, ssh_port=22222)

    assert claimed.status == "initialized"
    assert claimed.marker.tcp_acceleration == state.tcp_acceleration
    assert claimed.marker.ssh_port == 22222
    assert host_init.require_initialized(host.container) == claimed.marker
    assert host_init.run_init(host.container, ssh_port=22222).status == "already_initialized"
    assert host.state_store.load_state().tcp_acceleration == state.tcp_acceleration
    assert lifecycle.apply_local(host.container).written_files
    assert 22 in host.runner.ufw_rules and 22222 in host.runner.ufw_rules


def test_init_keeps_every_sshd_port_reachable_and_jails_the_migrated_one(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)

    result = host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)

    jail = host.root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
    assert result.marker.ssh_port == 22222
    # The image's own Port 22 stays open and the drop-in port is added once, in sshd -T order.
    assert host.runner.ufw_rules == [22222, 22]
    assert "port = 22222" in jail.read_text(encoding="utf-8")


def test_install_refuses_a_sysctl_value_that_never_reached_the_runtime(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    host.runner.sysctl_runtime["net.ipv4.tcp_congestion_control"] = "cubic"

    with pytest.raises(
        ConfigError, match="sysctl 运行值 net.ipv4.tcp_congestion_control='cubic'"
    ):
        install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    assert not host.paths.state_file.exists()


def test_require_initialized_follows_ufw_on_an_upper_case_ipv6_value(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")
    defaults = host.root / "etc" / "default" / "ufw"
    defaults.write_text('IPV6="NO"\n', encoding="utf-8")

    assert host_init.require_initialized(host.container).tcp_acceleration == "bbr"

    defaults.write_text("IPV6=yes\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="IPv6"):
        host_init.require_initialized(host.container)


def test_require_initialized_accepts_a_lower_case_sshd_port_keyword(tmp_path: Path) -> None:
    """sshd keywords are case-insensitive, so a hand-edited ``port 22222`` still counts."""
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr", ssh_port=22222)
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.write_text("port 22222\n", encoding="utf-8")

    assert host_init.require_initialized(host.container).ssh_port == 22222


def test_cdn_traffic_sync_quarantines_a_corrupt_checkpoint_and_blocks(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    with pytest.raises(StateError, match="已按阻断处理"):
        traffic_guard.sync_cdn_traffic(host.container, host.state_store.load_state())

    quarantined = host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid")
    assert quarantined.read_text(encoding="utf-8") == "{truncated"
    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_apply_local_blocked_still_works_with_a_corrupt_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    lifecycle.apply_local(host.container, blocked=True)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked and usage.enforced
    assert host.paths.traffic_state_file.with_name("cdn-traffic.json.invalid").exists()


def test_apply_local_without_flags_fails_closed_on_a_corrupt_checkpoint(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text("{truncated", encoding="utf-8")

    lifecycle.apply_local(host.container)

    usage = traffic_guard.read_traffic_usage(host.container)
    assert usage is not None and usage.blocked
    xray = json.loads(host.paths.xray_config.read_text(encoding="utf-8"))
    assert [inbound["tag"] for inbound in xray["inbounds"]] == ["vless-reality-in"]


def test_purge_cloud_skips_transform_rules_when_the_token_lacks_permission(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    host.cloudflare.failures.add("transform_rules")

    report = cloud_purge.run_purge_cloud(
        host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
    )

    assert report.errors == ()
    assert any("Transform Rules" in entry for entry in report.skipped)


def test_uninstall_keeps_the_cdn_traffic_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":123,'
        '"last_uplink":0,"last_downlink":0,"blocked":false,"enforced":true}\n',
        encoding="utf-8",
    )

    uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert host.paths.traffic_state_file.exists()


def test_install_refuses_a_zone_apex_node_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="Zone 顶点"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, cf_node_domain="example.com"),
        )


def test_install_refuses_a_zone_apex_direct_domain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError, match="Zone 顶点"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFRONT, direct_domain="example.com"),
        )


def test_init_requires_an_explicit_mode_after_a_half_finished_run(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text("{}", encoding="utf-8")

    with pytest.raises(UserInputError, match="未显式指定 TCP 加速模式"):
        host_init.run_init(host.container)

    assert not host.paths.host_init_marker_file.exists()


def test_apply_local_fails_acceptance_when_the_certificate_lineage_is_gone(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.certbot.lineages.clear()

    with pytest.raises(VerificationError, match="origin_tls_fingerprint"):
        lifecycle.apply_local(host.container)


def test_apply_cloud_reports_an_unreadable_cf_token_file(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    (host.paths.etc_dir / "cloudflare.token").write_bytes(b"\xff\xfe\x00")

    with pytest.raises(ConfigError, match="Token 文件无法读取"):
        lifecycle.apply_cloud(host.container)


def test_install_auto_initializes_uninitialized_host_and_surfaces_skyline_warning(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    skyline = _Skyline(
        "pending_reboot", host.root / "etc" / "sysctl.d" / "99-easy_x.conf", host.runner
    )
    host.container = replace(host.container, skyline=skyline)  # type: ignore[arg-type]
    host.runner.listen_ports = set(required_listen_ports(ProtocolId.REALITY_CLOUDFLARE))

    result = install.run_install(host.container, _request(ProtocolId.REALITY_CLOUDFLARE))

    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "skyline"
    assert any("重启" in warning and "tcp-resume" in warning for warning in result.warnings)
    assert result.state.tcp_acceleration == "skyline"
    assert host.paths.state_file.exists()


def test_install_rejects_conflicting_init_options_on_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host_init.run_init(host.container, tcp_acceleration="bbr")

    with pytest.raises(UserInputError, match="已固定 TCP 加速模式"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, tcp_acceleration="skyline"),
        )

    with pytest.raises(UserInputError, match="SSH 端口参数与现有标记不一致") as excinfo:
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, ssh_port=22222),
        )

    assert "--force" not in str(excinfo.value)
    assert not host.paths.state_file.exists()
