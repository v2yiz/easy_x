"""End-to-end workflow tests with fake ports, a fake host root and isolated tmp paths."""




import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from easy_x.adapters._common import TCP_TUNING_SETTINGS
from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.lock import FlockLockProvider
from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
)
from easy_x.domain.errors import (
    CloudApiError,
    ExternalCommandError,
    ValidationError,
)
from easy_x.domain.gcore_ip_pool import TcpProbeSample
from easy_x.domain.models import (
    InstallProgress,
    SecretStr,
    SubscriptionConfig,
)
from easy_x.domain.topology import ProtocolId, get_topology, required_listen_ports
from easy_x.paths import PathLayout
from easy_x.ports.cloud import (
    AcmCertificateSummary,
    CertbotCertInfo,
    CloudFrontDistribution,
    DnsRecord,
    GcoreCdnResource,
    GcoreEdgeCertState,
    GcoreEdgeCertStatus,
    GcoreOriginGroup,
    GcoreOriginIpList,
    GcoreWaitResult,
    ZoneSettingsSnapshot,
)
from easy_x.ports.probe import GlobalpingQuota, TcpProbeRequest
from easy_x.ports.system import CommandResult, HttpResponse
from easy_x.workflows import (
    host_init,
    install,
)
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

_TEMPLATES = Path(__file__).resolve().parents[2] / "src" / "easy_x" / "templates"

_CF_TOKEN = "cf-token-abcdefghijklmnopqrst"

_OWNER_TOKEN = "owner-token-1234"

_ALICE_TOKEN = "alice-token-1234"

_BOB_TOKEN = "bob-token-12345"

_AWS_KEY = "AKIAVAPNELVJJ9335XY"

_AWS_SECRET = "aws-secret-value-do-not-persist"

_GCORE_TOKEN = "gcore-token-2026-abcdef"

_GLOBALPING_TOKEN = "globalping-token-2026"

_ACCOUNT_CNAME = "cl-test.gcdn.co"

_RESUME_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"

_CAMOUFLAGE_BYTES = b"<html>custom camouflage</html>\n"

_REALITY_STDOUT = f"PrivateKey: {'A' * 43}\nPassword: {'B' * 43}\nHash32: {'c' * 8}\n"

_FINGERPRINT = "ab" * 32

_GIB = 1024**3

_SSHD_DEFAULT_PORT = 22

"""End-to-end workflow tests with fake ports, a fake host root and isolated tmp paths."""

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
        ufw_defaults: Path,
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.active: set[str] = set()
        self.enabled: set[str] = set()
        self.fail_matches: list[str] = []
        self.listen_ports: set[int] = set()
        # 服务重启后监听是异步的：模拟 Caddy 还要被抽样 N 次才真正监听它的端口。
        self.caddy_bind_lag_samples = 0
        self.uplink_bytes = 1000
        self.downlink_bytes = 1000
        self.ufw_active = False
        self.ufw_rules: list[int] = []
        self.ufw_denies: list[int] = []
        # 第三方规则（带源地址限制）无法被 `ufw deny <port>/tcp` 就地替掉。
        self.ufw_third_party_allows: set[int] = set()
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
        self._ufw_defaults = ufw_defaults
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
            if self.caddy_bind_lag_samples:
                self.listen_ports.discard(PORT_LOCAL_REALITY_CAMOUFLAGE)
            return CommandResult(0, "", "")
        if args[:3] == ("iptables", "-t", "mangle") and "easy_x-cdn" in args:
            if "-L" in args:
                return CommandResult(0, self._mangle_listing(), "")
            return CommandResult(0, "", "")
        if args[0] == "iptables":
            return CommandResult(0, "", "")
        if args[:2] == ("ss", "-ltnH"):
            if self.caddy_bind_lag_samples:
                self.caddy_bind_lag_samples -= 1
                if self.caddy_bind_lag_samples == 0:
                    self.listen_ports.add(PORT_LOCAL_REALITY_CAMOUFLAGE)
            # sshd 按 drop-in 监听：真实主机 reload 后新端口会出现在 ss 里。
            listening = {*self.listen_ports, *self._dropin_ports(), *self.sshd_base_ports}
            listing = "".join(
                f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:*\n" for port in sorted(listening)
            )
            return CommandResult(0, listing, "")
        if args[:2] == ("sshd", "-T"):
            ports = [*self._dropin_ports(), *self.sshd_base_ports]
            return CommandResult(0, "".join(f"port {port}\n" for port in dict.fromkeys(ports)), "")
        if args[:3] == ("ufw", "status", "verbose"):
            state = "active" if self.ufw_active else "inactive"
            return CommandResult(0, f"Status: {state}\n", "")
        if args[:3] == ("ufw", "status", "numbered"):
            # DENY 排在最前（UFW 按顺序匹配）；旧端口被就地替换后不再出现在 ALLOW 里。
            listing = "".join(
                f"[{index}] {port}/tcp DENY IN Anywhere  # easy_x-managed\n"
                for index, port in enumerate(self.ufw_denies, start=1)
            ) + "".join(
                f"[{index}] {port}/tcp ALLOW IN Anywhere  # easy_x-managed\n"
                for index, port in enumerate(
                    self.ufw_rules, start=len(self.ufw_denies) + 1
                )
            ) + "".join(
                f"[{index}] {port}/tcp ALLOW IN 10.0.0.0/8\n"
                for index, port in enumerate(
                    sorted(self.ufw_third_party_allows),
                    start=len(self.ufw_denies) + len(self.ufw_rules) + 1,
                )
            )
            return CommandResult(0, listing, "")
        if args[:3] == ("ufw", "--force", "enable"):
            self.ufw_active = True
            return CommandResult(0, "", "")
        if args[0] == "ufw" and args[1:2] == ("allow",):
            port = int(args[2].split("/")[0])
            if port not in self.ufw_rules:
                self.ufw_rules.append(port)
            self.ufw_denies = [denied for denied in self.ufw_denies if denied != port]
            return CommandResult(0, "", "")
        if args[0] == "ufw" and args[1:2] == ("deny",):
            port = int(args[2].split("/")[0])
            # 真实 ufw：与某条规则只差动作时就地替换，替换不到时追加。
            if port in self.ufw_rules:
                self.ufw_rules.remove(port)
            if port not in self.ufw_denies:
                self.ufw_denies.append(port)
            return CommandResult(0, "Rule updated\n", "")
        if args[1:4] == ("insert", "1", "deny"):
            port = int(args[4].split("/")[0])
            if port in self.ufw_rules or port in self.ufw_third_party_allows:
                # 真实 ufw 的拒绝插入：“Skipping inserting existing rule”，退出码仍是 0。
                return CommandResult(0, "Skipping inserting existing rule\n", "")
            if port not in self.ufw_denies:
                self.ufw_denies.insert(0, port)
            return CommandResult(0, "", "")
        if args[:2] == ("ufw", "default"):
            key = {
                "incoming": "DEFAULT_INPUT_POLICY",
                "outgoing": "DEFAULT_OUTPUT_POLICY",
                "routed": "DEFAULT_FORWARD_POLICY",
            }[args[3]]
            value = "DROP" if args[2] == "deny" else "ACCEPT"
            path = self._ufw_defaults
            lines = [
                line
                for line in self._store.read_text(path).splitlines()
                if not line.startswith(f"{key}=")
            ]
            lines.append(f'{key}="{value}"')
            self._store.write_atomic(path, ("\n".join(lines) + "\n").encode(), mode=0o644)
            return CommandResult(0, "", "")
        if args[:3] == ("ufw", "--force", "delete"):
            number = int(args[3])
            if number <= len(self.ufw_denies):
                self.ufw_denies.pop(number - 1)
            else:
                self.ufw_rules.pop(number - len(self.ufw_denies) - 1)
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
            # 内核把向量值按制表符打印（如 tcp_rmem），与 sysctl.d 文件里的写法不同。
            value = "\t".join(self.sysctl_runtime.get(args[2], "").split())
            return CommandResult(0, f"{value}\n", "")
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
        self.zones: tuple[tuple[str, str], ...] = (("zone-1", "example.com"),)

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        self.calls.append(f"verify:{zone_name}")
        return "zone-1"

    def list_active_zones(self, token: SecretStr) -> tuple[tuple[str, str], ...]:
        self.calls.append("list_zones")
        return self.zones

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
        confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    ) -> DnsRecord:
        # 归属冲突的接管路径由 CloudflareAdapter 的端到端用例覆盖，这里只接受形参。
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
        self.calls.append(f"ns_delegation:{name}")
        records = tuple(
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
        for record in records:
            self.records[record.name] = record
        return records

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

    def wait_distribution_deployed(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None:
        if "deploy" in self.failures:
            raise CloudApiError("injected deployment failure")
        self.calls.append(f"wait_deployed:{distribution_id}")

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
        self.sleeps: list[float] = []

    def now_utc(self) -> datetime:
        return self.now

    def monotonic(self) -> float:
        return 0.0

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


class _AdvancingClock(_Clock):
    """Clock double whose monotonic value advances on every sleep."""

    def __init__(self) -> None:
        super().__init__()
        self.monotonic_value = 0.0

    def monotonic(self) -> float:
        return self.monotonic_value

    def sleep(self, seconds: float) -> None:
        self.monotonic_value += seconds


class _Gcore:
    """GcoreGateway double with canned IDs and an optional never-ready wait."""

    def __init__(self, clock: _Clock) -> None:
        self.calls: list[str] = []
        self.deleted: list[str] = []
        self.resources: dict[int, GcoreCdnResource] = {}
        self.origin_groups: dict[int, GcoreOriginGroup] = {}
        self.issued_certs: set[int] = set()
        self.account_cname = _ACCOUNT_CNAME
        self.cert_id = 9001
        self.origin_ipv4_cidrs: tuple[str, ...] = ("203.0.113.0/24",)
        self.edge_ips: tuple[str, ...] = ()
        self.geofeed_csv = ""
        self.ready = True
        self.wait_attempts = 1
        # 模拟“控制台已删 CDN Resource、但证书与源站组还留着”的现场。
        self.already_deleted_resources: set[int] = set()
        # 覆盖 wait_edge_ready 报告的证书状态（默认按 ready 推导）。
        self.wait_cert_status: GcoreEdgeCertState | None = None
        # 依次返回的边缘证书状态；用完后回落到 ready 对应的默认值。
        self.cert_status_plan: list[GcoreEdgeCertState] = []
        self.waits: list[int] = []
        self.retries: list[int] = []
        self.clock = clock

    def verify_token_and_get_account_cname(self, token: SecretStr) -> str:
        self.calls.append("verify")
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
        if resource_id in self.already_deleted_resources or resource_id not in self.resources:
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
        fallback: GcoreEdgeCertState = "ACTIVE" if self.ready else "PENDING"
        status = self.cert_status_plan.pop(0) if self.cert_status_plan else fallback
        return GcoreEdgeCertStatus(
            cert_id=cert_id if cert_id is not None else self.cert_id,
            status=status,
            use_dns01_le_challenge=True,
            error_detail="" if status == "ACTIVE" else "edge issuing failed",
        )

    def retry_edge_le_certificate(
        self, token: SecretStr, resource_id: int, *, cert_id: int, user_cname: str
    ) -> GcoreEdgeCertStatus:
        self.issued_certs.add(cert_id)
        self.retries.append(cert_id)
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
        started = self.clock.monotonic()
        elapsed = 0.0
        self.waits.append(cert_id)
        status = "active" if self.ready else "processed"
        wait_cert_status = (
            self.wait_cert_status
            if self.wait_cert_status is not None
            else ("ACTIVE" if self.ready else "PENDING")
        )
        for attempt in range(1, self.wait_attempts + 1):
            if attempt > 1:
                self.clock.sleep(interval_seconds)
            elapsed = self.clock.monotonic() - started
            if on_progress is not None:
                on_progress(attempt, self.wait_attempts, elapsed, status)
        return GcoreWaitResult(
            ready=self.ready,
            elapsed_seconds=elapsed,
            attempts=self.wait_attempts,
            resource_status=status,
            cert_status=wait_cert_status,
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
        return self.edge_ips

    def fetch_geofeed_csv(self) -> str:
        return self.geofeed_csv


class _Globalping:
    """GlobalpingGateway double that spends credits and returns one sample per carrier."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.remaining: int | None = 500
        self.reset_seconds: int | None = None
        # 按调用顺序覆盖“本次提交后剩余额度”，模拟共享额度被动下降的真实跳变。
        self.remaining_plan: list[int] | None = None
        # 第 N 次调用（1 起）抛这个异常，模拟 429 或网络故障。
        self.fail_on_call: int | None = None
        self.error: Exception = CloudApiError(
            "globalping POST /measurements returned http 429"
        )

    def measure_tcp(
        self,
        request: TcpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        self.calls.append((request.target_ip, tuple(request.carrier_asns)))
        if self.fail_on_call is not None and len(self.calls) == self.fail_on_call:
            raise self.error
        cost = len(request.carrier_asns) * request.probe_limit_per_carrier
        plan = self.remaining_plan
        if plan is not None and len(self.calls) <= len(plan):
            self.remaining = plan[len(self.calls) - 1]
        elif self.remaining is not None:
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
            remaining=self.remaining, limit=500, reset_seconds=self.reset_seconds
        )


class _OriginIpSet:
    """OriginIpSetGateway double that records what would have been loaded."""

    def __init__(self) -> None:
        self.applied: list[tuple[str, str, tuple[str, ...]]] = []
        self.removed: list[str] = []
        self.snapshots: list[Path] = []
        self.count: int | None = None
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
        return self.count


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
            ufw_defaults=root / "etc" / "default" / "ufw",
        )
        self.http = _Http(self.store, root)
        self.cloudflare = _Cloudflare()
        self.cloudfront = _CloudFront()
        self.certbot = _Certbot()
        self.clock = _Clock()
        self.cores = _Cores(self.paths.etc_dir)
        self.gcore = _Gcore(self.clock)
        self.globalping = _Globalping()
        self.origin_ip_set = _OriginIpSet()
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
            gcore=self.gcore,
            globalping=self.globalping,
            origin_ip_set=self.origin_ip_set,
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
    spec = get_topology(protocol)
    payload: dict[str, object] = {
        "protocol": protocol,
        "vps_public_ipv4": "203.0.113.10",
        "cf_zone": "example.com",
        "cf_token": SecretStr(_CF_TOKEN),
        "sub_download_name": "main",
        "owner_token": SecretStr(_OWNER_TOKEN),
        "subscription_config": _subscription(),
    }
    payload["direct_domain"] = "direct.example.com"
    payload["direct_node_name"] = "direct-node"
    if spec.cdn_provider != "none":
        payload["cf_node_domain"] = "node.example.com"
        payload["cf_node_prefix"] = "edge"
    if spec.cdn_provider in {"cloudfront", "none"}:
        payload["subscription_domain"] = "sub.example.com"
    if spec.cdn_provider == "cloudfront":
        payload["cf_origin_domain"] = "origin.example.com"
        payload["aws_access_key_id"] = _AWS_KEY
        payload["aws_secret_access_key"] = SecretStr(_AWS_SECRET)
    if spec.cdn_provider == "gcore":
        payload["subscription_domain"] = "node.example.com"
        payload["cf_origin_domain"] = "origin.example.com"
        payload["gcore_api_token"] = SecretStr(_GCORE_TOKEN)
        payload["globalping_token"] = SecretStr(_GLOBALPING_TOKEN)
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

class _Skyline:
    """Skyline double reporting the outcome the workflow must react to."""

    def __init__(
        self, outcome: str, sysctl_file: Path | None = None, runner: _Runner | None = None
    ) -> None:
        self.outcome = outcome
        self.archs: list[str] = []
        self.applied = False
        self.got_on_step = False
        self._sysctl_file = sysctl_file
        self._runner = runner

    def install_and_enable(
        self, arch: str, *, on_step: Callable[[str], None] | None = None
    ) -> str:
        self.archs.append(arch)
        self._write_tuning()
        return self.outcome

    def ensure_applied(
        self, arch: str, *, on_step: Callable[[str], None] | None = None
    ) -> str:
        self.archs.append(arch)
        self.applied = True
        self.got_on_step = on_step is not None
        self._write_tuning()
        return self.outcome

    def _write_tuning(self) -> None:
        if self._sysctl_file is None:
            return
        self._sysctl_file.parent.mkdir(parents=True, exist_ok=True)
        self._sysctl_file.write_text(
            "\n".join(TCP_TUNING_SETTINGS) + "\n", encoding="utf-8"
        )
        # The real manager applies its drop-in right away; only then do the sysctl
        # runtime values match the file again.
        if self._runner is not None:
            self._runner.run(["sysctl", "--system"])
