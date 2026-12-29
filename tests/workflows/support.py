"""End-to-end workflow tests with fake ports, a fake host root and isolated tmp paths."""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from easy_x.adapters._common import TCP_TUNING_SETTINGS
from easy_x.adapters.core_installer import ArchName, CoreInstallResult, CoreName
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.host_init import _PORT_LINE_RE
from easy_x.adapters.lock import FlockLockProvider
from easy_x.domain.constants import (
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_LOCAL_XRAY_API,
)
from easy_x.domain.errors import (
    CloudApiError,
    ExternalCommandError,
)
from easy_x.domain.models import (
    InstallProgress,
    SecretStr,
    SubscriptionConfig,
)
from easy_x.domain.rulesets import MIRROR_DIR_NAME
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


_RESUME_UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"

_CAMOUFLAGE_BYTES = b"<html>custom camouflage</html>\n"

_XRAY_KEYPAIR_STDOUT = f"PrivateKey: {'A' * 43}\nPassword: {'B' * 43}\nHash32: {'C' * 43}\n"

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

    def list_dir(self, path: Path) -> tuple[str, ...]:
        # 虚拟路径表里的伪文件不在真实磁盘上，枚举时按直接子项一并计入。
        names = set(self._real.list_dir(path))
        names.update(entry.name for entry in self.virtual if entry.parent == path)
        return tuple(sorted(names))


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
        sshd_config: Path,
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.timeouts: list[float | None] = []
        self.active: set[str] = set()
        self.enabled: set[str] = set()
        self.fail_matches: list[str] = []
        # 只让命中的下一次调用失败，用来注入瞬时故障（重试后自愈）。
        self.fail_once_matches: list[str] = []
        self.listen_ports: set[int] = set()
        # Xray 单元的 InvocationID：同一进程内不变，重启后换成新值。
        self.invocation_id = "inv-1"
        # `xray api statsquery` 的每用户累计计数器：email → (uplink, downlink)。
        self.user_counters: dict[str, tuple[int, int]] = {}
        # 服务重启后监听是异步的：模拟 Caddy 还要被抽样 N 次才真正监听它的端口。
        self.caddy_bind_lag_samples = 0
        self.uplink_bytes = 1000
        self.downlink_bytes = 1000
        self.ufw_active = False
        self.ufw_rules: list[int] = []
        self.ufw_denies: list[int] = []
        # 带来源限制或自定义注释的规则：(port, action, source, comment)。
        self.ufw_scoped_rules: list[tuple[int, str, str, str]] = []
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
        self._sshd_config = sshd_config

    def _base_ports(self) -> tuple[int, ...]:
        """``Port`` lines the image's own ``sshd_config`` asks for.

        Reading the file (isn't the knob) keeps the double honest: easy_x comments those
        lines out when it migrates, and sshd must then stop reporting them.
        """
        if not self._sshd_config.exists():
            return self.sshd_base_ports
        return tuple(
            int(match.group(1))
            for match in _PORT_LINE_RE.finditer(self._sshd_config.read_text(encoding="utf-8"))
        )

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
        self.timeouts.append(timeout)
        key = " ".join(args)
        for match in list(self.fail_once_matches):
            if match in key:
                self.fail_once_matches.remove(match)
                return CommandResult(1, "", "injected transient failure")
        if any(match in key for match in self.fail_matches):
            return CommandResult(1, "", "injected failure")
        if args[:3] == ("systemctl", "is-active", "--quiet"):
            return CommandResult(0 if args[3] in self.active else 3, "", "")
        if args[:4] == ("systemctl", "show", "-p", "LoadState"):
            installed = (self._unit_dir / args[-1]).exists()
            return CommandResult(0, "loaded\n" if installed else "not-found\n", "")
        if args[:4] == ("systemctl", "show", "-p", "InvocationID"):
            return CommandResult(0, f"{self.invocation_id}\n", "")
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
        if args[:2] in {("ss", "-ltnH"), ("ss", "-ltnpH")}:
            if self.caddy_bind_lag_samples:
                self.caddy_bind_lag_samples -= 1
                if self.caddy_bind_lag_samples == 0:
                    self.listen_ports.add(PORT_LOCAL_REALITY_CAMOUFLAGE)
            # sshd 按 drop-in 监听：真实主机 reload 后新端口会出现在 ss 里。
            # 配置里一个 Port 都没有时 sshd 回到内置默认的 22。
            sshd_ports = {*self._dropin_ports(), *self._base_ports()} or {_SSHD_DEFAULT_PORT}
            listing = ""
            for port in sorted({*self.listen_ports, *sshd_ports}):
                owner = "sshd" if port in sshd_ports else "easy-x-xray"
                suffix = f' users:(("{owner}",pid=1,fd=3))' if args[1] == "-ltnpH" else ""
                listing += f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:*{suffix}\n"
            return CommandResult(0, listing, "")
        if args[:2] == ("sshd", "-T"):
            ports = [*self._dropin_ports(), *self._base_ports()] or [_SSHD_DEFAULT_PORT]
            return CommandResult(0, "".join(f"port {port}\n" for port in dict.fromkeys(ports)), "")
        if args[:3] == ("ufw", "status", "verbose"):
            state = "active" if self.ufw_active else "inactive"
            return CommandResult(0, f"Status: {state}\n", "")
        if args[:3] == ("ufw", "status", "numbered"):
            if not self.ufw_active:
                return CommandResult(0, "Status: inactive\n", "")
            # DENY 排在最前（UFW 按顺序匹配）；旧端口被就地替换后不再出现在 ALLOW 里。
            rows: list[tuple[int, str, str, str]] = [
                *((port, "DENY", "Anywhere", "easy_x-managed") for port in self.ufw_denies),
                *((port, "ALLOW", "Anywhere", "easy_x-managed") for port in self.ufw_rules),
                *self.ufw_scoped_rules,
                *(
                    (port, "ALLOW", "10.0.0.0/8", "")
                    for port in sorted(self.ufw_third_party_allows)
                ),
            ]
            body = "".join(
                f"[{index}] {port}/tcp {action} IN {source}{f'  # {comment}' if comment else ''}\n"
                for index, (port, action, source, comment) in enumerate(rows, start=1)
            )
            return CommandResult(0, f"Status: active\n\n{body}", "")
        if args[:3] == ("ufw", "--force", "enable"):
            self.ufw_active = True
            return CommandResult(0, "", "")
        if args[0] == "ufw" and args[1:2] == ("allow",):
            if len(args) >= 8 and args[2] == "from":
                source = args[3]
                port = int(args[7])
                comment = args[args.index("comment") + 1] if "comment" in args else ""
                self.ufw_scoped_rules = [
                    entry
                    for entry in self.ufw_scoped_rules
                    if not (entry[0] == port and entry[1] == "DENY" and entry[2] == source)
                ]
                record = (port, "ALLOW", source, comment)
                if record not in self.ufw_scoped_rules:
                    self.ufw_scoped_rules.append(record)
                return CommandResult(0, "", "")
            port = int(args[2].split("/")[0])
            if port not in self.ufw_rules:
                self.ufw_rules.append(port)
            self.ufw_denies = [denied for denied in self.ufw_denies if denied != port]
            return CommandResult(0, "", "")
        if args[0] == "ufw" and args[1:2] == ("deny",):
            if len(args) >= 8 and args[2] == "from":
                source = args[3]
                port = int(args[7])
                comment = args[args.index("comment") + 1] if "comment" in args else ""
                self.ufw_scoped_rules = [
                    entry
                    for entry in self.ufw_scoped_rules
                    if not (entry[0] == port and entry[1] == "ALLOW" and entry[2] == source)
                ]
                record = (port, "DENY", source, comment)
                if record not in self.ufw_scoped_rules:
                    self.ufw_scoped_rules.append(record)
                return CommandResult(0, "Rule updated\n", "")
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
            idx = number - 1
            if idx < len(self.ufw_denies):
                self.ufw_denies.pop(idx)
            elif idx < len(self.ufw_denies) + len(self.ufw_rules):
                self.ufw_rules.pop(idx - len(self.ufw_denies))
            elif idx < len(self.ufw_denies) + len(self.ufw_rules) + len(self.ufw_scoped_rules):
                self.ufw_scoped_rules.pop(idx - len(self.ufw_denies) - len(self.ufw_rules))
            else:
                third = sorted(self.ufw_third_party_allows)
                offset = (
                    idx - len(self.ufw_denies) - len(self.ufw_rules) - len(self.ufw_scoped_rules)
                )
                if 0 <= offset < len(third):
                    self.ufw_third_party_allows.discard(third[offset])
            return CommandResult(0, "", "")
        if args[0] == "ufw":
            return CommandResult(0, "", "")
        if args[0] == "swapon":
            swaps = self._store.virtual[Path("/proc/swaps")]
            self._store.virtual[Path("/proc/swaps")] = f"{swaps}/swapfile file 1572864 0 -2\n"
            return CommandResult(0, "", "")
        if args[:2] in {("sysctl", "--system"), ("sysctl", "-p")}:
            target = (
                Path(args[2])
                if args[:2] == ("sysctl", "-p") and len(args) >= 3
                else self._sysctl_file
            )
            if target.exists():
                text = target.read_text(encoding="utf-8")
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
            return CommandResult(0, _XRAY_KEYPAIR_STDOUT, "")
        if binary == "xray" and args[1:3] == ("api", "statsquery"):
            return CommandResult(0, self._statsquery_document(), "")
        return CommandResult(0, "", "")

    def count(self, *prefix: str) -> int:
        return sum(1 for call in self.calls if call[: len(prefix)] == prefix)

    def timeout_for(self, *prefix: str) -> float | None:
        """Runner timeout of the first command starting with ``prefix``."""
        for call, call_timeout in zip(self.calls, self.timeouts, strict=True):
            if call[: len(prefix)] == prefix:
                return call_timeout
        raise AssertionError(f"no call starts with {prefix}")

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

    def _statsquery_document(self) -> str:
        """``xray api statsquery`` 的 JSON：每个用户上下行各一条累计计数器。"""
        stat = [
            {"name": f"user>>>{email}>>>traffic>>>{direction}", "value": str(value)}
            for email, counters in sorted(self.user_counters.items())
            for direction, value in zip(("uplink", "downlink"), counters, strict=True)
        ]
        return json.dumps({"stat": stat})

    def _sync_proxy_ports(self, unit: str) -> None:
        """Mirror a successful proxy activation onto the loopback CDN listener."""
        config_path = {"easy_x-xray.service": self._xray_config}.get(unit)
        if config_path is None or not config_path.exists():
            return
        config = json.loads(config_path.read_text(encoding="utf-8"))
        tags = [inbound.get("tag") for inbound in config.get("inbounds", [])]
        if "vless-cdn-in" in tags:
            self.listen_ports.add(PORT_LOCAL_CDN_BACKEND)
        else:
            self.listen_ports.discard(PORT_LOCAL_CDN_BACKEND)
        # 简易 api 块启用时 Xray 会立刻绑上本地 StatsService 口。
        if "api" in config:
            self.listen_ports.add(PORT_LOCAL_XRAY_API)
        else:
            self.listen_ports.discard(PORT_LOCAL_XRAY_API)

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
        self.requests: list[tuple[str, str, Mapping[str, str] | None]] = []
        self._store = store
        self._root = root
        self.override: Mapping[str, int] | None = None
        self.camouflage_body: bytes | None = None
        self.ruleset_body = self._RULE_SET_BODY

    _RULE_SET_BODY = b"\x28\xb5\x2f\xfd" + b"easy-x-test-ruleset"

    _SUB_MAP_HEADER = "map {query.token} {easy_x_sub_user} {"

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
        self.requests.append((method, url, headers))
        override = self.override or {}
        for fragment, status in override.items():
            if fragment in url:
                return HttpResponse(status=status, headers={}, body=b"")
        if "token=invalid" in url:
            return HttpResponse(status=403, headers={"X-Robots-Tag": "noindex"}, body=b"denied")
        if "/__easy_x_404_check__" in url:
            return HttpResponse(status=404, headers={}, body=b"missing")
        if "meta-rules-dat" in url or "anti-ad.net/mihomo.mrs" in url:
            return HttpResponse(status=200, headers={}, body=self.ruleset_body)
        if "/subscribe?token=" in url:
            bundle = self._published_bundle(url)
            if bundle is not None:
                return HttpResponse(
                    status=200,
                    headers={"Content-Type": "application/octet-stream"},
                    body=bundle,
                    final_url=url,
                )
            return HttpResponse(status=403, headers={"X-Robots-Tag": "noindex"}, body=b"denied")
        return HttpResponse(status=200, headers={}, body=self._camouflage())

    def _published_bundle(self, url: str) -> bytes | None:
        """The per-user bundle the published Caddy `map` routes this query token to."""
        token = parse_qs(urlparse(url).query).get("token", [""])[0]
        username = self._token_usernames().get(token)
        if username is None:
            return None
        bundle = PathLayout.for_root(self._root).user_subscriptions_dir / username / "base64.txt"
        return self._store.read_bytes(bundle) if self._store.exists(bundle) else None

    def _token_usernames(self) -> dict[str, str]:
        """``map {query.token} {easy_x_sub_user}`` of the Caddyfile Caddy is serving."""
        caddyfile = PathLayout.for_root(self._root).caddy_config
        if not self._store.exists(caddyfile):
            return {}
        lines = self._store.read_text(caddyfile).splitlines()
        opened = next(
            (index for index, line in enumerate(lines) if self._SUB_MAP_HEADER in line), None
        )
        if opened is None:
            return {}
        entries: dict[str, str] = {}
        for line in lines[opened + 1 :]:
            fields = line.split()
            if fields == ["}"]:
                break
            if len(fields) == 2 and fields[0] != "default":
                entries[fields[0]] = fields[1]
        return entries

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
        self.ns_delegations: list[tuple[str, tuple[str, ...]]] = []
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


class _CloudFront:
    """AwsCloudFrontGateway double with one canned distribution per alias."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.distributions: dict[str, CloudFrontDistribution] = {}
        self.deleted: list[str] = []
        self.failures: set[str] = set()
        self.orphan_web_acls: tuple[str, ...] = ()
        self.orphan_web_acl_errors: tuple[str, ...] = ()
        self.orphan_waf_scopes: list[tuple[str, ...] | None] = []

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
        dist_id = f"E{alias.upper()[:8]}"
        distribution = CloudFrontDistribution(
            distribution_id=dist_id,
            domain_name=f"d{alias}.cloudfront.net",
            status="Deployed",
            enabled=True,
            aliases=(alias,),
            origin_domain=origin_domain,
            acm_certificate_arn=acm_certificate_arn,
            comment="easy_x-managed",
            arn=f"arn:aws:cloudfront::123456789012:distribution/{dist_id}",
            web_acl_arn=(
                "arn:aws:wafv2:us-east-1:123456789012:global/webacl/"
                f"easy-x-{alias.replace('.', '-')}/waf-1"
            ),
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

    def ensure_cli_version(
        self, *, follow_latest: bool = False, on_step: Callable[[str], None] | None = None
    ) -> str:
        if "cli_version" in self.failures:
            raise CloudApiError("injected cli version failure")
        self.calls.append(f"ensure_cli_version:{follow_latest}")
        if on_step is not None:
            on_step("已完成：AWS CLI v2 就绪（aws-cli/2.36.12）")
        return "aws-cli/2.36.12"

    def ensure_free_plan_subscription(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        distribution_arn: str,
        web_acl_arn: str,
    ) -> None:
        assert distribution_arn and web_acl_arn
        if "free_plan" in self.failures:
            raise CloudApiError("injected free plan failure")
        self.calls.append(f"free_plan:{distribution_arn}")

    def delete_distribution(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> None:
        if "distribution" in self.failures:
            raise CloudApiError("injected distribution failure")
        self.calls.append(f"delete_distribution:{distribution_id}")
        self.distributions.pop(distribution_id, None)
        self.deleted.append(distribution_id)

    def delete_orphan_web_acls(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        scope: Sequence[str] | None = None,
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        self.calls.append("delete_orphan_web_acls")
        self.orphan_waf_scopes.append(None if scope is None else tuple(scope))
        if "waf" in self.failures:
            raise CloudApiError("injected waf failure")
        if "waf_denied" in self.failures:
            raise CloudApiError(
                "aws wafv2 list-web-acls failed: exit 254: An error occurred "
                "(AccessDenied) when calling the ListWebACLs operation"
            )
        return self.orphan_web_acls, self.orphan_web_acl_errors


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
        return self._install("caddy", arch, default_version="2.11.9")

    def install_xray(self, *, arch: str, version: str | None = None) -> CoreInstallResult:
        return self._install("xray", arch, version=version, default_version="26.11.9")

    def _install(
        self,
        core: CoreName,
        arch: str,
        *,
        default_version: str,
        version: str | None = None,
    ) -> CoreInstallResult:
        self.calls.append(core if version is None else f"{core}:{version}")
        if core in self.fail_on:
            raise ExternalCommandError(f"injected {core} install failure")
        binary = self._etc / core / core
        self._store.write_atomic(binary, b"binary", mode=0o755)
        resolved_arch: ArchName = "arm64" if arch == "arm64" else "amd64"
        resolved_version = default_version if version is None else version.removeprefix("v")
        return CoreInstallResult(core, resolved_version, binary, resolved_arch)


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


class _Host:
    """Everything one isolated end-to-end run needs."""

    def __init__(self, root: Path) -> None:
        self.paths = PathLayout.for_root(root)
        self.root = root
        # 真机上镜像自带一行未注释的 Port 22：适配器需要能在文件里把它注释掉。
        sshd_config = root / "etc" / "ssh" / "sshd_config"
        sshd_config.parent.mkdir(parents=True, exist_ok=True)
        sshd_config.write_text("Port 22\n", encoding="utf-8")
        self.store = _Store()
        self.runner = _Runner(
            self.paths.systemd_dir,
            self.paths.xray_config,
            root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf",
            store=self.store,
            sysctl_file=root / "etc" / "sysctl.d" / "99-easy_x.conf",
            ufw_defaults=root / "etc" / "default" / "ufw",
            sshd_config=root / "etc" / "ssh" / "sshd_config",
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
    if spec.direct_reality:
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
    """Every published subscription product, relative to the subscription directory.

    订阅产物按户落在 ``users/<username_lower>/`` 下，规则集镜像 ``ruleset/`` 不算订阅产物。
    """
    directory = host.paths.subscription_dir
    if not directory.exists():
        return []
    products: list[str] = []
    for path in directory.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(directory)
        if relative.parts[0] != MIRROR_DIR_NAME:
            products.append(relative.as_posix())
    return sorted(products)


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

    def install_and_enable(self, arch: str, *, on_step: Callable[[str], None] | None = None) -> str:
        self.archs.append(arch)
        self._write_tuning()
        return self.outcome

    def ensure_applied(self, arch: str, *, on_step: Callable[[str], None] | None = None) -> str:
        self.archs.append(arch)
        self.applied = True
        self.got_on_step = on_step is not None
        self._write_tuning()
        return self.outcome

    def _write_tuning(self) -> None:
        if self._sysctl_file is None:
            return
        self._sysctl_file.parent.mkdir(parents=True, exist_ok=True)
        self._sysctl_file.write_text("\n".join(TCP_TUNING_SETTINGS) + "\n", encoding="utf-8")
        # The real manager applies its drop-in right away; only then do the sysctl
        # runtime values match the file again.
        if self._runner is not None:
            self._runner.run(["sysctl", "-p", str(self._sysctl_file)])
