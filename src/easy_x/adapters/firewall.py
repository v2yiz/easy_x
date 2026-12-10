"""UFW firewall management: snapshots, managed rules and Cloudflare origin ranges."""

import ipaddress
import json
import re
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from easy_x.adapters._common import run_checked, validate_port
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.ports.system import CommandRunner, FileStore

_ACTIONS = frozenset({"ALLOW", "DENY", "REJECT", "LIMIT"})
_ANYWHERE = "Anywhere"
_NUMBERED_PREFIX_RE = re.compile(r"^\[\s*(\d+)\]\s*")
_IPV6_LINE_RE = re.compile(r"^IPV6=.*$", re.MULTILINE)
_IPV6_VALUE_RE = re.compile(r"^IPV6=(\S*)\s*$", re.MULTILINE)
# `ufw status` 的 To 列里可能的端口写法：单端口、端口列表、端口区间，或 `Anywhere`。
_PORT_SPEC_RE = re.compile(
    r"(?:anywhere|\d{1,5}(?::\d{1,5})?(?:,\d{1,5}(?::\d{1,5})?)*)", re.IGNORECASE
)
# `(log)` / `(log-all)` 是 ufw 打在 From 列之后的标记，不属于来源文本。
_LOG_MARKERS = frozenset({"(log)", "(log-all)"})
_SNAPSHOT_SCHEMA_VERSION = 1


def _source_network(source: str) -> ipaddress.IPv4Network | None:
    """The network behind a parsed source string, or ``None`` for non-network text."""
    try:
        return ipaddress.IPv4Network(source)
    except ValueError:
        return None


@dataclass(frozen=True)
class _UfwRuleEntry:
    """One parsed IPv4 TCP IN rule from ``ufw status numbered``."""

    number: int
    port: int | None
    action: str
    source: str
    comment: str
    port_ranges: tuple[tuple[int, int], ...] = ()
    # To 列的 `on <iface>`：限定网卡的规则不构成全局放行（只在该网卡上生效）。
    interface: str | None = None
    # To 列的 `<dest> <port>`：限定目标地址的规则只对本机命中时才算放行。
    destination: str | None = None

    def covers_port(self, port: int) -> bool:
        """Whether this rule's To target covers ``port``."""
        return self.port == port or any(lo <= port <= hi for lo, hi in self.port_ranges)

    @property
    def is_global(self) -> bool:
        """Whether the rule applies to every interface and destination.

        Only a global rule can prove the public 443 allowlist is in place: a rule pinned
        to one interface or one destination keeps the traffic of every other one dropping.
        """
        return self.interface is None and self.destination is None

def _normalize_ipv4_cidr(raw: str) -> str:
    """Parse and canonicalize a strict IPv4 address or CIDR (rejects empty, Anywhere, IPv6)."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValidationError("cidr is not a valid IPv4 network")
    try:
        return str(ipaddress.IPv4Network(cleaned, strict=False))
    except ValueError:
        raise ValidationError("cidr is not a valid IPv4 network") from None


class UfwFirewallManager:
    """Owns the easy_x managed ufw rules and the pre-install snapshot."""

    def __init__(
        self,
        runner: CommandRunner,
        fs: FileStore,
        ufw_default_config: Path = Path("/etc/default/ufw"),
        rule_comment: str = "easy_x-managed",
    ) -> None:
        self._runner = runner
        self._fs = fs
        self._ufw_default_config = ufw_default_config
        self._rule_comment = rule_comment

    def disable_ipv6(self) -> None:
        """Persist the IPv6=no baseline in the ufw defaults file."""
        text = self._read_defaults()
        line = "IPV6=no"
        if _IPV6_LINE_RE.search(text):
            text = _IPV6_LINE_RE.sub(line, text, count=1)
        else:
            separator = "" if not text or text.endswith("\n") else "\n"
            text = f"{text}{separator}{line}\n"
        self._fs.write_atomic(self._ufw_default_config, text.encode("utf-8"), mode=0o644)

    def save_preinstall_snapshot(self, snapshot_path: Path) -> None:
        status = run_checked(self._runner, ["ufw", "status", "verbose"])
        match = _IPV6_VALUE_RE.search(self._read_defaults())
        snapshot = {
            "schema_version": _SNAPSHOT_SCHEMA_VERSION,
            "active": status.stdout.lstrip().startswith("Status: active"),
            "ufw_default_ipv6": match.group(1) if match is not None else None,
            "rules_text": status.stdout,
        }
        payload = json.dumps(snapshot, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self._fs.write_atomic(snapshot_path, payload, mode=0o600)

    def _read_numbered_status(self) -> tuple[str, list[_UfwRuleEntry]]:
        """Read ``ufw status numbered`` and return ``(state, tcp_in_entries)``.

        ``state`` is ``"active"``, ``"inactive"``, or ``"unknown"``. Parses single-port
        TCP IN IPv4 rules plus broad targets (``Anywhere``, comma port lists like
        ``80,443/tcp``, and port ranges like ``400:500/tcp``) for allowlist coverage
        checks, keeping the ``on <iface>`` and ``to <dest>`` narrowings on the entry.
        ``/udp`` and app profiles are skipped.
        """
        status = run_checked(self._runner, ["ufw", "status", "numbered"])
        header = status.stdout.lstrip()
        if header.startswith("Status: active"):
            state = "active"
        elif header.startswith("Status: inactive"):
            state = "inactive"
        else:
            state = "unknown"
        entries: list[_UfwRuleEntry] = []
        for line in status.stdout.splitlines():
            stripped = line.strip()
            numbered = _NUMBERED_PREFIX_RE.match(stripped)
            if numbered is None:
                continue
            tokens = stripped[numbered.end() :].split()
            action_index = next(
                (index for index, token in enumerate(tokens) if token in _ACTIONS), None
            )
            if action_index is None or action_index + 1 >= len(tokens):
                continue
            if tokens[action_index + 1] != "IN":
                continue
            target = " ".join(tokens[:action_index])
            remaining = [
                token for token in tokens[action_index + 2 :] if token not in _LOG_MARKERS
            ]
            marker = remaining.index("#") if "#" in remaining else None
            raw_source = " ".join(remaining if marker is None else remaining[:marker]).strip()
            comment = "" if marker is None else " ".join(remaining[marker + 1 :]).strip()
            if "(v6)" in target or "(v6)" in raw_source:
                continue
            # To 列可能是 `443`、`443/tcp`、`443/tcp on eth0`、`<dest> 443/tcp`、
            # `80,443/tcp` 或 `400:500/tcp`：先拆 `on <iface>`，再拆目标地址与端口，
            # 最后按 `/tcp` 判协议。目标地址与网卡都必须保留，否则限定规则会被当成全局放行。
            location, _, interface = target.partition(" on ")
            head, separator, tail = location.rpartition(" ")
            spec = tail if separator else location
            # 目标地址可能自带 `/`（CIDR）：先整体当地址判；再按最后一个 `/` 切协议后缀
            # （`to <cidr>` 的 To 列是 `203.0.113.0/24/tcp`，按第一个 `/` 切会误判）。
            destination_text: str | None = head if separator else ""
            if _source_network(spec) is not None:
                # `to <ip>` / `to <cidr>`：目标限定且不限端口。
                destination_text, spec = spec, "Anywhere"
            raw_port, slash, protocol = spec.rpartition("/")
            if not slash:
                raw_port, protocol = spec, ""
            if protocol and protocol.split()[:1] != ["tcp"]:
                continue
            if _PORT_SPEC_RE.fullmatch(raw_port) is None:
                if _source_network(raw_port) is None:
                    continue  # app profile（如 `Nginx Full`）等无法归一的形状
                destination_text, raw_port = raw_port, "Anywhere"
            destination: str | None = None
            if destination_text:
                try:
                    destination = _normalize_ipv4_cidr(destination_text)
                except ValidationError:
                    continue
            port: int | None = None
            port_ranges: tuple[tuple[int, int], ...] = ()
            if raw_port.lower() == "anywhere":
                port_ranges = ((1, 65535),)
            if raw_port.isdigit() and 1 <= int(raw_port) <= 65535:
                port = int(raw_port)
            if port is None and not port_ranges and ("," in raw_port or ":" in raw_port):
                parts = [part.partition(":") for part in raw_port.split(",")]
                parsed = [
                    (int(lo), int(hi if sep else lo))
                    for lo, sep, hi in parts
                    if lo.isdigit()
                    and (hi if sep else lo).isdigit()
                    and 1 <= int(lo) <= int(hi if sep else lo) <= 65535
                ]
                port_ranges = tuple(parsed) if len(parsed) == len(parts) else ()
            if port is None and not port_ranges:
                continue
            cleaned_source = raw_source.split(" on ", 1)[0].strip()
            if not cleaned_source or cleaned_source.lower() == "anywhere":
                source = _ANYWHERE
            else:
                try:
                    source = _normalize_ipv4_cidr(cleaned_source)
                except ValidationError:
                    source = cleaned_source
            entries.append(
                _UfwRuleEntry(
                    number=int(numbered.group(1)),
                    port=port,
                    action=tokens[action_index],
                    source=source,
                    comment=comment,
                    port_ranges=port_ranges,
                    interface=interface.strip() or None,
                    destination=destination,
                )
            )
        return state, entries

    def _require_active_numbered_status(self, port: int) -> list[_UfwRuleEntry]:
        """Return numbered TCP IN entries or fail closed unless UFW reports active."""
        state, entries = self._read_numbered_status()
        if state == "inactive":
            raise ConfigError(
                f"UFW 未启用，{port} 白名单未生效，"
                "请先执行 sudo easy_x init --force（或 sudo ufw --force enable）"
            )
        if state != "active":
            raise ConfigError(
                f"无法识别 ufw status numbered 状态头，无法确认端口 {port} 白名单是否生效"
            )
        return entries

    def _rule_entries(self) -> list[_UfwRuleEntry]:
        """Every numbered IPv4 TCP IN rule from ``ufw status numbered``."""
        return self._read_numbered_status()[1]

    def managed_allow_ports(self) -> set[int]:
        """Every TCP port that carries an easy_x-managed ALLOW IN rule.

        ``/udp`` rules are ignored, so a stray `22/udp ALLOW` never looks like the
        managed TCP allow rule the SSH port migration re-checks.
        """
        return {
            entry.port
            for entry in self._rule_entries()
            if entry.port is not None
            and entry.action == "ALLOW"
            and entry.comment == self._rule_comment
        }

    def allow_sources(self, port: int) -> set[str]:
        """Every source with a *global* ALLOW IN rule on ``port`` (any comment).

        Interface- or destination-scoped allows are excluded on purpose: they keep the
        traffic of every other interface/destination dropping, so treating them as proof
        would skip writing the global allowlist rule and silently black-hole CDN traffic.
        """
        validate_port(port)
        return {
            entry.source
            for entry in self._rule_entries()
            if entry.port == port and entry.action == "ALLOW" and entry.is_global
        }

    def managed_deny_ports(self) -> set[int]:
        """Every TCP port that carries an easy_x-managed DENY IN rule (``/udp`` ignored)."""
        return {
            entry.port
            for entry in self._rule_entries()
            if entry.port is not None
            and entry.action == "DENY"
            and entry.comment == self._rule_comment
        }

    def open_ports(self) -> set[int]:
        """Every TCP port that any IN rule still keeps open (``LIMIT`` allows too).

        Only TCP counts: a UDP-only allow (`443/udp`) does not keep the TCP port open.
        """
        return {
            entry.port
            for entry in self._rule_entries()
            if entry.port is not None and entry.action in {"ALLOW", "LIMIT"}
        }

    def _port_rule_argv(self, action: str, port: int, from_cidr: str | None) -> list[str]:
        """Build the ufw argv for one managed TCP port allow/deny rule."""
        validate_port(port)
        if from_cidr is None:
            return ["ufw", action, f"{port}/tcp", "comment", self._rule_comment]
        cidr = _normalize_ipv4_cidr(from_cidr)
        return [
            "ufw",
            action,
            "from",
            cidr,
            "to",
            "any",
            "port",
            str(port),
            "proto",
            "tcp",
            "comment",
            self._rule_comment,
        ]

    def deny_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        """Close one port (or one source CIDR on that port); replaces a matching ALLOW.

        ``ufw insert`` cannot do this: when a rule already matches except for its action
        (exactly the old port's ALLOW), ufw prints "Skipping inserting existing rule" and
        exits 0 without writing anything, silently leaving the port open.
        """
        run_checked(self._runner, self._port_rule_argv("deny", port, from_cidr))

    def delete_stale_rules(
        self,
        *,
        reserved_ports: Collection[int] = (),
        only_port: int | None = None,
        include_deny: bool = False,
        exclude_sources: Collection[str] = (),
    ) -> None:
        """Delete matching easy_x rules by ufw rule number, one re-read rule at a time.

        ``exclude_sources`` applies only to ``ALLOW`` rules: managed ``DENY`` rules are
        always removed when ``include_deny=True`` so stale denies never shadow an allowlist.

        The numbered list is re-read before every delete: easy_x ships ``banaction = ufw``
        and a fail2ban ban runs ``ufw insert 1``, which shifts every existing number by one
        while a 15-rule mode-2 teardown is running. Deleting from a single snapshot could
        then hit an unrelated rule (the SSH allow), so the number is always resolved from
        the current listing and the loop is bounded by the first pass's match count.
        """
        excluded = {_normalize_ipv4_cidr(src) for src in exclude_sources}
        actions = {"ALLOW", "DENY"} if include_deny else {"ALLOW"}

        def stale_numbers() -> list[int]:
            return sorted(
                entry.number
                for entry in self._rule_entries()
                if entry.port is not None
                and entry.action in actions
                and entry.comment == self._rule_comment
                and entry.port not in reserved_ports
                and (only_port is None or entry.port == only_port)
                and not (entry.action == "ALLOW" and entry.source in excluded)
            )

        for _ in range(len(stale_numbers())):
            numbers = stale_numbers()
            if not numbers:
                return
            run_checked(self._runner, ["ufw", "--force", "delete", str(numbers[-1])])

    def allow_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        run_checked(self._runner, self._port_rule_argv("allow", port, from_cidr))

    @staticmethod
    def _affects_host(destination: str | None, public_ipv4: str | None) -> bool:
        """Whether a destination-scoped rule can match traffic addressed to this host."""
        if destination is None:
            return True
        network = _source_network(destination)
        if network is None or public_ipv4 is None:
            # 无法判定作用域时按受影响处理：误报比漏报安全。
            return True
        return ipaddress.IPv4Address(public_ipv4) in network

    @staticmethod
    def _blocks_expected(
        source: str, expected: Collection[ipaddress.IPv4Network]
    ) -> bool:
        """Whether a DENY/REJECT source can cut off a whole expected origin segment.

        ufw is first-match, so a deny only has to be flagged when it can swallow an entire
        allowlist segment; a single-host fail2ban deny inside a segment only costs one edge
        and must not turn every ``apply`` into a fatal error.
        """
        if source == _ANYWHERE:
            return True
        network = _source_network(source)
        return network is not None and any(
            segment.subnet_of(network) for segment in expected
        )

    def assert_no_unmanaged_port_allows(
        self,
        port: int,
        *,
        allowed_sources: Collection[str] = (),
        public_ipv4: str | None = None,
    ) -> None:
        """Fail fast on inactive UFW, unconvergeable managed rules and unmanaged bypasses.

        easy_x only ever writes global ``port/tcp ALLOW|DENY`` rules, so a managed rule of
        any other shape (``Anywhere``, ``80,443/tcp``, a port range, ``LIMIT``/``REJECT``) is
        a leftover nothing would ever delete: it fails here instead of being exempted by its
        comment and then either aborting mid-apply or reporting a false success.

        ``public_ipv4`` decides whether a ``to <dest> port N`` rule applies to this host:
        a rule pinned to another address is irrelevant, one pinned to this host is a real
        bypass candidate and is reported instead of being skipped.
        """
        validate_port(port)
        entries = self._require_active_numbered_status(port)
        segments = {
            ipaddress.IPv4Network(_normalize_ipv4_cidr(src)) for src in allowed_sources
        }
        allowed = {str(segment) for segment in segments}
        conflicts: list[str] = []
        for entry in entries:
            if not entry.covers_port(port):
                continue
            if not self._affects_host(entry.destination, public_ipv4):
                continue
            if entry.comment == self._rule_comment:
                bypass = entry.port is None or entry.action not in {"ALLOW", "DENY"}
            elif entry.action in {"ALLOW", "LIMIT"}:
                bypass = entry.source not in allowed
            else:
                bypass = entry.action in {"DENY", "REJECT"} and self._blocks_expected(
                    entry.source, segments
                )
            if bypass:
                conflicts.append(f"[{entry.number}] {entry.action} from {entry.source}")
        if conflicts:
            raise ConfigError(
                f"检测到端口 {port} 存在未受管或无法自动收敛的冲突规则"
                f"（放行绕过白名单、拒绝阻断回源，或 easy_x 不会写入的宽目标/限速形状）："
                f"{', '.join(conflicts)}；请先手动清理（例如 sudo ufw delete <序号>）后重试"
            )

    def verify_port_allowlist(
        self,
        port: int,
        expected_cidrs: Collection[str],
        public_ipv4: str | None = None,
    ) -> None:
        """Verify UFW is active and ``port`` allows exactly the expected source CIDRs."""
        validate_port(port)
        entries = self._require_active_numbered_status(port)
        segments = {
            ipaddress.IPv4Network(_normalize_ipv4_cidr(cidr)) for cidr in expected_cidrs
        }
        expected = {str(segment) for segment in segments}
        port_entries = [entry for entry in entries if entry.covers_port(port)]
        present_allows = {
            entry.source
            for entry in port_entries
            if entry.port == port and entry.action == "ALLOW" and entry.is_global
        }
        missing = sorted(expected - present_allows)
        extra_allows = sorted(
            {
                entry.source
                for entry in port_entries
                if entry.action in {"ALLOW", "LIMIT"}
                and entry.source not in expected
                and self._affects_host(entry.destination, public_ipv4)
            }
        )
        blocking_denies = sorted(
            {
                entry.source
                for entry in port_entries
                if entry.action in {"DENY", "REJECT"}
                and self._affects_host(entry.destination, public_ipv4)
                and (
                    entry.comment == self._rule_comment
                    or self._blocks_expected(entry.source, segments)
                )
            }
        )
        issues: list[str] = []
        if missing:
            issues.append(f"缺少放行段（{len(missing)} 条）：{', '.join(missing[:3])}")
        if extra_allows:
            issues.append(f"存在白名单之外的放行来源：{', '.join(extra_allows[:3])}")
        if blocking_denies:
            issues.append(f"存在阻断回源的 DENY/REJECT 规则：{', '.join(blocking_denies[:3])}")
        if issues:
            raise ConfigError(
                f"端口 {port} 白名单回读校验失败：{'；'.join(issues)}；"
                f"如需临时恢复放行，可执行 sudo ufw allow {port}/tcp comment {self._rule_comment}"
                "（下次 easy_x apply 会自动清理并收敛回白名单）"
            )

    def enable(self) -> None:
        """Pin the baseline policies, enable the boot unit, then turn UFW on.

        The policies are written explicitly instead of trusting the image's ufw defaults;
        ``systemctl enable`` only creates the boot symlink, so it can happen here (before
        the protocol install) without changing runtime behaviour.
        """
        for policy in ("deny incoming", "allow outgoing", "deny routed"):
            run_checked(self._runner, ["ufw", "default", *policy.split()])
        run_checked(self._runner, ["systemctl", "enable", "ufw"])
        run_checked(self._runner, ["ufw", "--force", "enable"])

    def validate_snapshot(self, snapshot_path: Path) -> None:
        """Raise unless the pre-install snapshot is a readable schema-1 document."""
        message = f"UFW 装前快照缺失或无效：{snapshot_path}"
        try:
            loaded: object = json.loads(self._fs.read_text(snapshot_path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raise ConfigError(message) from None
        if not isinstance(loaded, dict) or loaded.get("schema_version") != _SNAPSHOT_SCHEMA_VERSION:
            raise ConfigError(message)
        if not isinstance(loaded.get("active"), bool) or not isinstance(
            loaded.get("rules_text"), str
        ):
            raise ConfigError(message)
        ipv6 = loaded.get("ufw_default_ipv6")
        if ipv6 is not None and not isinstance(ipv6, str):
            raise ConfigError(message)

    def verify_initialized(self, snapshot_path: Path) -> None:
        """Raise the first missing UFW baseline the initialization marker promises."""
        status = run_checked(self._runner, ["ufw", "status", "verbose"]).stdout
        if not status.lstrip().startswith("Status: active"):
            raise ConfigError("UFW 未启用")
        # ufw lowercases every defaults value and strips its quotes (backend.py
        # ``_get_defaults``) and only keeps IPv6 on while the value reads ``yes``
        # (backend.py ``use_ipv6``), so ``IPV6="NO"`` is disabled too.
        defaults = self._read_defaults()
        ipv6 = _IPV6_VALUE_RE.search(defaults)
        if ipv6 is not None and ipv6.group(1).strip().strip("\"'").lower() == "yes":
            raise ConfigError("UFW 未禁用 IPv6：/etc/default/ufw 的 IPV6 仍为 yes")
        expected_policies = {
            "DEFAULT_INPUT_POLICY": "DROP",
            "DEFAULT_OUTPUT_POLICY": "ACCEPT",
            "DEFAULT_FORWARD_POLICY": "DROP",
        }
        for key, value in expected_policies.items():
            match = re.search(rf'^{key}="?([A-Z]+)"?\s*$', defaults, re.MULTILINE)
            if match is None or match.group(1) != value:
                raise ConfigError(f"UFW 默认策略不符：{key} 应为 {value}")
        self.validate_snapshot(snapshot_path)

    def recover_corrupt_snapshot(self, snapshot_path: Path, original: bytes) -> str:
        """Keep the corrupt bytes as a backup, rebuild the snapshot, return the warning."""
        backup = Path(f"{snapshot_path}.invalid.bak")
        if self._fs.exists(backup):
            try:
                existing = self._fs.read_bytes(backup)
            except OSError:
                raise ConfigError(
                    f"UFW 装前快照备份位无法读取：{backup}；请确认后移走该文件再重跑 "
                    "sudo easy_x init --force"
                ) from None
            if existing != original:
                raise ConfigError(
                    f"UFW 装前快照再次损坏且备份位已被占用：{backup}；"
                    f"请确认后移走 {backup}；"
                    "按 §7.1 的执行顺序补齐所需参数后重跑 sudo easy_x init --force"
                )
        else:
            self._fs.write_atomic(backup, original, mode=0o600)
        self.save_preinstall_snapshot(snapshot_path)
        try:
            self.validate_snapshot(snapshot_path)
        except ConfigError:
            raise ConfigError(
                f"UFW 装前快照重建后仍未通过校验：{snapshot_path}；"
                f"原始损坏快照已另存为 {backup}，请检查文件系统；"
                "按 §7.1 的执行顺序补齐所需参数后重跑 sudo easy_x init --force"
            ) from None
        return (
            f"UFW 装前快照损坏，已以当前状态重建：{snapshot_path}；"
            f"原始损坏快照已另存为 {backup}，它不是可恢复的装前基线"
        )

    def _read_defaults(self) -> str:
        """Current /etc/default/ufw content, empty when the file does not exist yet."""
        return (
            self._fs.read_text(self._ufw_default_config)
            if self._fs.exists(self._ufw_default_config)
            else ""
        )

