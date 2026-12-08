"""UFW firewall management: snapshots, managed rules and Cloudflare origin ranges."""

import ipaddress
import json
import re
from collections.abc import Collection
from pathlib import Path

from easy_x.adapters._common import run_checked, validate_port
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.ports.system import CommandRunner, FileStore

_ACTIONS = frozenset({"ALLOW", "DENY", "REJECT", "LIMIT"})
_NUMBERED_PREFIX_RE = re.compile(r"^\[\s*(\d+)\]\s*")
_IPV6_LINE_RE = re.compile(r"^IPV6=.*$", re.MULTILINE)
_IPV6_VALUE_RE = re.compile(r"^IPV6=(\S*)\s*$", re.MULTILINE)
_SNAPSHOT_SCHEMA_VERSION = 1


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

    def _rule_entries(self) -> list[tuple[int, int, str, str]]:
        """Every numbered IPv4 rule as ``(ufw rule number, port, action, comment)``.

        Only TCP rules are returned: a ``/udp`` target is skipped, while a target with
        no protocol suffix counts as TCP (that is how ufw itself reads `allow 22`).
        """
        status = run_checked(self._runner, ["ufw", "status", "numbered"])
        entries: list[tuple[int, int, str, str]] = []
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
            target = " ".join(tokens[:action_index])
            remaining = tokens[action_index + 2 :]
            if "(v6)" in target or "(v6)" in remaining:
                continue
            # `ufw status` writes `443`, `443/tcp`, `443 on eth0` or `443/tcp on eth0`; the
            # `on <iface>` clause sits after the port, so it is stripped before the protocol
            # suffix decides whether this rule has anything to do with the TCP port.
            raw_port, separator, protocol = target.split(" on ", 1)[0].partition("/")
            marker = remaining.index("#") if "#" in remaining else None
            comment = "" if marker is None else " ".join(remaining[marker + 1 :]).strip()
            if (
                tokens[action_index + 1] != "IN"
                or (separator and protocol.split()[:1] != ["tcp"])
                or not raw_port.isdigit()
                or not 1 <= int(raw_port) <= 65535
            ):
                continue
            entries.append(
                (int(numbered.group(1)), int(raw_port), tokens[action_index], comment)
            )
        return entries

    def managed_allow_ports(self) -> set[int]:
        """Every TCP port that carries an easy_x-managed ALLOW IN rule.

        ``/udp`` rules are ignored, so a stray `22/udp ALLOW` never looks like the
        managed TCP allow rule the SSH port migration re-checks.
        """
        return {
            port
            for _, port, action, comment in self._rule_entries()
            if action == "ALLOW" and comment == self._rule_comment
        }

    def managed_deny_ports(self) -> set[int]:
        """Every TCP port that carries an easy_x-managed DENY IN rule (``/udp`` ignored)."""
        return {
            port
            for _, port, action, comment in self._rule_entries()
            if action == "DENY" and comment == self._rule_comment
        }

    def open_ports(self) -> set[int]:
        """Every TCP port that any IN rule still keeps open (``LIMIT`` allows too).

        Only TCP counts: a UDP-only allow (`443/udp`) does not keep the TCP port open.
        """
        return {
            port
            for _, port, action, _ in self._rule_entries()
            if action in {"ALLOW", "LIMIT"}
        }

    def deny_tcp_port(self, port: int) -> None:
        """Close one port; ufw replaces a matching rule that differs only in its action.

        ``ufw insert`` cannot do this: when a rule already matches except for its action
        (exactly the old port's ALLOW), ufw prints "Skipping inserting existing rule" and
        exits 0 without writing anything, silently leaving the port open.
        """
        validate_port(port)
        run_checked(
            self._runner,
            ["ufw", "deny", f"{port}/tcp", "comment", self._rule_comment],
        )

    def delete_stale_rules(
        self, *, reserved_ports: Collection[int] = (), only_port: int | None = None
    ) -> None:
        """Delete every easy_x rule by its ufw rule number, highest number first."""
        numbers = [
            number
            for number, port, action, comment in self._rule_entries()
            if action == "ALLOW"
            and comment == self._rule_comment
            and port not in reserved_ports
            and (only_port is None or port == only_port)
        ]
        for number in sorted(numbers, reverse=True):
            run_checked(self._runner, ["ufw", "--force", "delete", str(number)])

    def allow_tcp_port(self, port: int, *, from_cidr: str | None = None) -> None:
        validate_port(port)
        if from_cidr is None:
            argv = ["ufw", "allow", f"{port}/tcp", "comment", self._rule_comment]
        else:
            try:
                cidr = str(ipaddress.IPv4Network(from_cidr.strip(), strict=False))
            except ValueError:
                raise ValidationError("cidr is not a valid IPv4 network") from None
            argv = [
                "ufw",
                "allow",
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
        run_checked(self._runner, argv)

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

