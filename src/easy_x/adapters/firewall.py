"""UFW firewall management: snapshots, managed rules and Cloudflare origin ranges."""

import ipaddress
import json
import re
from collections.abc import Collection
from pathlib import Path

from easy_x.adapters._common import run_checked, validate_port
from easy_x.domain.errors import StateError, ValidationError
from easy_x.ports.system import CommandRunner, FileStore

_ACTIONS = frozenset({"ALLOW", "DENY", "REJECT", "LIMIT"})
_NUMBERED_PREFIX_RE = re.compile(r"^\[\s*(\d+)\]\s*")
_IPV6_LINE_RE = re.compile(r"^IPV6=.*$", re.MULTILINE)
_IPV6_VALUE_RE = re.compile(r"^IPV6=(\S*)\s*$", re.MULTILINE)
_SNAPSHOT_SCHEMA_VERSION = 1


def _set_ipv6_value(text: str, value: str) -> str:
    line = f"IPV6={value}"
    if _IPV6_LINE_RE.search(text):
        return _IPV6_LINE_RE.sub(line, text, count=1)
    separator = "" if not text or text.endswith("\n") else "\n"
    return f"{text}{separator}{line}\n"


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
        self._write_defaults(_set_ipv6_value(self._read_defaults(), "no"))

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

    def delete_stale_rules(
        self, *, reserved_ports: Collection[int] = (), only_port: int | None = None
    ) -> None:
        """Delete every easy_x rule by its ufw rule number, highest number first."""
        status = run_checked(self._runner, ["ufw", "status", "numbered"])
        numbers: list[int] = []
        for line in status.stdout.splitlines():
            numbered = _NUMBERED_PREFIX_RE.match(line.strip())
            if numbered is None:
                continue
            tokens = line.strip()[numbered.end() :].split()
            action_index = next(
                (index for index, token in enumerate(tokens) if token in _ACTIONS), None
            )
            if action_index is None or action_index + 1 >= len(tokens):
                continue
            target = " ".join(tokens[:action_index])
            remaining = tokens[action_index + 2 :]
            if "(v6)" in target or "(v6)" in remaining:
                continue
            raw_port = target.rsplit("/", 1)[0]
            marker = list(remaining).index("#") if "#" in remaining else None
            comment = "" if marker is None else " ".join(remaining[marker + 1 :]).strip()
            port = int(raw_port) if raw_port.isdigit() else None
            if (
                comment != self._rule_comment
                or tokens[action_index] != "ALLOW"
                or tokens[action_index + 1] != "IN"
                or port is None
                or not 1 <= port <= 65535
                or port in reserved_ports
                or (only_port is not None and port != only_port)
            ):
                continue
            numbers.append(int(numbered.group(1)))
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
        run_checked(self._runner, ["ufw", "--force", "enable"])

    def restore_from_snapshot(self, snapshot_path: Path) -> None:
        """Revert the ufw state recorded before install, deleting every easy_x rule."""
        try:
            loaded: object = json.loads(self._fs.read_text(snapshot_path))
        except json.JSONDecodeError:
            raise StateError(f"ufw snapshot is not valid json: {snapshot_path}") from None
        if not isinstance(loaded, dict):
            raise StateError(f"ufw snapshot is not a json object: {snapshot_path}")
        if loaded.get("schema_version") != _SNAPSHOT_SCHEMA_VERSION:
            raise StateError(f"ufw snapshot schema_version is not supported: {snapshot_path}")
        active = loaded.get("active")
        if active is False:
            # A disabled firewalls lists no rules, so enable it just long enough to purge.
            self.enable()
        self.delete_stale_rules()
        previous_ipv6 = loaded.get("ufw_default_ipv6")
        if isinstance(previous_ipv6, str):
            self._write_defaults(_set_ipv6_value(self._read_defaults(), previous_ipv6))
            if active is True:
                run_checked(self._runner, ["ufw", "reload"])
        if active is False:
            run_checked(self._runner, ["ufw", "--force", "disable"])

    def _read_defaults(self) -> str:
        """Current /etc/default/ufw content, empty when the file does not exist yet."""
        return (
            self._fs.read_text(self._ufw_default_config)
            if self._fs.exists(self._ufw_default_config)
            else ""
        )

    def _write_defaults(self, text: str) -> None:
        self._fs.write_atomic(self._ufw_default_config, text.encode("utf-8"), mode=0o644)
