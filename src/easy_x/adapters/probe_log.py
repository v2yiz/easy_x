"""GFW probe logging: iptables LOG rule, journald retention and the log analyzer."""

import ipaddress
import re
import shlex
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from easy_x.adapters._common import delete_iptables_parts, run_checked
from easy_x.domain.constants import PORT_PUBLIC_HTTPS
from easy_x.domain.errors import ValidationError
from easy_x.domain.validators import validate_ipv4
from easy_x.ports.system import CommandRunner, FileStore

PROBE_LOG_PREFIX = "GFW_CHK: "
PROBE_LOG_DROPIN_NAME = "99-easy_x-probe-retention.conf"
# 按源限速：全局令牌桶会被公网 443 常态扫描打空，把真正要看的回源 SYN 一起吞掉。
PROBE_LOG_LIMIT = "10/min"
PROBE_LOG_LIMIT_BURST = "20"
_HASHLIMIT_NAME = "easy_x_probe"
_HASHLIMIT_MODULE = "hashlimit"

_DROPIN_CONTENT = "[Journal]\nMaxRetentionSec=30day\n"
_SOURCE_RE = re.compile(r"\bSRC=(?P<src>\S+)")
_IPTABLES = ("iptables", "-w", "5")


@dataclass(frozen=True)
class ProbeSummary:
    """Aggregated probe events seen in the kernel log."""

    total_events: int
    unique_ips: int
    top_sources: tuple[tuple[str, int], ...]
    excluded_ips: frozenset[str]


def analyze_probe_logs(
    log_lines: Iterable[str], *, my_ips: Collection[str] = (), top_n: int = 20
) -> ProbeSummary:
    """Count probe events per source address, excluding the host's own addresses."""
    if isinstance(top_n, bool) or top_n <= 0:
        raise ValidationError("top_n must be a positive integer")
    excluded: set[str] = set()
    for address in my_ips:
        try:
            excluded.add(str(ipaddress.ip_address(address)))
        except ValueError as exc:
            raise ValidationError(f"{address!r} is not a valid IP address") from exc
    counts: dict[str, int] = {}
    total = 0
    for line in log_lines:
        if PROBE_LOG_PREFIX not in line or f"DPT={PORT_PUBLIC_HTTPS}" not in line.split():
            continue
        match = _SOURCE_RE.search(line)
        if match is None:
            continue
        try:
            source = validate_ipv4(match.group("src"))
        except ValidationError:
            continue
        if source in excluded:
            continue
        total += 1
        counts[source] = counts.get(source, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:top_n]
    return ProbeSummary(
        total_events=total,
        unique_ips=len(counts),
        top_sources=tuple(ranked),
        excluded_ips=frozenset(excluded),
    )


class ProbeLogManager:
    """Owns the easy_x probe LOG rule and the journald retention drop-in."""

    def __init__(
        self,
        runner: CommandRunner,
        fs: FileStore,
        journald_conf_dir: Path = Path("/etc/systemd/journald.conf.d"),
    ) -> None:
        self._runner = runner
        self._fs = fs
        self._journald_conf_dir = journald_conf_dir

    @staticmethod
    def is_owned_rule_line(line: str) -> bool:
        stripped = line.strip()
        if not stripped.startswith("-A INPUT "):
            return False
        tokens = shlex.split(stripped)
        if _option_value(tokens, "--dport") != str(PORT_PUBLIC_HTTPS):
            return False
        prefix = _option_value(tokens, "--log-prefix")
        return prefix in {f'"{PROBE_LOG_PREFIX}"', f"'{PROBE_LOG_PREFIX}'", PROBE_LOG_PREFIX}

    def install(self) -> None:
        """Write the retention drop-in only when it changed, then assert the LOG rule."""
        target = self._journald_conf_dir / PROBE_LOG_DROPIN_NAME
        current = self._fs.read_text(target) if self._fs.exists(target) else None
        if current != _DROPIN_CONTENT:
            self._fs.write_atomic(target, _DROPIN_CONTENT.encode("utf-8"), mode=0o644)
            run_checked(self._runner, ["systemctl", "restart", "systemd-journald"])
        self.ensure_rule()

    def ensure_rule(self) -> None:
        """Keep exactly one owned LOG rule, in the per-source rate-limited shape."""
        listing = run_checked(self._runner, [*_IPTABLES, "-S", "INPUT"]).stdout
        owned = [line for line in listing.splitlines() if self.is_owned_rule_line(line)]
        if len(owned) == 1 and _HASHLIMIT_MODULE in owned[0]:
            return
        # 旧版本用全局 `-m limit`；它会在扫描密集时把回源 SYN 一起丢掉，升级时整条替换。
        # 只删规则、不动 retention drop-in（remove() 会重启 journald）。
        for line in owned:
            run_checked(self._runner, [*_IPTABLES, *delete_iptables_parts(line)])
        run_checked(
            self._runner,
            [
                *_IPTABLES,
                "-I",
                "INPUT",
                "1",
                "!",
                "-i",
                "lo",
                "-p",
                "tcp",
                "--dport",
                str(PORT_PUBLIC_HTTPS),
                "--syn",
                "-m",
                _HASHLIMIT_MODULE,
                "--hashlimit-upto",
                PROBE_LOG_LIMIT,
                "--hashlimit-burst",
                PROBE_LOG_LIMIT_BURST,
                "--hashlimit-mode",
                "srcip",
                "--hashlimit-name",
                _HASHLIMIT_NAME,
                "-j",
                "LOG",
                "--log-prefix",
                PROBE_LOG_PREFIX,
            ],
        )

    def remove(self) -> None:
        listing = run_checked(self._runner, [*_IPTABLES, "-S", "INPUT"]).stdout
        for line in listing.splitlines():
            if not self.is_owned_rule_line(line):
                continue
            run_checked(self._runner, [*_IPTABLES, *delete_iptables_parts(line)])
        self._fs.remove(self._journald_conf_dir / PROBE_LOG_DROPIN_NAME)
        run_checked(self._runner, ["systemctl", "restart", "systemd-journald"])


def _option_value(tokens: Sequence[str], option: str) -> str | None:
    for index, token in enumerate(tokens):
        if token == option and index + 1 < len(tokens):
            return tokens[index + 1]
    return None
