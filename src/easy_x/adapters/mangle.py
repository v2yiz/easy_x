"""iptables mangle chain that counts local cdn backend traffic."""

from dataclasses import dataclass

from easy_x.adapters._common import delete_iptables_parts, run_checked
from easy_x.domain.constants import PORT_LOCAL_CDN_BACKEND
from easy_x.domain.errors import ExternalCommandError
from easy_x.ports.system import CommandRunner

_IPTABLES = ("iptables", "-t", "mangle", "-w", "5")


@dataclass(frozen=True)
class TrafficCounters:
    """Byte counters measured inside the mangle chain."""

    uplink_bytes: int
    downlink_bytes: int


class MangleTrafficCounter:
    """Idempotent mangle rules that count loopback traffic of one backend port."""

    def __init__(
        self,
        runner: CommandRunner,
        chain_name: str = "easy_x-cdn",
        backend_port: int = PORT_LOCAL_CDN_BACKEND,
    ) -> None:
        self._runner = runner
        self._chain = chain_name
        self._port = backend_port

    def ensure_rules(self) -> None:
        if self._runner.run([*_IPTABLES, "-S", self._chain]).returncode != 0:
            run_checked(self._runner, [*_IPTABLES, "-N", self._chain])
        for chain, match in self._jumps():
            owned = [
                line
                for line in run_checked(
                    self._runner, [*_IPTABLES, "-S", chain]
                ).stdout.splitlines()
                if f"-j {self._chain}" in line
            ]
            if not owned:
                run_checked(self._runner, [*_IPTABLES, "-A", chain, *match, "-j", self._chain])
                continue
            for line in owned[1:]:
                run_checked(self._runner, [*_IPTABLES, *delete_iptables_parts(line)])
        listing = run_checked(self._runner, [*_IPTABLES, "-S", self._chain]).stdout
        for option in ("--dport", "--sport"):
            needle = f"{option} {self._port}"
            if not any(needle in line for line in listing.splitlines()):
                run_checked(
                    self._runner,
                    [*_IPTABLES, "-A", self._chain, "-p", "tcp", option, str(self._port)],
                )

    def read_counters(self) -> TrafficCounters:
        listing = run_checked(
            self._runner, [*_IPTABLES, "-L", self._chain, "-v", "-n", "-x"]
        ).stdout
        uplink: int | None = None
        downlink: int | None = None
        for line in listing.splitlines()[2:]:
            tokens = line.split()
            if len(tokens) < 2 or not tokens[1].isdigit():
                continue
            if f"dpt:{self._port}" in tokens:
                uplink = int(tokens[1])
            elif f"spt:{self._port}" in tokens:
                downlink = int(tokens[1])
        if uplink is None or downlink is None:
            raise ExternalCommandError("mangle counters for the local cdn backend are missing")
        return TrafficCounters(uplink_bytes=uplink, downlink_bytes=downlink)

    def remove_rules(self) -> None:
        chain_listing = self._runner.run([*_IPTABLES, "-S", self._chain])
        for chain, _ in self._jumps():
            for line in run_checked(self._runner, [*_IPTABLES, "-S", chain]).stdout.splitlines():
                if f"-j {self._chain}" in line:
                    run_checked(self._runner, [*_IPTABLES, *delete_iptables_parts(line)])
        if chain_listing.returncode != 0:
            return
        run_checked(self._runner, [*_IPTABLES, "-F", self._chain])
        run_checked(self._runner, [*_IPTABLES, "-X", self._chain])

    def _jumps(self) -> tuple[tuple[str, list[str]], ...]:
        """The INPUT/OUTPUT jump matches that make the chain reachable."""
        return (
            ("INPUT", ["-i", "lo", "-p", "tcp", "--dport", str(self._port)]),
            ("OUTPUT", ["-o", "lo", "-p", "tcp", "--sport", str(self._port)]),
        )
