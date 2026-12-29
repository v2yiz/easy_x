"""Per-user Xray byte counters read through the local stats API and the unit's InvocationID."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from easy_x.adapters._common import failure_message
from easy_x.domain.constants import PORT_LOCAL_XRAY_API
from easy_x.domain.errors import ExternalCommandError
from easy_x.ports.system import CommandRunner

_USER_PREFIX = "user>>>"
_STATSQUERY = "xray api statsquery"


@dataclass(frozen=True)
class UserTrafficCounters:
    """One user's cumulative counters as Xray currently reports them."""

    uplink_bytes: int
    downlink_bytes: int


@dataclass(frozen=True)
class XrayStatsSnapshot:
    """Counters plus the unit invocation they belong to, read in one fixed order."""

    invocation_id: str
    counters: Mapping[str, UserTrafficCounters]


class XrayStatsReader:
    """Reads the local Xray stats API and the unit invocation id, validating both once."""

    def __init__(
        self,
        runner: CommandRunner,
        xray_bin: Path,
        api_port: int = PORT_LOCAL_XRAY_API,
        unit: str = "easy_x-xray.service",
    ) -> None:
        self._runner = runner
        self._xray_bin = xray_bin
        self._api_port = api_port
        self._unit = unit

    def read_invocation_id(self) -> str:
        """The running unit's InvocationID; empty when systemd cannot name one yet."""
        result = self._runner.run(
            ["systemctl", "show", "-p", "InvocationID", "--value", self._unit]
        )
        if result.returncode != 0:
            raise ExternalCommandError(
                failure_message(
                    f"systemctl show -p InvocationID {self._unit}",
                    f"exit {result.returncode}: {result.stderr.strip()}",
                )
            )
        return result.stdout.strip()

    def read_user_counters(self) -> dict[str, UserTrafficCounters]:
        """Fold every ``user>>>`` counter of one query into per-email uplink/downlink totals."""
        result = self._runner.run(
            [
                str(self._xray_bin),
                "api",
                "statsquery",
                f"--server=127.0.0.1:{self._api_port}",
                "-pattern",
                _USER_PREFIX,
            ]
        )
        if result.returncode != 0:
            detail = " ".join(
                part for part in (result.stderr.strip(), result.stdout.strip()) if part
            )
            raise ExternalCommandError(
                failure_message(_STATSQUERY, f"exit {result.returncode}: {detail}")
            )
        try:
            loaded: object = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ExternalCommandError(
                failure_message(_STATSQUERY, "output is not valid JSON")
            ) from exc
        if not isinstance(loaded, Mapping):
            raise ExternalCommandError(f"{_STATSQUERY} must return a JSON object")
        entries = loaded.get("stat")
        if entries is None:
            return {}
        if not isinstance(entries, list):
            raise ExternalCommandError(f"{_STATSQUERY} stat must be a JSON list")
        counters: dict[str, UserTrafficCounters] = {}
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise ExternalCommandError(f"{_STATSQUERY} stat entries must be JSON objects")
            name = entry.get("name")
            if not isinstance(name, str):
                raise ExternalCommandError(f"{_STATSQUERY} stat entry name must be a string")
            if not name.startswith(_USER_PREFIX):
                continue
            parts = name.split(">>>")
            if (
                len(parts) != 4
                or parts[0] != "user"
                or not parts[1]
                or parts[2] != "traffic"
                or parts[3] not in ("uplink", "downlink")
            ):
                raise ExternalCommandError(
                    f"{_STATSQUERY} returned a user counter name that is not "
                    "user>>><email>>>>traffic>>>(uplink|downlink)"
                )
            raw_value = entry.get("value", 0)
            if isinstance(raw_value, str) and raw_value.isascii() and raw_value.isdigit():
                value = int(raw_value)
            elif isinstance(raw_value, int) and not isinstance(raw_value, bool) and raw_value >= 0:
                value = raw_value
            else:
                raise ExternalCommandError(
                    f"{_STATSQUERY} returned a counter value that is neither a non-negative "
                    "integer nor a digits-only string"
                )
            current = counters.get(parts[1], UserTrafficCounters(0, 0))
            counters[parts[1]] = (
                UserTrafficCounters(value, current.downlink_bytes)
                if parts[3] == "uplink"
                else UserTrafficCounters(current.uplink_bytes, value)
            )
        return counters

    def read_snapshot(self) -> XrayStatsSnapshot:
        """Read InvocationID first and counters second, so a restart cannot double count.

        先读 counters 后读 InvocationID 会把「旧进程的全量计数」贴上「新 InvocationID」，
        差分方判定为重启后把整段流量再计一份；反过来只会在两读之间恰逢重启的亚秒窗口里
        多计至多一个采样间隔，下一轮由新的 InvocationID 收敛。
        """
        invocation_id = self.read_invocation_id()
        counters = self.read_user_counters()
        return XrayStatsSnapshot(invocation_id=invocation_id, counters=MappingProxyType(counters))
