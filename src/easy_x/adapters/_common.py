"""Shared plumbing for the adapters: command checks, ports, downloads and failures."""

import shlex
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath

from easy_x.domain.errors import CloudApiError, EasyXError, ExternalCommandError, ValidationError
from easy_x.ports.system import CommandResult, CommandRunner, HttpClient

_TRUNCATED_DETAIL = 200

# IPv6 关闭是产品基线；TCP 调优集与 easy_all 的 debian-init 对齐。
IPV6_BASELINE_SETTINGS: tuple[str, ...] = (
    "net.ipv6.conf.all.disable_ipv6 = 1",
    "net.ipv6.conf.default.disable_ipv6 = 1",
    "net.ipv6.conf.lo.disable_ipv6 = 1",
)
TCP_TUNING_SETTINGS: tuple[str, ...] = (
    *IPV6_BASELINE_SETTINGS,
    "net.core.default_qdisc = fq",
    "net.core.rmem_max = 33554432",
    "net.core.wmem_max = 33554432",
    "net.ipv4.tcp_rmem = 4096 131072 33554432",
    "net.ipv4.tcp_wmem = 4096 16384 33554432",
    "net.ipv4.tcp_moderate_rcvbuf = 1",
    "net.ipv4.tcp_mtu_probing = 1",
    "net.ipv4.tcp_slow_start_after_idle = 0",
    "net.ipv4.tcp_keepalive_time = 300",
    "net.ipv4.tcp_keepalive_intvl = 30",
    "net.ipv4.tcp_keepalive_probes = 5",
    "net.ipv4.ip_local_port_range = 13000 60999",
    "net.ipv4.tcp_notsent_lowat = 32768",
    "net.ipv4.tcp_retries2 = 8",
    "net.ipv4.tcp_tw_reuse = 1",
    "net.ipv4.tcp_fin_timeout = 15",
    "net.core.somaxconn = 65535",
    "net.core.netdev_max_backlog = 65535",
)
BBR_CONGESTION_SETTING = "net.ipv4.tcp_congestion_control = bbr"


def run_checked(
    runner: CommandRunner,
    argv: Sequence[str],
    *,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Run one command and raise ``ExternalCommandError`` on any non-zero exit."""
    result = runner.run(argv, timeout=timeout, env=env)
    if result.returncode != 0:
        raise ExternalCommandError(
            f"{argv[0]} failed with exit code {result.returncode}: {result.stderr.strip()}"
        )
    return result


def is_systemd_active(runner: CommandRunner, unit: str) -> bool:
    """Whether one systemd unit is currently active."""
    return runner.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def delete_iptables_parts(line: str) -> list[str]:
    """Turn one ``iptables -S`` append rule into the equivalent ``-D`` argv."""
    parts = shlex.split(line)
    if parts and parts[0] == "-A":
        parts[0] = "-D"
    return parts


def validate_port(port: int, *, label: str = "port") -> None:
    """Refuse anything that cannot be a TCP/UDP port number."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationError(f"{label} must be an integer between 1 and 65535")


def download_bytes(
    http: HttpClient,
    url: str,
    *,
    timeout: float = 30.0,
    error: type[EasyXError] = ExternalCommandError,
) -> bytes:
    """Fetch one URL and demand a 200 body, naming the url on failure."""
    response = http.request("GET", url, timeout=timeout)
    if response.status != 200:
        raise error(f"download failed with status {response.status}: {url}")
    return response.body


def failure_message(label: str, detail: str, redact: Sequence[str] = ()) -> str:
    """One-line, truncated and redacted failure text that never echoes a secret."""
    text = " ".join(detail.split())
    for value in redact:
        if value:
            text = text.replace(value, "***")
    return f"{label} failed: {text[:_TRUNCATED_DETAIL]}"


def json_string_field(value: object, key: str, label: str) -> str:
    """Read one required string field out of a provider JSON document."""
    if not isinstance(value, Mapping):
        raise CloudApiError(f"{label} is malformed")
    field = value.get(key)
    if not isinstance(field, str) or not field:
        raise CloudApiError(f"{label} is missing {key}")
    return field


def safe_archive_path(
    name: str,
    *,
    error: type[EasyXError] = ExternalCommandError,
    message: str = "archive member has an unsafe path",
) -> PurePosixPath:
    """Refuse archive members with an absolute or parent-escaping path."""
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise error(f"{message}: {name}")
    return path
