"""Shared workflow steps: DNS scoping, CloudFront convergence, Caddy reload, probe LOG."""

import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path

from easy_x.adapters._common import failure_message
from easy_x.adapters.host_init import sshd_owned_ports
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    EasyXError,
    ExternalCommandError,
    StateError,
)
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import matches_domain_scope
from easy_x.ports.cloud import CloudFrontDistribution, DnsRecord
from easy_x.ports.system import FileStore
from easy_x.workflows.container import (
    CADDY_ADMIN_SOCKET,
    CADDY_UNIT,
    ServiceContainer,
    install_probe_log_unit,
)

# 0.23 及更早版本的 CDN 优选链路：定时器、凭据与缓存在 0.24 一并删除。升级上来的主机
# 靠 apply / uninstall 收敛一次，免得留下永远失败的单元和一份没人再用的 Globalping 凭据。
_LEGACY_PREFERRED_IP_UNITS: tuple[str, ...] = (
    "easy_x-cloudflare-ip-refresh.timer",
    "easy_x-cloudflare-ip-refresh.service",
)


def remove_legacy_preferred_ip_state(container: ServiceContainer) -> None:
    """Drop the removed preferred-IP units, the Globalping token, cache and refresh lock."""
    for unit in _LEGACY_PREFERRED_IP_UNITS:
        with suppress(EasyXError, OSError):
            container.systemd.remove_unit(unit)
    container.fs.remove(container.paths.etc_dir / "globalping.token")
    container.fs.remove(container.paths.var_lib_dir / "cloudflare-cdn-ips.json")
    container.fs.remove(container.paths.var_lib_dir / "preferred-ip-refresh.lock")


def delete_scoped_dns_records(
    container: ServiceContainer,
    token: SecretStr,
    zone_id: str,
    scope: Sequence[str],
    *,
    deleted: list[str],
    errors: list[str],
    skipped: list[str] | None = None,
) -> None:
    """Delete every easy_x-owned record inside scope, one failure per record."""
    try:
        records = container.cloudflare.list_dns_records(token, zone_id)
    except CloudApiError as exc:
        errors.append(f"cloudflare:dns 列举失败（{zone_id}）：{exc}")
        return
    for record in records:
        if not matches_domain_scope(record.name, scope):
            continue
        label = f"cloudflare:dns:{record.name}"
        try:
            removed = container.cloudflare.delete_owned_dns_record(
                token,
                zone_id,
                record=record,
            )
        except CloudApiError as exc:
            errors.append(f"{label} 删除失败：{exc}")
            continue
        if removed:
            deleted.append(label)
        elif skipped is not None:
            skipped.append(label)


def _ssl_strict_message(value: str) -> str:
    """One message for both the retry prompt and the abort, so they never diverge."""
    return (
        f"Cloudflare 区域 SSL 模式必须是 strict（Full (strict)），当前为 {value}："
        "请在 Cloudflare 控制台把 SSL/TLS 加密模式改为 Full (strict)"
    )


def require_ssl_strict(
    container: ServiceContainer,
    token: SecretStr,
    zone_id: str,
    retry_zone_setting: Callable[[str], None] | None,
) -> None:
    """Require Cloudflare SSL/TLS ``Full (strict)``, with one interactive retry."""
    settings = container.cloudflare.get_zone_settings(token, zone_id)
    if settings.ssl_mode != "strict" and retry_zone_setting is not None:
        # 交互终端里给一次补救机会：改完面板再回来按回车，重读一次设置。
        retry_zone_setting(_ssl_strict_message(settings.ssl_mode))
        settings = container.cloudflare.get_zone_settings(token, zone_id)
    if settings.ssl_mode != "strict":
        raise ConfigError(_ssl_strict_message(settings.ssl_mode))


def converge_cloudfront_distribution(
    container: ServiceContainer,
    token: SecretStr,
    zone_id: str,
    *,
    aws_access_key_id: str,
    aws_secret_access_key: SecretStr,
    origin_domain: str,
    subscription_domain: str,
    certificate_arn: str,
    origin_secret: SecretStr,
    origin_ipv4: str,
    origin_header_name: str,
    confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
) -> CloudFrontDistribution:
    """Point the origin A record and the subscription CNAME at one distribution."""
    container.cloudflare.upsert_dns_record(
        token,
        zone_id,
        record_type="A",
        name=origin_domain,
        content=origin_ipv4,
        proxied=False,
        confirm_takeover=confirm_takeover,
    )
    distribution = container.cloudfront.ensure_distribution(
        aws_access_key_id,
        aws_secret_access_key,
        alias=subscription_domain,
        origin_domain=origin_domain,
        acm_certificate_arn=certificate_arn,
        origin_header_name=origin_header_name,
        origin_header_secret=origin_secret,
    )
    container.cloudflare.upsert_dns_record(
        token,
        zone_id,
        record_type="CNAME",
        name=subscription_domain,
        content=distribution.domain_name,
        proxied=False,
        confirm_takeover=confirm_takeover,
    )
    return distribution


def ensure_probe_log_ready(container: ServiceContainer) -> None:
    """Install the GFW probe LOG rule together with its boot-time unit."""
    container.probe_log.install()
    install_probe_log_unit(container)


def reload_caddy(container: ServiceContainer) -> None:
    """Reload the Caddyfile in place through the admin socket; start Caddy if it is down.

    ``systemctl reload-or-restart`` restarts ``easy_x-caddy.service``: its unit declares no
    ExecReload, and Caddy then waits for in-flight proxy connections to drain before it
    exits. A rebuild holding one long-lived CDN tunnel therefore sat inside that single
    systemctl call until easy_x killed it; reloading over the admin socket closes nothing
    and returns once the new config is active.
    """
    if not container.systemd.is_active(CADDY_UNIT):
        container.systemd.enable_and_start(CADDY_UNIT)
        return
    result = container.runner.run(
        [
            str(container.paths.caddy_bin),
            "reload",
            "--address",
            f"unix/{CADDY_ADMIN_SOCKET}",
            "--config",
            str(container.paths.caddy_config),
            "--adapter",
            "caddyfile",
            "--force",
        ]
    )
    if result.returncode != 0:
        raise ExternalCommandError(
            failure_message("caddy reload", f"exit {result.returncode}: {result.stderr}")
        )


def listening_tcp_ports(container: ServiceContainer) -> set[int]:
    """Every TCP port ``ss`` reports as listening; a failing ``ss`` yields no ports."""
    ports: set[int] = set()
    for line in container.runner.run(["ss", "-ltnH"]).stdout.splitlines():
        tokens = line.split()
        if len(tokens) >= 4 and tokens[3].rpartition(":")[2].isdigit():
            ports.add(int(tokens[3].rpartition(":")[2]))
    return ports


def sshd_listening_ports(container: ServiceContainer) -> set[int]:
    """Ports sshd itself holds, so a not-yet-reloaded sshd socket is not "another service".

    Parsing lives in the host-init adapter so the migration code and the prompts share one
    notion of ownership.
    """
    return sshd_owned_ports(container.runner.run(["ss", "-ltnpH"]).stdout)


def read_camouflage_manifest(
    fs: FileStore, manifest_path: Path
) -> tuple[tuple[str, str | None], ...]:
    """Parse ``(relative_path, expected_sha256)`` pairs from the camouflage manifest."""
    try:
        loaded: object = json.loads(fs.read_text(manifest_path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateError("伪装站受管清单不是合法 JSON") from exc
    entries = loaded.get("files") if isinstance(loaded, Mapping) else None
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        return ()
    parsed: list[tuple[str, str | None]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        relative = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(relative, str) or not relative:
            continue
        sha = expected_sha if isinstance(expected_sha, str) and expected_sha else None
        parsed.append((relative, sha))
    return tuple(parsed)
