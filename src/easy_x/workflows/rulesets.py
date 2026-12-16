"""Server-side mirror of the six remote Mihomo rule sets.

The subscription points its Mihomo rule-provider URLs at easy_x's own
``/ruleset/<segment>/<name>.mrs`` endpoint.  This module keeps the mirrored files
under the subscription directory up to date (initial install + ``easy_x apply`` +
the daily ``easy_x-ruleset-refresh.timer``) and records per-set failures without
removing a previously good snapshot.
"""

from dataclasses import dataclass

from easy_x.domain.errors import EasyXError, ExternalCommandError
from easy_x.domain.rulesets import MIRROR_DIR_NAME, REMOTE_RULESETS
from easy_x.workflows.container import (
    RULESET_REFRESH_SERVICE,
    RULESET_REFRESH_TIMER,
    ServiceContainer,
)

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_MIN_MRS_BYTES = 16
_RULESET_TIMEOUT = 30.0


@dataclass(frozen=True)
class RuleSetRefreshResult:
    """Rule sets written in this run and the ones that failed (old files retained)."""

    updated: tuple[str, ...]
    failed: tuple[tuple[str, str], ...]


def refresh_rule_sets(container: ServiceContainer) -> RuleSetRefreshResult:
    """Fetch all six upstream MRS files, keeping the old file if a fetch is bad."""
    directory = container.paths.subscription_dir / MIRROR_DIR_NAME
    updated: list[str] = []
    failed: list[tuple[str, str]] = []
    for ruleset in REMOTE_RULESETS:
        try:
            response = container.http.request("GET", ruleset.url, timeout=_RULESET_TIMEOUT)
            if response.status != 200:
                raise ExternalCommandError(f"HTTP {response.status}")
            if len(response.body) < _MIN_MRS_BYTES:
                raise ExternalCommandError("响应过短，不是有效 MRS")
            if len(response.body) > ruleset.size_limit:
                raise ExternalCommandError("超过模板 size-limit")
            if not response.body.startswith(_ZSTD_MAGIC):
                raise ExternalCommandError("响应不是 zstd MRS")
            container.fs.write_atomic(
                directory / f"{ruleset.name}.mrs", response.body, mode=0o644
            )
            updated.append(ruleset.name)
        except (EasyXError, OSError) as exc:
            failed.append((ruleset.name, str(exc)))
    if updated:
        # write_atomic 新建目录默认 0700；Caddy 用非 root 账号时也要能遍历。
        container.fs.chmod(directory, 0o755)
    return RuleSetRefreshResult(updated=tuple(updated), failed=tuple(failed))


def ensure_rule_set_refresh_units(container: ServiceContainer) -> None:
    """Install and start the daily refresh timer (idempotent, shared by install/apply)."""
    systemd = container.systemd
    systemd.install_units(
        (
            (
                RULESET_REFRESH_SERVICE,
                systemd.render_service_unit(
                    description="easy_x Mihomo rule set refresh",
                    exec_start=f"{container.paths.command_path} refresh-rulesets",
                    unit_type="oneshot",
                    restart="no",
                ),
            ),
            (
                RULESET_REFRESH_TIMER,
                systemd.render_timer_unit(
                    description="easy_x Mihomo rule set refresh timer",
                    unit=RULESET_REFRESH_SERVICE,
                    on_calendar="daily",
                    on_boot_sec="2min",
                    randomized_delay_sec="1h",
                ),
            ),
        )
    )
    systemd.enable_and_start(RULESET_REFRESH_TIMER)
