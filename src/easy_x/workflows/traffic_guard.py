"""CDN traffic guard (100 GiB default): sampling, fail-closed blocking and monthly recovery."""

import json
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Literal

from easy_x.adapters.mangle import TrafficCounters
from easy_x.domain.constants import (
    DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
)
from easy_x.domain.errors import ConfigError, ExternalCommandError, StateError
from easy_x.domain.models import State
from easy_x.domain.topology import get_topology
from easy_x.domain.units import BYTES_PER_GB
from easy_x.domain.validators import parse_bool, parse_int
from easy_x.workflows._common import rollback_proxy_config_on_error
from easy_x.workflows.container import TRAFFIC_GUARD_SERVICE, TRAFFIC_GUARD_TIMER, ServiceContainer
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.subscription_txn import (
    SubscriptionPublishResult,
    publish_subscription_transaction,
)
from easy_x.workflows.user_traffic import (
    flush_user_traffic_best_effort,
    reconcile_user_vless_uuids,
)

TRAFFIC_USAGE_SCHEMA_VERSION = 1
_LABEL = "cdn-traffic.json"
# 采样频率：开机 15 秒后首次、此后每 15 秒一次。
_TRAFFIC_POLL_SECONDS = "15s"
# iptables 自带 -w 5；这里再就地图一次短退避重试，覆盖与 apply / ufw 并发撞表的瞬时窗口。
# 持续失败才落阻断态：单次瞬时失败不该把整个计费周期锁在熔断态。
_SAMPLE_ATTEMPTS = 3
_SAMPLE_RETRY_SECONDS = 2.0

Transition = Literal["none", "blocked", "unblocked_new_period"]


@dataclass(frozen=True)
class TrafficUsage:
    """Persisted traffic checkpoint for one billing period."""

    schema_version: int
    period: str
    used_bytes: int
    last_uplink: int
    last_downlink: int
    blocked: bool
    enforced: bool


@dataclass(frozen=True)
class TrafficGuardOutcome:
    """Checkpoint after one sample plus the state transition it caused."""

    usage: TrafficUsage
    limit_bytes: int
    transition: Transition


def limit_bytes_for(state: State) -> int:
    """The CDN traffic ceiling of this deployment, in bytes (GiB = 1024³)."""
    if state.cdn_traffic_protection_gb is not None:
        return state.cdn_traffic_protection_gb * BYTES_PER_GB
    return DEFAULT_CDN_TRAFFIC_PROTECTION_GB * BYTES_PER_GB


def seed_userinfo(container: ServiceContainer, state: State) -> None:
    """Write the first subscription-userinfo; an existing checkpoint keeps its progress."""
    if not state.deploy_subscription or container.fs.exists(container.userinfo_file()):
        return
    period = container.clock.now_utc().strftime("%Y-%m")
    payload = (
        f"upload=0; download=0; total={limit_bytes_for(state)}; expire={period_end_epoch(period)}"
    )
    container.fs.write_atomic(container.userinfo_file(), payload.encode(), mode=0o600)


def ensure_sampling_units(container: ServiceContainer) -> None:
    """Install and enable the 15 秒采样单元：安装器与 apply 共用，支持幂等补齐。"""
    container.systemd.install_units(
        (
            (
                TRAFFIC_GUARD_SERVICE,
                container.systemd.render_service_unit(
                    description="easy_x CDN traffic guard",
                    exec_start=f"{container.paths.command_path} cdn-traffic-sync",
                    unit_type="oneshot",
                    restart="no",
                ),
            ),
            (
                TRAFFIC_GUARD_TIMER,
                container.systemd.render_timer_unit(
                    description="easy_x CDN traffic guard timer",
                    unit=TRAFFIC_GUARD_SERVICE,
                    on_unit_active_sec=_TRAFFIC_POLL_SECONDS,
                    on_boot_sec=_TRAFFIC_POLL_SECONDS,
                    accuracy_sec="1s",
                ),
            ),
        )
    )
    container.systemd.enable_and_start(TRAFFIC_GUARD_TIMER)


def read_traffic_usage(container: ServiceContainer) -> TrafficUsage | None:
    """Read the persisted checkpoint, or None when the guard never sampled yet."""
    usage_path = container.paths.traffic_state_file
    if not container.fs.exists(usage_path):
        return None
    try:
        loaded: object = json.loads(container.fs.read_text(usage_path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateError("cdn-traffic.json 无法读取或不是合法 JSON") from exc
    if not isinstance(loaded, Mapping):
        raise StateError("cdn-traffic.json 必须是 JSON 对象")
    schema_version = parse_int(loaded, "schema_version", label=_LABEL)
    if schema_version != TRAFFIC_USAGE_SCHEMA_VERSION:
        raise StateError(f"cdn-traffic.json schema_version 必须是 {TRAFFIC_USAGE_SCHEMA_VERSION}")
    period = loaded.get("period")
    if not isinstance(period, str) or not period:
        raise StateError("cdn-traffic.json period 缺失")
    return TrafficUsage(
        schema_version=schema_version,
        period=period,
        used_bytes=parse_int(loaded, "used_bytes", label=_LABEL),
        last_uplink=parse_int(loaded, "last_uplink", label=_LABEL),
        last_downlink=parse_int(loaded, "last_downlink", label=_LABEL),
        blocked=parse_bool(loaded, "blocked", label=_LABEL),
        enforced=parse_bool(loaded, "enforced", label=_LABEL),
    )


def quarantine_traffic_usage(container: ServiceContainer) -> None:
    """Move an unreadable checkpoint aside so the guard can fail closed and rewrite it."""
    path = container.paths.traffic_state_file
    with suppress(OSError):
        container.fs.write_atomic(
            path.parent / f"{path.name}.invalid", container.fs.read_bytes(path), mode=0o600
        )
    container.fs.remove(path)


def save_traffic_usage(container: ServiceContainer, usage: TrafficUsage) -> None:
    """Persist an updated traffic checkpoint inside the active write lock."""
    document = {
        "schema_version": usage.schema_version,
        "period": usage.period,
        "used_bytes": usage.used_bytes,
        "last_uplink": usage.last_uplink,
        "last_downlink": usage.last_downlink,
        "blocked": usage.blocked,
        "enforced": usage.enforced,
    }
    payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    container.fs.write_atomic(
        container.paths.traffic_state_file, payload.encode("utf-8"), mode=0o600
    )


def apply_cdn_traffic_state(
    container: ServiceContainer,
    state: State,
    usage: TrafficUsage,
    *,
    blocked: bool,
    verify: bool = False,
) -> tuple[TrafficUsage, SubscriptionPublishResult]:
    """Switch the runtime to ``blocked`` in the mandated checkpoint-first order.

    The checkpoint is durable before any runtime change, so a crash mid-switch always
    leaves a state that ``cdn-traffic-sync`` or ``apply`` can converge from. 这里也是模式
    3 唯一真正改写运行配置的切换点：pending 的 v2 状态只在 Xray 与订阅都切换成功后，
    才把 reconcile 出来的已迁移状态落盘。
    """
    reconciled = reconcile_user_vless_uuids(state)
    flush_user_traffic_best_effort(container, state)
    checkpoint = replace(usage, blocked=blocked, enforced=False)
    save_traffic_usage(container, checkpoint)
    write_userinfo(container, reconciled, checkpoint)
    with rollback_proxy_config_on_error(container, reconciled):
        container.write_proxy_config(reconciled, blocked=blocked)
        container.systemd.reload_or_restart(container.proxy_unit(reconciled))
        published = publish_subscription_transaction(
            container, reconciled, blocked=blocked, verify=verify
        )
    enforced = replace(checkpoint, enforced=True)
    save_traffic_usage(container, enforced)
    if reconciled is not state:
        StateStore(container.fs, container.paths).save_state(reconciled)
    return enforced, published


def period_end_epoch(period: str) -> int:
    """Epoch of the next UTC month start, i.e. when this billing period ends.

    ``period`` 只来自本机时钟或已归一到当月的检查点（``TRAFFIC_USAGE_SCHEMA_VERSION``
    校验过的 ``YYYY-MM``），因此这里不再重复做格式防御。
    """
    year, month = (int(part) for part in period.split("-", 1))
    if month == 12:
        year, month = year + 1, 1
    else:
        month += 1
    return int(datetime(year, month, 1, tzinfo=timezone.utc).timestamp())


def write_userinfo(container: ServiceContainer, state: State, usage: TrafficUsage) -> None:
    """Publish the subscription-userinfo header: raw used bytes with month-end expiry.

    ``used_bytes`` 与 ``limit_bytes_for`` 都是原始字节（上限按二进制 GiB 计），直接写入即可
    让客户端的进度比例与熔断口径一致；末尾不带换行，避免把 Caddy 的响应头撑断。
    未部署订阅时 Caddyfile 不引用这个文件，不再维护。
    """
    if not state.deploy_subscription:
        return
    payload = (
        f"upload=0; download={usage.used_bytes}; total={limit_bytes_for(state)}; "
        f"expire={period_end_epoch(usage.period)}"
    )
    path = container.userinfo_file()
    if container.fs.exists(path) and container.fs.read_text(path) == payload:
        return
    container.fs.write_atomic(path, payload.encode(), mode=0o600)


def sync_cdn_traffic(container: ServiceContainer, state: State) -> TrafficGuardOutcome:
    """Sample the mangle counters and enforce the CDN traffic ceiling."""
    if not get_topology(state.protocol).traffic_guard:
        raise ConfigError(f"{state.protocol.value} 不使用 CDN 流量保护")
    with container.lock.acquire(container.paths.runtime_write_lock):
        locked_state = StateStore(container.fs, container.paths).load_state()
        limit_bytes = limit_bytes_for(locked_state)
        period = container.clock.now_utc().strftime("%Y-%m")
        try:
            previous: TrafficUsage | None = read_traffic_usage(container)
            corrupt = False
        except StateError:
            quarantine_traffic_usage(container)
            previous, corrupt = None, True
        if corrupt:
            # 检查点不可读时不能静默按 0 重新计数：直接落到阻断态。
            apply_cdn_traffic_state(
                container,
                locked_state,
                replace(_period_usage(period, TrafficCounters(0, 0)), blocked=True),
                blocked=True,
            )
            raise StateError(
                "cdn-traffic.json 已损坏并备份为 cdn-traffic.json.invalid，已按阻断处理"
            )
        failure: ExternalCommandError | None = None
        for attempt in range(_SAMPLE_ATTEMPTS):
            try:
                container.mangle.ensure_rules()
                counters = container.mangle.read_counters()
                failure = None
                break
            except ExternalCommandError as exc:
                failure = exc
                if attempt == _SAMPLE_ATTEMPTS - 1:
                    break
                container.clock.sleep(_SAMPLE_RETRY_SECONDS)
        if failure is not None:
            # 重试后仍读不到计数器：无法证明用量安全，落一次阻断态并等人工确认。
            baseline = (
                previous
                if previous is not None
                else _period_usage(period, TrafficCounters(uplink_bytes=0, downlink_bytes=0))
            )
            if not (baseline.blocked and baseline.enforced):
                apply_cdn_traffic_state(
                    container, locked_state, replace(baseline, blocked=True), blocked=True
                )[0]
            raise failure
        transition: Transition = "none"
        if previous is None:
            usage = _period_usage(period, counters)
        elif previous.period != period:
            if previous.blocked:
                transition = "unblocked_new_period"
            usage = _period_usage(period, counters)
        else:
            increment = counters.downlink_bytes - previous.last_downlink
            if counters.downlink_bytes < previous.last_downlink:
                # The chain was rebuilt and restarted counting: take the absolute value.
                increment = counters.downlink_bytes
            usage = replace(
                previous,
                used_bytes=previous.used_bytes + increment,
                last_uplink=counters.uplink_bytes,
                last_downlink=counters.downlink_bytes,
            )
        if not usage.blocked and usage.used_bytes >= limit_bytes:
            usage = replace(usage, blocked=True)
            transition = "blocked"
        previous_blocked = False if previous is None else previous.blocked
        previous_pending = previous is not None and not previous.enforced
        if usage.blocked != previous_blocked or previous_pending:
            usage = apply_cdn_traffic_state(container, locked_state, usage, blocked=usage.blocked)[
                0
            ]
        else:
            # Nothing to switch: this successful sample completes the current target.
            usage = replace(usage, enforced=True)
            write_userinfo(container, locked_state, usage)
            save_traffic_usage(container, usage)
        return TrafficGuardOutcome(usage=usage, limit_bytes=limit_bytes, transition=transition)


def _period_usage(period: str, counters: TrafficCounters) -> TrafficUsage:
    """A zero-usage checkpoint that restarts counting from the current counters."""
    return TrafficUsage(
        schema_version=TRAFFIC_USAGE_SCHEMA_VERSION,
        period=period,
        used_bytes=0,
        last_uplink=counters.uplink_bytes,
        last_downlink=counters.downlink_bytes,
        blocked=False,
        enforced=False,
    )
