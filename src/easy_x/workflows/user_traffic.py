"""Per-user traffic ledger: UUID assignment, monotonic deltas, fail-open quarantine."""

import json
import uuid
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from types import MappingProxyType

from easy_x.adapters.xray_stats import UserTrafficCounters
from easy_x.domain.constants import USER_TRAFFIC_SCHEMA_VERSION
from easy_x.domain.errors import EasyXError, ExternalCommandError, StateError
from easy_x.domain.models import State
from easy_x.domain.validators import parse_bool, parse_int
from easy_x.renderers import resolved_xray_clients
from easy_x.workflows.container import (
    USER_TRAFFIC_SERVICE,
    USER_TRAFFIC_TIMER,
    ServiceContainer,
)
from easy_x.workflows.state_store import StateStore

USER_TRAFFIC_LABEL = "user-traffic.json"
# 采样频率：开机 30 秒后首次、此后每 60 秒一次。
_POLL_SECONDS = "60s"
_BOOT_SECONDS = "30s"


@dataclass(frozen=True)
class UserTrafficRecord:
    """One user's accumulated bytes, last folded reading and current whitelist membership."""

    uuid: str
    uplink_bytes: int
    downlink_bytes: int
    last_uplink: int
    last_downlink: int
    active: bool


@dataclass(frozen=True)
class UserTrafficLedger:
    """The persisted per-user ledger of exactly one UTC billing period."""

    schema_version: int
    period: str
    updated_at: str
    xray_invocation_id: str
    users: Mapping[str, UserTrafficRecord]


@dataclass(frozen=True)
class UserTrafficOutcome:
    """Ledger after one sample plus whether it was rebuilt and whether it changed."""

    ledger: UserTrafficLedger
    corrupt: bool
    changed: bool


@dataclass(frozen=True)
class UserTrafficRow:
    """One display row of :func:`user_traffic_summary`; never carries a UUID."""

    username: str
    uplink_bytes: int
    downlink_bytes: int
    total_bytes: int
    active: bool


@dataclass(frozen=True)
class UserTrafficSummary:
    """Read-only view of the ledger for the CLI, with corruption kept as a flag."""

    period: str | None
    updated_at: str | None
    corrupt: bool
    rows: tuple[UserTrafficRow, ...]


def reconcile_user_vless_uuids(state: State) -> State:
    """Give every allowed user their own VLESS UUID, in place and without rotation.

    The mapping is only ever produced here (inside the runtime write lock), so an
    already matching mapping returns the very same ``State`` object and callers can
    tell whether they owe a ``save_state`` from ``reconciled is not state``.
    """
    allowed = state.subscription_config.allowed_tokens
    existing = state.user_vless_uuids
    if existing and set(existing) == set(allowed):
        return state
    users = sorted(allowed)
    if not existing:
        # pending：单用户（含 deploy_subscription=False 的单 owner）沿用旧共享 UUID 不轮换，
        # 多用户则全员硬切，绝不复用旧共享 UUID。
        new_mapping = (
            {users[0]: state.vless_uuid}
            if len(users) == 1
            else {user: str(uuid.uuid4()) for user in users}
        )
    else:
        # 已迁移：同名保号，仅大小写改名沿用旧 UUID，新人发新 UUID，删者自然剔除。
        old_by_lower = {name.lower(): value for name, value in existing.items()}
        new_mapping = {
            user: existing.get(user) or old_by_lower.get(user.lower()) or str(uuid.uuid4())
            for user in users
        }
    return replace(state, user_vless_uuids=new_mapping)


def read_user_traffic(container: ServiceContainer) -> UserTrafficLedger | None:
    """Read the persisted ledger, validating every field once at this IO boundary."""
    path = container.paths.user_traffic_file
    if not container.fs.exists(path):
        return None
    try:
        loaded: object = json.loads(container.fs.read_text(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateError("user-traffic.json 无法读取或不是合法 JSON") from exc
    if not isinstance(loaded, Mapping):
        raise StateError("user-traffic.json 必须是 JSON 对象")
    schema_version = parse_int(loaded, "schema_version", label=USER_TRAFFIC_LABEL)
    if schema_version != USER_TRAFFIC_SCHEMA_VERSION:
        raise StateError(f"user-traffic.json schema_version 必须是 {USER_TRAFFIC_SCHEMA_VERSION}")
    period = loaded.get("period")
    if not isinstance(period, str) or not period:
        raise StateError("user-traffic.json period 缺失")
    updated_at = loaded.get("updated_at")
    if not isinstance(updated_at, str):
        raise StateError("user-traffic.json updated_at 必须是字符串")
    invocation_id = loaded.get("xray_invocation_id")
    if not isinstance(invocation_id, str):
        raise StateError("user-traffic.json xray_invocation_id 必须是字符串")
    raw_users = loaded.get("users")
    if not isinstance(raw_users, Mapping):
        raise StateError("user-traffic.json users 必须是 JSON 对象")
    users: dict[str, UserTrafficRecord] = {}
    for username, entry in raw_users.items():
        if not isinstance(username, str) or not username:
            raise StateError("user-traffic.json users 的键必须是非空用户名")
        if not isinstance(entry, Mapping):
            raise StateError("user-traffic.json users 的每项必须是 JSON 对象")
        user_uuid = entry.get("uuid")
        if not isinstance(user_uuid, str) or not user_uuid:
            raise StateError("user-traffic.json users 的 uuid 必须是非空字符串")
        record = UserTrafficRecord(
            uuid=user_uuid,
            uplink_bytes=parse_int(entry, "uplink_bytes", label=USER_TRAFFIC_LABEL),
            downlink_bytes=parse_int(entry, "downlink_bytes", label=USER_TRAFFIC_LABEL),
            last_uplink=parse_int(entry, "last_uplink", label=USER_TRAFFIC_LABEL),
            last_downlink=parse_int(entry, "last_downlink", label=USER_TRAFFIC_LABEL),
            active=parse_bool(entry, "active", label=USER_TRAFFIC_LABEL),
        )
        if (
            min(
                record.uplink_bytes,
                record.downlink_bytes,
                record.last_uplink,
                record.last_downlink,
            )
            < 0
        ):
            raise StateError("user-traffic.json 的流量字节必须是非负整数")
        users[username] = record
    return UserTrafficLedger(
        schema_version=schema_version,
        period=period,
        updated_at=updated_at,
        xray_invocation_id=invocation_id,
        users=MappingProxyType(users),
    )


def save_user_traffic(container: ServiceContainer, ledger: UserTrafficLedger) -> None:
    """Persist the ledger inside the active write lock."""
    document = {
        "schema_version": ledger.schema_version,
        "period": ledger.period,
        "updated_at": ledger.updated_at,
        "xray_invocation_id": ledger.xray_invocation_id,
        "users": {
            username: {
                "uuid": record.uuid,
                "uplink_bytes": record.uplink_bytes,
                "downlink_bytes": record.downlink_bytes,
                "last_uplink": record.last_uplink,
                "last_downlink": record.last_downlink,
                "active": record.active,
            }
            for username, record in ledger.users.items()
        },
    }
    payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    container.fs.write_atomic(
        container.paths.user_traffic_file, payload.encode("utf-8"), mode=0o600
    )


def quarantine_user_traffic(container: ServiceContainer) -> None:
    """Move an unreadable ledger aside so the next sample can rebuild it fail-open."""
    path = container.paths.user_traffic_file
    with suppress(OSError):
        container.fs.write_atomic(
            path.parent / f"{path.name}.invalid", container.fs.read_bytes(path), mode=0o600
        )
    container.fs.remove(path)


def sync_user_traffic(container: ServiceContainer, state: State) -> UserTrafficOutcome:
    """Sample the Xray user counters once and fold them into the monthly ledger.

    ``state`` 只是调用方手里的快照：真正决定差分目标的是锁内重载的 ``state.json``，
    因为并发的 ``apply`` / ``edit-sub`` 可能已经换掉用户表或 UUID。
    """
    with container.lock.acquire(container.paths.runtime_write_lock):
        locked_state = StateStore(container.fs, container.paths).load_state()
        clients = dict(resolved_xray_clients(locked_state))
        now = container.clock.now_utc()
        period = now.strftime("%Y-%m")
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            previous: UserTrafficLedger | None = read_user_traffic(container)
            corrupt = False
        except StateError:
            # 账本不可读时 fail-open：这里只记账本待隔离，绝不阻断代理。
            previous, corrupt = None, True
        snapshot = container.xray_stats.read_snapshot()
        if not snapshot.invocation_id:
            raise ExternalCommandError("Xray InvocationID 不可用，跳过本次采样")
        if corrupt:
            # 采样已到手才隔离坏账本：本次跳过时坏文件仍留在盘上，下一轮依旧按损坏重建
            # 归零锚定，不会误判成干净首次采样而把进程启动以来的全量计数灌进账本。
            quarantine_user_traffic(container)
        same_month = None if previous is None or previous.period != period else previous
        reanchor_zero = corrupt or (previous is not None and same_month is None)
        restarted = same_month is None or (same_month.xray_invocation_id != snapshot.invocation_id)
        # 同月账本才按 UUID 找回改名前的旧键；跨月整体丢弃，不做跨键沿用。
        prev_by_uuid = (
            {}
            if same_month is None
            else {record.uuid: (name, record) for name, record in same_month.users.items()}
        )
        claimed_old_names: set[str] = set()
        new_users: dict[str, UserTrafficRecord] = {}
        for email, uid in clients.items():
            current = snapshot.counters.get(email, UserTrafficCounters(0, 0))
            previous_record: UserTrafficRecord | None = None
            if same_month is not None:
                previous_record = same_month.users.get(email)
                if previous_record is None and uid in prev_by_uuid:
                    # 仅大小写改名时沿用旧键的累计值；同月按 UUID 认领，避免重复入账。
                    old_name, previous_record = prev_by_uuid[uid]
                    claimed_old_names.add(old_name)
            if reanchor_zero:
                # 分支 A：损坏重建或 UTC 月翻，累计归零并只把当前读数当成基线。
                uplink_bytes, downlink_bytes = 0, 0
            elif previous_record is None or previous_record.uuid != uid:
                # 分支 B：干净首次采样、新增用户或同名删建，直接以当前读数起算。
                uplink_bytes, downlink_bytes = current.uplink_bytes, current.downlink_bytes
            else:
                # 分支 C：同月同 UUID 的存量用户，只把增量加进累计值。
                delta_up = (
                    current.uplink_bytes
                    if restarted or current.uplink_bytes < previous_record.last_uplink
                    else current.uplink_bytes - previous_record.last_uplink
                )
                delta_down = (
                    current.downlink_bytes
                    if restarted or current.downlink_bytes < previous_record.last_downlink
                    else current.downlink_bytes - previous_record.last_downlink
                )
                uplink_bytes = previous_record.uplink_bytes + delta_up
                downlink_bytes = previous_record.downlink_bytes + delta_down
            new_users[email] = UserTrafficRecord(
                uuid=uid,
                uplink_bytes=uplink_bytes,
                downlink_bytes=downlink_bytes,
                last_uplink=current.uplink_bytes,
                last_downlink=current.downlink_bytes,
                active=True,
            )
        if same_month is not None:
            # 同月删除的用户保留累计值做历史展示；跨月翻页时整体丢弃。
            for old_name, record in same_month.users.items():
                if old_name in clients or old_name in claimed_old_names:
                    continue
                new_users[old_name] = replace(record, active=False)
        previous_users = {} if previous is None else dict(previous.users)
        changed = (
            corrupt
            or previous is None
            or previous.period != period
            or previous.xray_invocation_id != snapshot.invocation_id
            or previous_users != new_users
        )
        if not changed and previous is not None:
            return UserTrafficOutcome(ledger=previous, corrupt=corrupt, changed=False)
        ledger = UserTrafficLedger(
            schema_version=USER_TRAFFIC_SCHEMA_VERSION,
            period=period,
            updated_at=now_iso,
            xray_invocation_id=snapshot.invocation_id,
            users=MappingProxyType(new_users),
        )
        save_user_traffic(container, ledger)
        return UserTrafficOutcome(ledger=ledger, corrupt=corrupt, changed=True)


def flush_user_traffic_best_effort(container: ServiceContainer, state: State) -> bool:
    """Fold the not-yet-sampled traffic into the ledger before a managed Xray restart."""
    if not state.user_vless_uuids or not container.systemd.is_active(container.proxy_unit(state)):
        return False
    try:
        sync_user_traffic(container, state)
    except (EasyXError, OSError):
        return False
    return True


def ensure_user_traffic_units(container: ServiceContainer) -> None:
    """Install and enable the 60 秒按用户采样单元：安装器与 apply 共用，支持幂等补齐。"""
    container.systemd.install_units(
        (
            (
                USER_TRAFFIC_SERVICE,
                container.systemd.render_service_unit(
                    description="easy_x per-user traffic sync",
                    exec_start=f"{container.paths.command_path} user-traffic-sync",
                    unit_type="oneshot",
                    restart="no",
                ),
            ),
            (
                USER_TRAFFIC_TIMER,
                container.systemd.render_timer_unit(
                    description="easy_x per-user traffic sync timer",
                    unit=USER_TRAFFIC_SERVICE,
                    on_unit_active_sec=_POLL_SECONDS,
                    on_boot_sec=_BOOT_SECONDS,
                    accuracy_sec="5s",
                ),
            ),
        )
    )
    container.systemd.enable_and_start(USER_TRAFFIC_TIMER)


def user_traffic_summary(container: ServiceContainer) -> UserTrafficSummary:
    """Read-only per-user totals; never writes to disk and never exposes a UUID."""
    state = StateStore(container.fs, container.paths).load_state()
    try:
        ledger: UserTrafficLedger | None = read_user_traffic(container)
        corrupt = False
    except StateError:
        # 只读路径不隔离不重建：账本留给下一次 user-traffic-sync 或 apply 处理。
        ledger, corrupt = None, True
    records = {} if ledger is None else dict(ledger.users)
    rows = [
        _summary_row(username, records.pop(username, None), active=True)
        for username in sorted(state.subscription_config.allowed_tokens)
    ]
    rows += [_summary_row(username, record, active=False) for username, record in records.items()]
    rows.sort(key=lambda row: (-row.total_bytes, row.username))
    return UserTrafficSummary(
        period=None if ledger is None else ledger.period,
        updated_at=None if ledger is None else ledger.updated_at,
        corrupt=corrupt,
        rows=tuple(rows),
    )


def _summary_row(
    username: str, record: UserTrafficRecord | None, *, active: bool
) -> UserTrafficRow:
    """One summary row: a whitelisted user without ledger history counts as zero bytes."""
    uplink = 0 if record is None else record.uplink_bytes
    downlink = 0 if record is None else record.downlink_bytes
    return UserTrafficRow(
        username=username,
        uplink_bytes=uplink,
        downlink_bytes=downlink,
        total_bytes=uplink + downlink,
        active=active,
    )
