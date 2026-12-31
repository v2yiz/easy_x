"""Command line entry point: argument parsing, privilege gating and workflow dispatch."""

import argparse
import json
import os
import platform
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, replace
from functools import partial
from importlib import metadata
from pathlib import Path
from typing import TextIO

from easy_x.adapters.core_installer import resolve_local_arch
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.probe_log import analyze_probe_logs
from easy_x.cli.prompts import (
    AWS_KEY_ID_ENV,
    AWS_SECRET_ENV,
    CF_TOKEN_ENV,
    PromptIO,
    StdioPromptIO,
    collect_install_answers,
    env_credential,
    prompt_cf_node_prefix,
    prompt_confirm,
    prompt_direct_node_name,
    prompt_grub_pc,
    prompt_purge_scope,
    prompt_residue_action,
    prompt_scheduled_reboot,
    prompt_secret,
    prompt_ssh_port,
    prompt_sub_download_name,
    prompt_subscription_document,
    prompt_tcp_acceleration,
    prompt_text,
    prompt_zone_setting_retry,
)
from easy_x.domain.cdn_edges import cdn_auto_group_name, fixed_cdn_endpoints
from easy_x.domain.constants import CF_OWNED_COMMENT_PREFIX
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    EasyXError,
    ExternalCommandError,
    StateError,
    UserInputError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import get_topology
from easy_x.domain.units import format_gb, format_gb_whole
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_fqdn,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.workflows import (
    cloud_purge,
    host_init,
    install,
    lifecycle,
    rulesets,
    traffic_guard,
    uninstall,
    user_traffic,
)
from easy_x.workflows._common import listening_tcp_ports, sshd_listening_ports
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

DEFAULT_VERSION = "0.39.2"
_SKYLINE_LABELS: Mapping[str, str] = {
    "active": "已激活",
    "pending_reboot": "待重启生效",
    "pending_activation": "待激活",
    "degraded": "降级",
    "skipped": "无需续装",
}
_SUMMARY_FIELDS: tuple[str, ...] = (
    "cf_node_domain",
    "direct_domain",
    "subscription_domain",
    "cf_origin_domain",
)
_SHOW_HINT = "后续可随时手动执行 sudo easy_x show 再次查看订阅与节点信息"

_EXIT_CODES: tuple[tuple[type[EasyXError], int], ...] = (
    (UserInputError, 2),  # 含 ValidationError
    (ConfigError, 4),
    (StateError, 4),
    (ExternalCommandError, 5),
    (CloudApiError, 6),
    (VerificationError, 7),
)
_Handler = Callable[[argparse.Namespace, ServiceContainer, PromptIO, TextIO], int]
# stdout 永远最多一份文档：成功文档已写出后，`main()` 的猝死分支不得再拼一份
# `{"error": …}`，否则解析方按第一份读到成功、再也看不到失败。
_JSON_DOCUMENT_WRITTEN = False


def main(
    argv: Sequence[str] | None = None,
    *,
    container: ServiceContainer | None = None,
    is_root: Callable[[], bool] | None = None,
    io: PromptIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run one CLI invocation and return the process exit code."""
    global _JSON_DOCUMENT_WRITTEN  # 每次调用都面对新的 stdout 文档
    _JSON_DOCUMENT_WRITTEN = False
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    prompt_io = StdioPromptIO() if io is None else io
    root_check = is_root
    if root_check is None:
        root_check = lambda: os.geteuid() == 0  # noqa: E731 - single CLI default
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        if args.command == "hellogfw":
            if args.log_file is not None:
                return _cmd_hellogfw(args, container, prompt_io, out)
            if not root_check():
                _report_error(args, out, err, "该命令需要 root 权限，请使用 sudo 运行")
                return 3
            return _cmd_hellogfw(args, _service(container), prompt_io, out)
        if not root_check():
            _report_error(args, out, err, "该命令需要 root 权限，请使用 sudo 运行")
            return 3
        return _HANDLERS[args.command](args, _service(container), prompt_io, out)
    except KeyboardInterrupt as exc:
        message = str(exc)
        err.write(f"已中断：{message}\n" if message else "已中断\n")
        return 130
    except EasyXError as exc:
        _report_error(args, out, err, str(exc))
        return _exit_code(exc)
    except Exception as exc:  # 未预期异常只回报类型名，避免异常文本带出密钥
        _report_error(args, out, err, f"内部错误：{type(exc).__name__}")
        return 1


def _service(container: ServiceContainer | None) -> ServiceContainer:
    return ServiceContainer.production() if container is None else container


def _exit_code(exc: EasyXError) -> int:
    """The process exit code ``_EXIT_CODES`` assigns to one domain error."""
    for error_type, exit_code in _EXIT_CODES:
        if isinstance(exc, error_type):
            return exit_code
    return 1


def _write_json(out: TextIO, payload: Mapping[str, object]) -> None:
    global _JSON_DOCUMENT_WRITTEN  # 标记 stdout 已经有一份文档
    # 先置位再写：`write`/`flush` 抛 OSError 时 stdout 上可能已经落了一半文档，
    # 再让 `_report_error` 追加第二份 JSON 文档，解析方会读到两份互相矛盾的结论。
    _JSON_DOCUMENT_WRITTEN = True
    out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    out.flush()


def _report_error(args: argparse.Namespace, out: TextIO, err: TextIO, message: str) -> None:
    """Report one failure as the structured document --json promises, else as text.

    stdout 已经落过一份文档时失败只写 stderr：一次调用最多一份 JSON 文档，否则解析方
    按第一份读到成功就再也看不到失败。
    """
    if args.json and not _JSON_DOCUMENT_WRITTEN:
        _write_json(out, {"error": message})
    else:
        err.write(f"错误：{message}\n")


def _write_lines(out: TextIO, lines: Sequence[str]) -> None:
    for line in lines:
        out.write(line + "\n")
    out.flush()


def _show_lines(info: lifecycle.ShowSummary) -> list[str]:
    """The subscription and node disclosure shared by ``show`` and a finished install."""
    subscriptions = [
        f"订阅（{username}）：{url}" for username, url in info.subscription_urls.items()
    ] or ["订阅：未部署（本机只输出节点链接）"]
    lines = [
        f"协议：{info.protocol.value}",
        *subscriptions,
        *(
            f"节点（{username}）：{uri}"
            for username, uris in info.node_uris.items()
            for uri in uris
        ),
    ]
    if info.pending_migration:
        lines.append("提示：尚未执行 sudo easy_x apply，以下节点仍是旧的共享 UUID")
    return lines


def _traffic_payload(summary: user_traffic.UserTrafficSummary) -> dict[str, object]:
    """The one document ``user-traffic-sync --json`` and ``users-traffic --json`` print."""
    return {
        "period": summary.period,
        "updated_at": summary.updated_at,
        "corrupt": summary.corrupt,
        "users": [
            {
                "username": row.username,
                "uplink_bytes": row.uplink_bytes,
                "downlink_bytes": row.downlink_bytes,
                "total_bytes": row.total_bytes,
                "active": row.active,
            }
            for row in summary.rows
        ],
    }


def _traffic_lines(summary: user_traffic.UserTrafficSummary) -> list[str]:
    """The human view both traffic commands print: period, ledger health, per-user rows."""
    lines = [
        f"周期：{summary.period or '尚无数据'}",
        f"更新：{summary.updated_at or '-'}",
    ]
    if summary.corrupt:
        lines.append("用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）")
    if summary.period is None or not summary.rows:
        lines.append("尚无用户流量记录，等待 user-traffic-sync 或 60 秒定时器采样")
    lines.extend(
        f"{row.username}：上行 {format_gb(row.uplink_bytes)}"
        f" / 下行 {format_gb(row.downlink_bytes)}"
        f" / 合计 {format_gb(row.total_bytes)}（{'在用' if row.active else '已停用'}）"
        for row in summary.rows
    )
    return lines


def _read_bytes(container: ServiceContainer | None, path: Path) -> bytes:
    """Read a user supplied file through the file port, rootless when necessary."""
    try:
        if container is not None:
            return container.fs.read_bytes(path)
        return AtomicFileStore().read_bytes(path)
    except OSError as exc:
        raise UserInputError(f"无法读取文件 {path}") from exc


def _env_secret(io: PromptIO, name: str) -> SecretStr | None:
    value = env_credential(io, name)
    return None if value is None else SecretStr(value)


def _warn_on_proxied_session(io: PromptIO) -> None:
    """Warn when this shell reaches sshd from loopback or a private address."""
    fields = (io.get_env("SSH_CONNECTION") or "").split()
    if not fields:
        return
    client = fields[0]
    if client not in {"127.0.0.1", "::1"} and not (
        client.count(".") == 3 and is_ssrf_private_ipv4(client)
    ):
        return
    io.write(
        f"警告：当前会话来自 {client}（回环/内网地址），说明你在经本机代理或跳板回连；"
        "接下来的步骤会重启代理核心，可能把这根连接掐断，建议先 nohup/tmux 再继续。\n"
    )


def _resolve_arch(explicit: str | None) -> str:
    return resolve_local_arch(platform.machine()) if explicit is None else explicit


def _require_confirmation(io: PromptIO, args: argparse.Namespace, label: str) -> None:
    if prompt_confirm(io, label, assume_yes=bool(args.yes)):
        return
    raise UserInputError("需要 --yes 或交互确认后才执行该操作")


def _confirm_dns_takeover(io: PromptIO, record: DnsRecord, new_content: str) -> bool:
    """Ask before replacing a same-name DNS record that conflicts with the new one."""
    if record.comment.startswith(CF_OWNED_COMMENT_PREFIX):
        label = (
            f"DNS 记录 {record.record_type} {record.name} 是 easy_x 自有记录"
            f"（当前内容 {record.content}，注释 {record.comment}），与本次要写入的记录类型互斥，"
            f"接管并覆盖为 {new_content}"
        )
    else:
        label = (
            f"DNS 记录 {record.record_type} {record.name} 已存在且不属于 easy_x"
            f"（当前内容 {record.content}，注释 {record.comment or '空'}），"
            f"接管并覆盖为 {new_content}"
        )
    return prompt_confirm(io, label)


def _choose_grub_pc(io: PromptIO, container: ServiceContainer) -> str | None:
    """Ask which disk grub-pc should install to when it cannot ask for one itself."""
    # `-p` 已经返回绝对路径（/dev/vda），而下游 debconf 的 `grub-pc/install_devices`
    # 要的也是绝对路径，所以只给非绝对路径补前缀。
    listing = container.runner.run(["lsblk", "-dpno", "NAME,SIZE"]).stdout
    disks: list[str] = []
    for fields in map(str.split, listing.splitlines()):
        if not fields:
            continue
        device = fields[0]
        disks.append(device if device.startswith("/") else f"/dev/{device}")
    return prompt_grub_pc(io, disks=disks)


def _offer_reboot(container: ServiceContainer, io: PromptIO, *, required: bool) -> None:
    """Offer the closing reboot, retiring the old sshd ports first when there are any.

    ``required`` marks the install path: it always offers the reboot, because a fresh
    deployment only takes effect after one. ``init`` only asks when it still has ports to
    retire.
    """
    stale = host_init.stale_ssh_ports(container)
    if not required and not stale:
        return
    io.write("收尾：安装完成后需要重启一次，加速与内核改动才会生效。\n")
    if stale:
        io.write(
            f"  - 旧端口 {'、'.join(str(port) for port in stale)} 仍可连"
            "（sshd 在监听或 UFW 仍放行）\n"
        )
        actions = {
            "1": "reboot-retire",
            "2": "retire",
            "3": "skip",
        }
        io.write(
            "  1. 收掉旧端口并立即重启（先另开终端用新端口验证过再选）\n"
            "  2. 只收掉旧端口，稍后自己重启\n"
            "  3. 稍后自己重启（不动旧端口，默认）\n"
        )
    else:
        actions = {"1": "reboot", "2": "skip"}
        io.write("  1. 立即重启\n  2. 稍后自己重启（默认）\n")
    choice = io.read_line("选择: ").strip()
    action = actions.get(choice)
    if action in {None, "skip"}:
        io.write("已结束：稍后请执行 sudo reboot 让改动生效。\n")
        return
    if action in {"reboot-retire", "retire"}:
        retired = host_init.retire_stale_ssh_ports(container)
        io.write(f"已收掉旧端口：{'、'.join(str(port) for port in retired)}\n")
    if action == "retire":
        return
    marker = StateStore(container.fs, container.paths).load_host_init_marker()
    new_port = None if marker is None else marker.ssh_port
    if stale:
        io.write(
            f"即将重启：请用 ssh -p {new_port} 连接；若连不上，用云控制台 VNC 执行 "
            f"sudo ufw allow {stale[0]}/tcp comment easy_x-managed 恢复旧端口放行。\n"
        )
    else:
        io.write("即将重启：重启后执行 sudo easy_x status 复核部署状态。\n")
    # -i (--ignore-inhibitors) 忽略后台 unattended-upgrades 或另开终端测新端口的多会话锁，
    # 仍走完整 systemd 优雅关机流程，不跳过服务停机与落盘。
    result = container.runner.run(["systemctl", "reboot", "-i"])
    if result.returncode != 0:
        reason = "；".join(line.strip() for line in result.stderr.splitlines() if line.strip())
        detail = f"：{reason}" if reason else ""
        raise ExternalCommandError(
            f"触发重启失败（退出码 {result.returncode}）{detail}：请手动执行 sudo reboot"
        )
    # systemd 接单后要十几秒才真正进入关机，期间终端无响应是正常的。
    io.write(
        "已提交重启：systemd 通常需要 10-20 秒才开始关机，期间终端会短暂无响应，"
        "请勿重复执行 sudo reboot。\n"
    )
    # 返回码 0 只代表请求已交给 systemd：容器化 VPS、屏蔽的 reboot.target 或被取消的作业
    # 都会静默不重启，所以再确认作业队列里真有关机作业；查询失败说明已在关机。
    try:
        jobs = container.runner.run(["systemctl", "list-jobs", "--no-legend"], timeout=5.0)
    except ExternalCommandError:
        return
    if jobs.returncode == 0 and not any(
        target in jobs.stdout
        for target in (
            "shutdown.target",
            "reboot.target",
            "final.target",
            "systemd-reboot.service",
        )
    ):
        raise ExternalCommandError(
            "重启未生效：systemd 未排队 shutdown 作业，请手动执行 sudo reboot"
        )


def _ask_ssh_port(io: PromptIO, container: ServiceContainer, *, recorded: int | None) -> int | None:
    """Ask the one-time SSH port question and resolve "keep" for this host's state.

    A recorded port means "keep" keeps it. Without one, "keep" means going back to the
    image's own ``Port`` lines, so any easy_x drop-in left behind by an interrupted run is
    dropped — the menu says so instead of showing a port the tool is about to move away
    from.
    """
    current_ports = host_init.current_ssh_ports(container)
    busy_ports = listening_tcp_ports(container) - sshd_listening_ports(container)
    drop_in_ports = host_init.drop_in_ssh_ports(container)
    if recorded is not None:
        keep_text = f"保持现状（{recorded}）"
    else:
        base = host_init.base_ssh_ports(container)
        note = f"；撤掉 easy_x 写的 {'、'.join(map(str, drop_in_ports))}" if drop_in_ports else ""
        keep_text = f"保持现状（{base[0]}{note}）"
    return prompt_ssh_port(
        io,
        current_ports=current_ports,
        listening_ports=busy_ports,
        keep_port=recorded,
        keep_text=keep_text,
    )


def _cmd_init(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    if not io.is_tty():
        raise UserInputError("init 只支持交互运行：请在终端中运行")
    _warn_on_proxied_session(io)
    current_ports = host_init.current_ssh_ports(container)
    try:
        existing = StateStore(container.fs, container.paths).load_host_init_marker()
    except (ConfigError, StateError):
        if not args.force:
            raise
        existing = None
    if existing is None:
        result = host_init.run_init(
            container,
            tcp_acceleration=prompt_tcp_acceleration(io),
            ssh_port=_ask_ssh_port(io, container, recorded=None),
            arch=_resolve_arch(args.arch),
            force=bool(args.force),
            choose_grub_pc=partial(_choose_grub_pc, io, container),
            on_step=lambda message: io.write(f"{message}\n"),
        )
    elif args.force:
        # --force 重放整条主机基线（apt/时区/sysctl/UFW/Fail2ban），加速模式沿用标记；
        # 端口“保持现状”时按标记里的端口重放，菜单也直接写那个端口。
        result = host_init.run_init(
            container,
            ssh_port=_ask_ssh_port(io, container, recorded=existing.ssh_port),
            arch=_resolve_arch(args.arch),
            force=True,
            choose_grub_pc=partial(_choose_grub_pc, io, container),
            on_step=lambda message: io.write(f"{message}\n"),
        )
    else:
        # 漂移判定要在端口提问之前：菜单要能写清“保持现状”到底是哪个端口。
        try:
            host_init.require_initialized(container)
            drift: str | None = None
        except ConfigError as exc:
            drift = str(exc)
        chosen = _ask_ssh_port(io, container, recorded=existing.ssh_port)
        # 只有端口侧的漂移能就地修；其它不变量仍需 --force，别在这里白跑一趟。
        port_drifted = drift is not None and host_init.has_ssh_port_drift(container)
        if chosen is None and port_drifted:
            result = host_init.HostInitResult(
                marker=host_init.clear_ssh_port(container),
                status="ssh_port_cleared",
            )
        elif chosen is not None and (chosen != existing.ssh_port or port_drifted):
            live_sshd_ports = sshd_listening_ports(container)
            already_listening = (
                chosen in live_sshd_ports if live_sshd_ports else chosen in current_ports
            )
            result = host_init.HostInitResult(
                marker=host_init.change_ssh_port(container, port=chosen),
                # 端口已经在听时只是补齐了配置，不能报成“已迁”。
                status="ssh_port_repaired" if already_listening else "ssh_port_changed",
            )
        else:
            result = host_init.HostInitResult(
                marker=existing,
                status="already_initialized",
                warnings=() if drift is None else (drift,),
            )
    marker = result.marker
    if args.json:
        # 结果先落 stdout：选「立即重启」且命令成功时进程会随机器一起被杀，挪到重启
        # 之后再写就永远送不达。重启失败也只报在人面向的 io 流里（生产环境就是
        # stderr），绝不再往 out 追加第二份文档。
        _write_json(
            out,
            {
                "initialized": True,
                "status": result.status,
                "tcp_acceleration": marker.tcp_acceleration,
                "ssh_port": marker.ssh_port,
                "warnings": list(result.warnings),
            },
        )
        try:
            _offer_reboot(container, io, required=False)
        except EasyXError as exc:
            io.write(f"错误：{exc}\n")
            return _exit_code(exc)
        return 0
    _write_lines(
        out,
        [
            {
                "already_initialized": "服务器初始化已完成（无需变更）",
                "ssh_port_changed": f"SSH 端口已迁到 {marker.ssh_port}",
                "ssh_port_repaired": (f"SSH 端口配置已修复为 {marker.ssh_port}（监听端口未变）"),
                "ssh_port_cleared": ("已撤销 easy_x 的 SSH 端口托管，sshd 回到镜像自带端口"),
                "initialized": "服务器初始化已完成",
            }[result.status],
            *(
                [
                    f"请保持当前会话，另开一个终端用 ssh -p {marker.ssh_port} "
                    "<用户>@<IP> 验证；确认可达后再关闭旧会话",
                    "改端口不会改动代理与订阅，不需要再执行 apply（UFW 与 Fail2ban 已同步）",
                ]
                if result.status == "ssh_port_changed"
                else []
            ),
            *(f"警告：{warning}" for warning in result.warnings),
            "下一步：sudo easy_x install",
        ],
    )
    _offer_reboot(container, io, required=False)
    return 0


def _cmd_install(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    if args.camouflage_seed < 1:
        raise UserInputError("--camouflage-seed 必须 >= 1")
    if not io.is_tty():
        raise UserInputError("install 只支持交互安装：请在终端中运行")
    _warn_on_proxied_session(io)
    store = StateStore(container.fs, container.paths)
    if store.state_exists():
        raise StateError("已存在 state.json，拒绝覆盖已安装节点")
    progress = store.load_progress()
    if progress is not None:
        # 有未完成的安装在先：先问怎么处理，免得填完问答才被"拒绝覆盖"挡回。
        action = prompt_residue_action(io, protocol=progress.protocol.value, stage=progress.stage)
        if action == "cancel":
            raise UserInputError("已取消安装（未做任何改动）")
        if action == "cleanup":
            report = uninstall.run_cleanup_partial(container)
            for step in report.reverted_steps:
                io.write(f"已回滚：{step}\n")
            for step, message in report.non_critical_errors:
                io.write(f"回滚失败（{step}）：{message}\n")
            if report.non_critical_errors:
                raise StateError(
                    "清理本机残留未完全成功（受管状态已移除，cleanup-partial 不再适用）："
                    "请按上面的失败步骤手工处理后重跑 sudo easy_x install"
                )
            io.write("本机残留已清理，继续本次安装\n")
    # 主机初始化是否可用不依赖部署凭据：已初始化先做基线校验；未初始化（含首次安装与
    # 上轮初始化半途中断残留）先问主机级选项（加速模式与 SSH 端口保护）再统一预检，
    # 避免填完域名与密钥才被拒，也让中断后重跑 install 可以把服务器初始化完整跑完。
    existing_marker = store.load_host_init_marker()
    tcp_acceleration = None
    ssh_port: int | None = None
    port_hint: str | None = None
    if existing_marker is None:
        tcp_acceleration = prompt_tcp_acceleration(io)
        ssh_port = _ask_ssh_port(io, container, recorded=None)
        port_hint = (
            f"SSH 端口将迁到 {ssh_port}"
            if ssh_port is not None
            else "SSH 端口保持镜像自带端口（不迁移、不托管）"
        )
        host_init.assert_init_ready(container, tcp_acceleration=tcp_acceleration, ssh_port=ssh_port)
    else:
        ssh_port = existing_marker.ssh_port
        try:
            host_init.assert_init_ready(container)
        except ConfigError:
            # 端口侧漂移（旧 Port 未注释、drop-in 丢失等）能就地修：问一次并落地，
            # 不让“重跑 install 把初始化跑完”变成必须另跑 init --force。
            if not host_init.has_ssh_port_drift(container):
                raise
            ssh_port = _ask_ssh_port(io, container, recorded=existing_marker.ssh_port)
            if ssh_port is None:
                host_init.clear_ssh_port(container)
                port_hint = "已按你的选择撤销 easy_x 的 SSH 端口托管"
            else:
                host_init.change_ssh_port(container, port=ssh_port)
                port_hint = f"SSH 端口已按你的选择处理为 {ssh_port}"
            port_hint += "（继续安装后请确认能连上）"
    if port_hint is not None:
        io.write(f"{port_hint}；请在云厂商安全组同步放行对应端口。\n")
    answers = collect_install_answers(io, http=container.http)
    # 定时重启策略在凭据全部收齐后问：命令行已给小时就不再问。
    reboot_hour = args.reboot_hour if args.reboot_hour is not None else prompt_scheduled_reboot(io)
    # 凭据收齐后逐步打印进度：每个安装步骤完成即输出一行，而不是装完才一次性汇报。
    result = install.run_install(
        container,
        install.InstallRequest.from_answers(
            protocol=answers.protocol,
            answers=answers.fields,
            cf_token=answers.cf_token,
            allowed_tokens=answers.allowed_tokens,
            aws_access_key_id=answers.aws_access_key_id,
            aws_secret_access_key=answers.aws_secret_access_key,
            arch=_resolve_arch(args.arch),
            tcp_acceleration=tcp_acceleration,
            ssh_port=ssh_port,
            scheduled_reboot_hour=reboot_hour,
            camouflage=args.camouflage,
            camouflage_seed=args.camouflage_seed,
            verify_public=bool(args.verify_public),
            deploy_subscription=answers.deploy_subscription,
        ),
        confirm_takeover=partial(_confirm_dns_takeover, io),
        choose_grub_pc=partial(_choose_grub_pc, io, container),
        retry_zone_setting=partial(prompt_zone_setting_retry, io),
        on_step=lambda message: io.write(f"{message}\n"),
    )
    state = result.state
    info = lifecycle.get_show_info(container)
    domains = {
        name: getattr(state, name) for name in _SUMMARY_FIELDS if getattr(state, name) is not None
    }
    if args.json:
        # 结果先落 stdout：选「立即重启」且命令成功时进程会随机器一起被杀，挪到重启
        # 之后再写就永远送不达。重启失败也只报在人面向的 io 流里（生产环境就是
        # stderr），绝不再往 out 追加第二份文档。
        _write_json(
            out,
            {
                "protocol": state.protocol.value,
                "domains": domains,
                "ssh_port": ssh_port,
                "subscription_urls": dict(info.subscription_urls),
                "node_uris": {username: list(uris) for username, uris in info.node_uris.items()},
                "warnings": list(result.warnings),
                "cloud_inventory": list(result.retained_cloud_inventory),
                "next": _SHOW_HINT,
            },
        )
        try:
            _offer_reboot(container, io, required=True)
        except EasyXError as exc:
            io.write(f"错误：{exc}\n")
            return _exit_code(exc)
        return 0
    _write_lines(
        out,
        [
            f"安装完成：{state.protocol.value}",
            *(
                [
                    f"SSH 端口已迁到 {ssh_port}（请先在云厂商安全组放行，"
                    f"并用 ssh -p {ssh_port} <用户>@<IP> 验证）"
                ]
                # 本次没动端口（沿用已登记端口）时不能报“已迁”。
                if port_hint is not None and ssh_port is not None
                else []
            ),
            *(f"{name}：{value}" for name, value in domains.items()),
            *(f"警告：{warning}" for warning in result.warnings),
            *(f"云资源：{entry}" for entry in result.retained_cloud_inventory),
            *_show_lines(info),
            _SHOW_HINT,
        ],
    )
    _offer_reboot(container, io, required=True)
    return 0


def _cmd_status(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    summary = lifecycle.get_status(container)
    usage = None if summary.traffic_usage is None else asdict(summary.traffic_usage)
    if args.json:
        _write_json(
            out,
            {
                "protocol": summary.protocol.value,
                "proxy_service_active": summary.proxy_service_active,
                "caddy_service_active": summary.caddy_service_active,
                "traffic_usage": usage,
                "traffic_usage_corrupt": summary.traffic_usage_corrupt,
                "user_traffic_corrupt": summary.user_traffic_corrupt,
                "state": dict(summary.masked_state),
                "skyline_status": summary.skyline_status,
            },
        )
        return 0
    traffic = summary.traffic_usage
    limit_bytes = summary.traffic_limit_bytes
    if traffic is None or limit_bytes is None:
        cdn_traffic_text = "未采样"
    else:
        cdn_traffic_text = f"{format_gb(traffic.used_bytes)} / {format_gb_whole(limit_bytes)}"
    lines = [
        f"协议：{summary.protocol.value}",
        f"代理服务：{'运行中' if summary.proxy_service_active else '未运行'}",
        f"Caddy 服务：{'运行中' if summary.caddy_service_active else '未运行'}",
        f"本月 CDN 流量：{cdn_traffic_text}",
    ]
    if summary.traffic_usage_corrupt:
        lines.append("流量检查点：已损坏（请执行 apply 或等待 cdn-traffic-sync 隔离并熔断）")
    if summary.user_traffic_corrupt:
        lines.append("用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）")
    if summary.skyline_status is not None:
        lines.append(f"Skyline：{_SKYLINE_LABELS[summary.skyline_status]}")
    _write_lines(out, lines)
    return 0


def _cmd_tcp_resume(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    status = lifecycle.resume_skyline_after_reboot(container, arch=_resolve_arch(None))
    if args.json:
        _write_json(out, {"skyline_status": status})
        return 0
    _write_lines(out, [f"Skyline：{_SKYLINE_LABELS[status]}"])
    return 0


def _cmd_show(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    info = lifecycle.get_show_info(container)
    urls = info.subscription_urls
    if args.json:
        _write_json(
            out,
            {
                "protocol": info.protocol.value,
                "subscription_urls": urls,
                "node_uris": {username: list(uris) for username, uris in info.node_uris.items()},
                "pending_migration": info.pending_migration,
            },
        )
        return 0
    _write_lines(out, _show_lines(info))
    return 0


def _cmd_apply(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    _warn_on_proxied_session(io)
    result = lifecycle.apply_local(
        container,
        blocked=bool(args.blocked),
        unblock=bool(args.unblock),
        on_step=lambda message: io.write(f"{message}\n"),
    )
    if args.json:
        _write_json(
            out,
            {
                "written_files": list(result.written_files),
                "warnings": list(result.warnings),
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"已发布产物：{len(result.written_files)} 个"
            if result.written_files
            else "本地配置已更新（未部署订阅）",
            *(f"警告：{warning}" for warning in result.warnings),
        ],
    )
    return 0


def _cmd_apply_cloud(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    current = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(current.protocol)
    aws_key_id: str | None = None
    aws_secret: SecretStr | None = None
    if spec.cdn_provider == "cloudfront":
        # 与 install / uninstall 一致：先提示 Access Key ID，再提示 Secret。
        aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
        aws_secret = _env_secret(io, AWS_SECRET_ENV)
        if aws_key_id is None:
            aws_key_id = prompt_text(io, "AWS Access Key ID")
        if aws_secret is None:
            aws_secret = prompt_secret(io, "AWS Secret Access Key（输入不回显）")
    state = lifecycle.apply_cloud(
        container,
        cf_token=_env_secret(io, CF_TOKEN_ENV),
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
        confirm_takeover=partial(_confirm_dns_takeover, io),
        retry_zone_setting=partial(prompt_zone_setting_retry, io) if io.is_tty() else None,
        on_step=lambda message: io.write(f"{message}\n"),
    )
    if args.json:
        _write_json(
            out,
            {
                "protocol": state.protocol.value,
                "cloudflare_zone_id": state.cloudflare_zone_id,
                "cf_node_domain": state.cf_node_domain,
                "aws_cloudfront_distribution_id": state.aws_cloudfront_distribution_id,
            },
        )
        return 0
    domains: list[str] = []
    if state.cf_node_domain is not None:
        domains.append(f"节点域名：{state.cf_node_domain}")
    else:
        domains.append(f"直连域名：{state.direct_domain}")
        if state.subscription_domain is not None:
            domains.append(f"订阅域名：{state.subscription_domain}")
    _write_lines(
        out,
        [
            f"云端已收敛：{state.protocol.value}",
            f"Cloudflare Zone：{state.cloudflare_zone_id}",
            *domains,
        ],
    )
    return 0


def _cmd_edit_sub(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    direct_node_name: str | None = None
    cf_node_prefix: str | None = None
    name: str | None = None
    # 交互模式下可以反复重贴的默认值；文件模式保持 None（只读一次，校验失败直接抛出）。
    prompt_defaults: tuple[Mapping[str, object], Mapping[str, object]] | None = None
    if args.config_file is None:
        if not io.is_tty():
            raise UserInputError("edit-sub 需要 --config-file，或在交互终端中直接运行")
        state = StateStore(container.fs, container.paths).load_state()
        if not state.deploy_subscription:
            # 未部署订阅时没有可编辑的订阅面：先拒绝，不要先问一遍再报错。
            raise ConfigError("本机未部署订阅：需重新安装并选择部署订阅后才能编辑订阅")
        spec = get_topology(state.protocol)
        name = prompt_sub_download_name(io, state.sub_download_name)
        if spec.direct_reality and state.direct_node_name is not None:
            direct_node_name = prompt_direct_node_name(io, state.direct_node_name)
        if spec.cdn_provider != "none" and state.cf_node_prefix is not None:
            cf_node_prefix = prompt_cf_node_prefix(
                io,
                state.cf_node_prefix,
                direct_node_name=direct_node_name,
                cdn_provider=spec.cdn_provider,
                # 组名最终由下面粘贴的 cdnGroupName 决定，不在问答里硬拦。
                check_group_names=False,
            )
        # 本机节点名与外部聚合节点/cdnGroupName 重名只有在后面的 JSON 里才能改：
        # 先提示一句，不在这里硬拦（旧配置自愈与“同一轮改名+删同名节点”都是合法路径）。
        fixed_names = (
            tuple(name for name, _domain in fixed_cdn_endpoints(cf_node_prefix, spec.cdn_provider))
            if spec.cdn_provider != "none" and cf_node_prefix is not None
            else ()
        )
        local_lower = {
            name.lower()
            for name in (direct_node_name, cf_node_prefix, *fixed_names)
            if name is not None
        }
        if spec.cdn_provider != "none" and cf_node_prefix is not None:
            # 外部节点也不能撞上渲染出来的 CDN 代理组名。
            local_lower.add(
                cdn_auto_group_name(
                    cf_node_prefix, state.subscription_config.cdn_group_name
                ).lower()
            )
        collisions = [
            node.name
            for node in state.subscription_config.nodes
            if node.name.lower() in local_lower
        ]
        if collisions:
            io.write(
                f"提示：当前外部聚合节点与本机节点或代理组重名（{', '.join(collisions)}），"
                "请在下方订阅配置 JSON 中一并改名或删除\n"
            )
        group_name = state.subscription_config.cdn_group_name
        if spec.cdn_provider != "none" and cf_node_prefix is not None:
            occupied = {
                name.lower() for name in (direct_node_name, *fixed_names) if name is not None
            }
            derived_group = cdn_auto_group_name(cf_node_prefix, group_name)
            if derived_group.lower() in occupied:
                io.write(
                    f"提示：当前 CDN 代理组名（{derived_group}）与本机节点重名（代理组与节点"
                    "同名会被 Mihomo 拒绝），请在下方订阅配置 JSON 中改用其他组名\n"
                )
        prompt_defaults = (
            state.subscription_config.to_json_dict(include_secrets=True),
            state.subscription_config.to_json_dict(include_secrets=False),
        )
    while True:
        if prompt_defaults is None:
            path = Path(args.config_file)
            try:
                loaded: object = json.loads(_read_bytes(container, path).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise UserInputError(f"{path} 不是合法 JSON") from exc
            if not isinstance(loaded, Mapping):
                raise UserInputError(f"{path} 必须是 JSON 对象")
            document: Mapping[str, object] = loaded
        else:
            current, shown = prompt_defaults
            document = prompt_subscription_document(io, current, shown=shown)
        tokens = document.get("allowedTokens")
        try:
            # 交互模式下贴错 allowedTokens 也只重贴一次，不把整轮问答连坐退出。
            if not isinstance(tokens, Mapping):
                raise ValidationError("订阅配置必须包含 allowedTokens 对象")
            result = lifecycle.edit_subscription(
                container,
                document,
                sub_download_name=name,
                direct_node_name=direct_node_name,
                cf_node_prefix=cf_node_prefix,
            )
        except ValidationError as exc:
            if prompt_defaults is None:
                raise
            # 粘错的 JSON 不让人重跑整轮问答：当场说明原因并重新粘贴。
            io.write(f"订阅配置未通过校验：{exc}\n请重新粘贴订阅配置 JSON\n")
            continue
        break
    nodes = document.get("nodes")
    if args.json:
        _write_json(
            out,
            {
                "written_files": list(result.written_files),
                "allowed_tokens": sorted(tokens),
                "external_nodes": [node["name"] for node in nodes if isinstance(node, Mapping)]
                if isinstance(nodes, list)
                else [],
                "warnings": list(result.warnings),
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"订阅已更新，产物 {len(result.written_files)} 个",
            f"授权用户名：{', '.join(sorted(tokens))}",
            *(f"警告：{warning}" for warning in result.warnings),
        ],
    )
    return 0


def _cmd_renew_cert(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    lineages = lifecycle.renew_certificates(container, cf_token=_env_secret(io, CF_TOKEN_ENV))
    if args.json:
        _write_json(out, {"lineages": list(lineages)})
        return 0
    _write_lines(out, [*(f"已续期：{lineage}" for lineage in lineages)])
    return 0


def _cmd_cdn_traffic_sync(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    state = StateStore(container.fs, container.paths).load_state()
    outcome = traffic_guard.sync_cdn_traffic(container, state)
    payload = {
        "period": outcome.usage.period,
        "used_bytes": outcome.usage.used_bytes,
        "limit_bytes": outcome.limit_bytes,
        "blocked": outcome.usage.blocked,
        "enforced": outcome.usage.enforced,
        "transition": outcome.transition,
    }
    if args.json:
        _write_json(out, payload)
        return 0
    _write_lines(
        out,
        [
            f"计费周期：{outcome.usage.period}",
            f"已用流量：{format_gb(outcome.usage.used_bytes)}"
            f" / {format_gb_whole(outcome.limit_bytes)}",
            f"状态迁移：{outcome.transition}",
        ],
    )
    return 0


def _cmd_user_traffic_sync(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    with container.lock.acquire(container.paths.runtime_write_lock):
        state = StateStore(container.fs, container.paths).load_state()
        outcome = user_traffic.sync_user_traffic(container, state)
    summary = user_traffic.user_traffic_summary(container)
    # 本次刚隔离过损坏账本时，只读汇总看不到那段历史：把本次结论叠上去再输出。
    if outcome.corrupt:
        summary = replace(summary, corrupt=True)
    if args.json:
        _write_json(out, _traffic_payload(summary))
        return 0
    _write_lines(out, _traffic_lines(summary))
    return 0


def _cmd_users_traffic(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    summary = user_traffic.user_traffic_summary(container)
    if args.json:
        _write_json(out, _traffic_payload(summary))
        return 0
    _write_lines(out, _traffic_lines(summary))
    return 0


def _cmd_refresh_rulesets(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    with container.lock.acquire(container.paths.runtime_write_lock):
        result = rulesets.refresh_rule_sets(container)
    payload = {
        "updated": list(result.updated),
        "failed": [{"name": name, "error": message} for name, message in result.failed],
    }
    if args.json:
        _write_json(out, payload)
    else:
        _write_lines(
            out,
            [
                f"已刷新：{len(result.updated)} 个规则集",
                *(f"失败：{name}：{message}" for name, message in result.failed),
            ],
        )
    return 0 if not result.failed else 5


def _cmd_update_core(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    versions = lifecycle.update_cores(
        container,
        arch=_resolve_arch(args.arch),
        xray_version=args.xray_version,
    )
    if args.json:
        _write_json(out, {"versions": list(versions)})
        return 0
    _write_lines(out, [*(f"已安装核心版本：{version}" for version in versions)])
    return 0


def _cmd_upgrade(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    """Replace the source tree through bootstrap.sh; the caller then runs apply."""
    script = container.paths.install_dir / "bootstrap.sh"
    if not container.fs.exists(script):
        raise ConfigError(
            f"未找到 {script}：本机不是由 bootstrap.sh 安装的，请按文档用 curl 入口重装"
        )
    argv = ["bash", str(script)]
    if args.ref is not None:
        argv += ["--ref", args.ref]
    result = container.runner.run(argv, timeout=1800.0)
    if result.returncode != 0:
        # 只留最后一行会丢掉真因（git 成功克隆时 stderr 只有一句进度横幅）。
        detail = [
            line
            for stream in (result.stderr, result.stdout)
            for line in stream.strip().splitlines()[-5:]
            if line.strip()
        ]
        raise ExternalCommandError(
            f"bootstrap.sh 退出码 {result.returncode}"
            + ("；最近输出：\n" + "\n".join(detail) if detail else "")
        )
    if args.json:
        _write_json(
            out,
            {
                "ref": args.ref or "main",
                "install_dir": str(container.paths.install_dir),
                "next": ["apply", "apply-cloud"],
            },
        )
        return 0
    _write_lines(
        out,
        [
            *(line for line in result.stdout.splitlines() if line.strip()),
            "本次进程仍是旧代码；后续 easy_x 命令已使用新版本。",
            "接下来按需执行：sudo easy_x apply（仅重建本机配置）"
            "或 sudo easy_x apply-cloud（同步云端资源）",
        ],
    )
    return 0


def _cmd_hellogfw(
    args: argparse.Namespace, container: ServiceContainer | None, io: PromptIO, out: TextIO
) -> int:
    if args.top < 1:
        raise UserInputError("--top 必须 >= 1")
    if args.log_file is not None:
        text = _read_bytes(container, Path(args.log_file)).decode("utf-8", errors="replace")
        summary = analyze_probe_logs(text.splitlines(), my_ips=args.my_ip, top_n=args.top)
    else:
        assert container is not None  # 已由 _dispatch 注入容器
        sampled = container.runner.run(["journalctl", "-k", "--no-pager", "--since", args.since])
        if sampled.returncode != 0:
            raise ExternalCommandError(f"journalctl 退出码 {sampled.returncode}")
        summary = analyze_probe_logs(sampled.stdout.splitlines(), my_ips=args.my_ip, top_n=args.top)
    if args.json:
        _write_json(
            out,
            {
                "total_events": summary.total_events,
                "unique_ips": summary.unique_ips,
                "top_sources": [list(entry) for entry in summary.top_sources],
                "excluded_ips": sorted(summary.excluded_ips),
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"探针事件：{summary.total_events}",
            f"独立来源：{summary.unique_ips}",
            *(f"{source}：{count} 次" for source, count in summary.top_sources),
        ],
    )
    return 0


def _cmd_cleanup_partial(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    _require_confirmation(io, args, "将回滚未完成的安装，确认继续")
    report = uninstall.run_cleanup_partial(container)
    exit_code = 8 if report.non_critical_errors else 0
    if args.json:
        _write_json(
            out,
            {
                "reverted_steps": list(report.reverted_steps),
                "non_critical_errors": [list(entry) for entry in report.non_critical_errors],
                "retained_cloud_inventory": list(report.retained_cloud_inventory),
            },
        )
        return exit_code
    _write_lines(
        out,
        [
            *(f"已回滚：{step}" for step in report.reverted_steps),
            *(f"回滚失败（{step}）：{msg}" for step, msg in report.non_critical_errors),
            *(f"云端残留（需另行清理）：{item}" for item in report.retained_cloud_inventory),
            *(
                ["回滚记录已清除，cleanup-partial 不能重跑：请按上面的失败步骤手工清理本机残留"]
                if report.non_critical_errors
                else []
            ),
            *(
                [
                    "云端残留用 sudo easy_x purge-cloud 清理"
                    "（缺 AWS 凭据时不会清理 CloudFront/ACM/WAF）"
                ]
                if report.retained_cloud_inventory
                else []
            ),
        ],
    )
    return exit_code


def _cmd_probe_log_apply(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    lifecycle.restore_probe_log_rule(container)
    if args.json:
        _write_json(out, {"restored": True})
        return 0
    _write_lines(out, ["已恢复 GFW 探针日志规则"])
    return 0


def _cmd_purge_cloud(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    all_zones = bool(args.all)
    domains = list(args.domain)
    zone: str | None = args.zone
    if not all_zones and zone is None:
        if not io.is_tty():
            raise UserInputError("purge-cloud 需要 --zone 或 --all（也可在交互终端中选择清理范围）")
        if prompt_purge_scope(io) == "all":
            all_zones = True
        else:
            zone = prompt_text(
                io,
                "Zone 根域名（如 example.com）",
                validator=lambda value: validate_fqdn(value, field_name="zone"),
            )
            if not domains:
                target = prompt_text(
                    io,
                    "只清理该域名（留空=清理整个 Zone）",
                    default="",
                    validator=lambda value: (
                        value if not value else validate_fqdn(value, field_name="target_domain")
                    ),
                )
                if target:
                    domains = [target]
    if all_zones and (zone is not None or domains):
        raise UserInputError("--all 不能与 --zone/--domain 同时使用")
    # 作用域定下来再确认：--all 不按域名收敛，破坏面比单 Zone 大，必须说清楚。
    _require_confirmation(
        io,
        args,
        "将删除 Token 可见的所有 Zone 与 AWS 账号下归属 easy_x 的 CloudFront/ACM/WAF 资源"
        "（不按域名收敛），确认继续"
        if all_zones
        else "将删除 easy_x 拥有的云资源，确认继续",
    )
    cf_token = prompt_secret(io, "Cloudflare API Token", env_var=CF_TOKEN_ENV)
    if cf_token is None:
        raise UserInputError("purge-cloud 需要 Cloudflare API Token")
    report = cloud_purge.run_purge_cloud(
        container,
        zone_name=zone,
        all_zones=all_zones,
        cf_token=cf_token,
        target_domains=tuple(domains),
        aws_access_key_id=env_credential(io, AWS_KEY_ID_ENV),
        aws_secret_access_key=_env_secret(io, AWS_SECRET_ENV),
        on_step=lambda message: io.write(f"{message}\n"),
    )
    if args.json:
        _write_json(
            out,
            {
                "deleted": list(report.deleted),
                "skipped": list(report.skipped),
                "errors": list(report.errors),
            },
        )
        return 6 if report.errors else 0
    _write_lines(
        out,
        [
            *(f"已删除：{entry}" for entry in report.deleted),
            *(f"已跳过：{entry}" for entry in report.skipped),
            *(f"错误：{entry}" for entry in report.errors),
        ],
    )
    return 6 if report.errors else 0


def _cmd_uninstall(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    _require_confirmation(io, args, "将删除云资源并回滚本机配置，确认继续")
    state = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(state.protocol)
    aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
    aws_password = _env_secret(io, AWS_SECRET_ENV)
    # AWS 凭据不像 Cloudflare Token 那样落盘，交互卸载只能现场问，否则云端清不掉。
    if (
        (aws_key_id is None or aws_password is None)
        and io.is_tty()
        and spec.cdn_provider == "cloudfront"
    ):
        aws_key_id = aws_key_id or prompt_text(
            io, "AWS Access Key ID（留空跳过 CloudFront、ACM 与 WAF 清理）", default=""
        )
        if aws_key_id:
            aws_password = aws_password or prompt_secret(io, "AWS Secret Access Key（输入不回显）")
    report = uninstall.run_uninstall(
        container,
        cf_token=_env_secret(io, CF_TOKEN_ENV),
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_password,
        on_step=lambda message: io.write(f"{message}\n"),
    )
    rollback = report.local_rollback
    exit_code = 6 if report.cloud_errors else (8 if rollback.non_critical_errors else 0)
    if args.json:
        _write_json(
            out,
            {
                "cloud_deleted": list(report.cloud_deleted),
                "cloud_errors": list(report.cloud_errors),
                "reverted_steps": list(rollback.reverted_steps),
                "non_critical_errors": [list(entry) for entry in rollback.non_critical_errors],
                "retained_cloud_inventory": list(rollback.retained_cloud_inventory),
            },
        )
        return exit_code
    _write_lines(
        out,
        [
            *(f"云端已删除：{entry}" for entry in report.cloud_deleted),
            *(f"云端错误：{entry}" for entry in report.cloud_errors),
            *(f"已回滚：{step}" for step in rollback.reverted_steps),
            *(f"回滚失败（{step}）：{msg}" for step, msg in rollback.non_critical_errors),
            *(f"保留待重试：{entry}" for entry in rollback.retained_cloud_inventory),
            *(
                ["已保留 state.json 与 cloudflare.token，修复后重跑 sudo easy_x uninstall 即可收敛"]
                if exit_code
                else []
            ),
        ],
    )
    return exit_code


def _add_json(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument("--json", action="store_true")
    return parser


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="easy_x", description="多拓扑代理一键部署工具")
    try:
        version = metadata.version("easy-x")
    except metadata.PackageNotFoundError:
        version = DEFAULT_VERSION
    parser.add_argument("--version", action="version", version=f"easy_x {version}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_parser = _add_json(sub.add_parser("init", help="初始化服务器（swap、TCP、SSH、防火墙）"))
    init_parser.add_argument("--arch", choices=("amd64", "arm64"))
    init_parser.add_argument("--force", action="store_true", help=argparse.SUPPRESS)
    install_parser = sub.add_parser("install", help="安装一种拓扑")
    install_parser.add_argument("--arch", choices=("amd64", "arm64"))
    install_parser.add_argument("--reboot-hour", type=int, choices=range(24))
    install_parser.add_argument(
        "--camouflage", choices=("studio", "docs", "login", "status"), default="studio"
    )
    install_parser.add_argument("--camouflage-seed", type=int, default=1)
    install_parser.add_argument("--verify-public", action="store_true")
    install_parser.add_argument("--json", action="store_true")

    _add_json(sub.add_parser("status", help="查看部署状态"))

    _add_json(sub.add_parser("show", aliases=["subscription"], help="订阅与节点链接"))

    apply_parser = _add_json(sub.add_parser("apply", help="重建本地配置并验证"))
    apply_mode = apply_parser.add_mutually_exclusive_group()
    apply_mode.add_argument(
        "--blocked", action="store_true", help="保持 CDN 阻断态重建本机配置并同步状态"
    )
    apply_mode.add_argument(
        "--unblock", action="store_true", help="解除未超额的保护性流量阻断并重建本机配置"
    )

    _add_json(sub.add_parser("apply-cloud", help="收敛云端资源"))

    edit_parser = _add_json(sub.add_parser("edit-sub", help="发布新的订阅配置"))
    edit_parser.add_argument("--config-file", help="订阅配置 JSON 文件；省略时在交互终端里粘贴录入")

    _add_json(sub.add_parser("renew-cert", help="续期证书"))
    _add_json(sub.add_parser("tcp-resume", help="内核重启后续装 Skyline Speeder"))
    _add_json(sub.add_parser("cdn-traffic-sync", help="采样并执行 CDN 流量保护"))
    _add_json(sub.add_parser("user-traffic-sync", help="采样并按用户累计流量"))
    _add_json(sub.add_parser("users-traffic", help="查看按用户流量汇总"))
    _add_json(sub.add_parser("refresh-rulesets", help="刷新 Mihomo 规则集镜像"))
    _add_json(sub.add_parser("probe-log-apply", help="恢复 GFW 探针日志规则（开机单元调用）"))
    update_parser = _add_json(
        sub.add_parser("update-core", help="更新核心（Xray 最新稳定版 + 固定版 Caddy）")
    )
    update_parser.add_argument("--arch", choices=("amd64", "arm64"))
    update_parser.add_argument(
        "--xray-version",
        help="指定 Xray 稳定版用于回退或固定，如 v26.11.9",
    )

    upgrade_parser = _add_json(
        sub.add_parser("upgrade", help="拉取最新 easy_x 代码并原子替换安装目录")
    )
    upgrade_parser.add_argument("--ref", help="分支或标签（缺省交给 bootstrap.sh，即 main）")

    hellogfw_parser = _add_json(sub.add_parser("hellogfw", help="统计 GFW 探针来源"))
    hellogfw_parser.add_argument("--log-file", help="离线分析本地内核日志文件")
    hellogfw_parser.add_argument("--my-ip", action="append", default=[], metavar="IPV4")
    hellogfw_parser.add_argument("--top", type=int, default=20)
    hellogfw_parser.add_argument("--since", default="24 hours ago")

    cleanup_parser = _add_json(sub.add_parser("cleanup-partial", help="回滚未完成的安装"))
    cleanup_parser.add_argument("--yes", action="store_true")

    purge_parser = _add_json(sub.add_parser("purge-cloud", help="无本地状态清理云资源"))
    purge_parser.add_argument("--yes", action="store_true")
    purge_parser.add_argument("--zone", help="Cloudflare 区域")
    purge_parser.add_argument("--all", action="store_true", help="清理 Token 可见的所有 Zone")
    purge_parser.add_argument("--domain", action="append", default=[], metavar="FQDN")

    uninstall_parser = _add_json(sub.add_parser("uninstall", help="卸载并清理云资源"))
    uninstall_parser.add_argument("--yes", action="store_true")
    return parser


_HANDLERS: dict[str, _Handler] = {
    "init": _cmd_init,
    "install": _cmd_install,
    "status": _cmd_status,
    "show": _cmd_show,
    "subscription": _cmd_show,
    "apply": _cmd_apply,
    "apply-cloud": _cmd_apply_cloud,
    "edit-sub": _cmd_edit_sub,
    "renew-cert": _cmd_renew_cert,
    "tcp-resume": _cmd_tcp_resume,
    "cdn-traffic-sync": _cmd_cdn_traffic_sync,
    "user-traffic-sync": _cmd_user_traffic_sync,
    "users-traffic": _cmd_users_traffic,
    "refresh-rulesets": _cmd_refresh_rulesets,
    "probe-log-apply": _cmd_probe_log_apply,
    "update-core": _cmd_update_core,
    "upgrade": _cmd_upgrade,
    "cleanup-partial": _cmd_cleanup_partial,
    "purge-cloud": _cmd_purge_cloud,
    "uninstall": _cmd_uninstall,
}
