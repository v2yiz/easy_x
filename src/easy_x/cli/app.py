"""Command line entry point: argument parsing, privilege gating and workflow dispatch."""

import argparse
import json
import os
import platform
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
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
    GCORE_TOKEN_ENV,
    PromptIO,
    StdioPromptIO,
    collect_install_answers,
    env_credential,
    prompt_confirm,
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
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    EasyXError,
    ExternalCommandError,
    StateError,
    UserInputError,
    VerificationError,
)
from easy_x.domain.gcore_ip_pool import CARRIER_LABELS
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import get_topology
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_fqdn,
    validate_gcore_token,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.workflows import (
    cloud_purge,
    gcore_ips,
    gcore_origins,
    host_init,
    install,
    lifecycle,
    subscription_txn,
    traffic_guard,
    uninstall,
)
from easy_x.workflows._common import listening_tcp_ports
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

DEFAULT_VERSION = "0.12.1"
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
    "gcore_cdn_cname",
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
        for error_type, exit_code in _EXIT_CODES:
            if isinstance(exc, error_type):
                return exit_code
        return 1
    except Exception as exc:  # 未预期异常只回报类型名，避免异常文本带出密钥
        err.write(f"内部错误：{type(exc).__name__}\n")
        return 1


def _service(container: ServiceContainer | None) -> ServiceContainer:
    return ServiceContainer.production() if container is None else container


def _write_json(out: TextIO, payload: Mapping[str, object]) -> None:
    out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    out.flush()


def _report_error(args: argparse.Namespace, out: TextIO, err: TextIO, message: str) -> None:
    """Report one failure as the structured document --json promises, else as text."""
    if args.json:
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
    return [
        f"协议：{info.protocol.value}",
        *subscriptions,
        *(f"节点：{uri}" for uri in info.node_uris),
    ]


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


def _gcore_token_from_env(io: PromptIO) -> SecretStr | None:
    """``EASY_X_GCORE_API_TOKEN`` if set; a malformed value fails before any API call."""
    token = _env_secret(io, GCORE_TOKEN_ENV)
    if token is not None:
        validate_gcore_token(token)
    return token


def _prompt_gcore_token(io: PromptIO) -> SecretStr | None:
    """One optional hidden Gcore token prompt; only ever called on a terminal."""
    label = "Gcore API Token（输入不回显，留空跳过 Gcore 清理）"
    return prompt_secret(io, label, required=False, validator=validate_gcore_token)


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
    """Ask before overwriting a same-name DNS record easy_x does not own."""
    return prompt_confirm(
        io,
        f"DNS 记录 {record.record_type} {record.name} 已存在且不属于 easy_x"
        f"（当前内容 {record.content}，注释 {record.comment or '空'}），"
        f"接管并覆盖为 {new_content}",
    )


def _choose_grub_pc(io: PromptIO, container: ServiceContainer) -> str | None:
    """Ask which disk grub-pc should install to when it cannot ask for one itself."""
    listing = container.runner.run(["lsblk", "-dpno", "NAME,SIZE"]).stdout
    disks = [f"/dev/{fields[0]}" for fields in map(str.split, listing.splitlines()) if fields]
    return prompt_grub_pc(io, disks=disks)


def _offer_reboot(container: ServiceContainer, io: PromptIO, *, required: bool) -> None:
    """Offer the closing reboot, retiring the old sshd ports first when there are any.

    ``required`` marks the install path: it always offers the reboot, because a fresh
    deployment only takes effect after one. ``init`` only asks when it has something to do
    (a pending kernel activation or ports to retire).
    """
    stale = host_init.stale_ssh_ports(container)
    if not required and not stale:
        return
    io.write("收尾：安装完成后需要重启一次，加速与内核改动才会生效。\n")
    if stale:
        io.write(f"  - sshd 仍监听旧端口 {'、'.join(str(port) for port in stale)}（UFW 仍放行）\n")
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
    result = container.runner.run(["systemctl", "reboot"])
    if result.returncode != 0:
        raise ExternalCommandError(
            f"触发重启失败（退出码 {result.returncode}）：请手动执行 sudo reboot"
        )


def _cmd_init(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    if not io.is_tty():
        raise UserInputError("init 只支持交互运行：请在终端中运行")
    _warn_on_proxied_session(io)
    current_ports = host_init.current_ssh_ports(container)
    listening_ports = listening_tcp_ports(container)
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
            ssh_port=prompt_ssh_port(
                io, current_ports=current_ports, listening_ports=listening_ports
            ),
            arch=_resolve_arch(args.arch),
            force=bool(args.force),
            choose_grub_pc=partial(_choose_grub_pc, io, container),
            on_step=lambda message: io.write(f"{message}\n"),
        )
    elif args.force:
        # --force 重放整条主机基线（apt/时区/sysctl/UFW/Fail2ban），加速模式沿用标记；
        # 端口“保持现状”时 run_init 按标记里的端口重放，不必再单独迁一次。
        result = host_init.run_init(
            container,
            ssh_port=prompt_ssh_port(
                io, current_ports=current_ports, listening_ports=listening_ports
            ),
            arch=_resolve_arch(args.arch),
            force=True,
            choose_grub_pc=partial(_choose_grub_pc, io, container),
            on_step=lambda message: io.write(f"{message}\n"),
        )
    else:
        chosen = prompt_ssh_port(
            io, current_ports=current_ports, listening_ports=listening_ports
        )
        # 标记与 drop-in 可能因为上轮中断而对不上；“保持现状”按 sshd 实际监听的端口对齐，
        # 否则 install/apply 的前置校验会一直被这条不一致挡住。
        drift: str | None = None
        try:
            host_init.require_initialized(container)
            consistent = True
        except ConfigError as exc:
            consistent = False
            drift = str(exc)
        target = chosen if chosen is not None else (None if consistent else min(current_ports))
        if target is not None and not (
            target == existing.ssh_port and target in current_ports
        ):
            result = host_init.HostInitResult(
                marker=host_init.change_ssh_port(container, port=target),
                status="ssh_port_changed",
            )
        else:
            result = host_init.HostInitResult(
                marker=existing,
                status="already_initialized",
                warnings=() if drift is None else (drift,),
            )
    marker = result.marker
    if args.json:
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
    else:
        _write_lines(
            out,
            [
                {
                    "already_initialized": "服务器初始化已完成（无需变更）",
                    "ssh_port_changed": f"SSH 端口已迁到 {marker.ssh_port}",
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
        action = prompt_residue_action(
            io, protocol=progress.protocol.value, stage=progress.stage
        )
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
    # 主机初始化是否可用不依赖交互答案：先校验，避免填完凭据才被拒。
    marker = host_init.assert_init_ready(container)
    # 加速模式属于主机基线，且初始化先于部署执行：放在部署字段之前问，
    # 不让操作者填完域名与密钥才被问到一个主机级选项。
    tcp_acceleration = None if marker is not None else prompt_tcp_acceleration(io)
    answers = collect_install_answers(io, http=container.http)
    # 定时重启策略在凭据全部收齐后问：命令行已给小时就不再问。
    reboot_hour = (
        args.reboot_hour if args.reboot_hour is not None else prompt_scheduled_reboot(io)
    )
    # 凭据收齐后逐步打印进度：每个安装步骤完成即输出一行，而不是装完才一次性汇报。
    result = install.run_install(
        container,
        install.InstallRequest.from_answers(
            protocol=answers.protocol,
            answers=answers.fields,
            cf_token=answers.cf_token,
            allowed_tokens=answers.allowed_tokens,
            cdn_edge_address=answers.cdn_edge_address,
            aws_access_key_id=answers.aws_access_key_id,
            aws_secret_access_key=answers.aws_secret_access_key,
            gcore_api_token=answers.gcore_api_token,
            globalping_token=answers.globalping_token,
            arch=_resolve_arch(args.arch),
            tcp_acceleration=tcp_acceleration,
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
        name: getattr(state, name)
        for name in _SUMMARY_FIELDS
        if getattr(state, name) is not None
    }
    if args.json:
        _write_json(
            out,
            {
                "protocol": state.protocol.value,
                "domains": domains,
                "subscription_urls": dict(info.subscription_urls),
                "node_uris": list(info.node_uris),
                "warnings": list(result.warnings),
                "cloud_inventory": list(result.retained_cloud_inventory),
                "next": _SHOW_HINT,
            },
        )
    else:
        _write_lines(
            out,
            [
                f"安装完成：{state.protocol.value}",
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
                "state": dict(summary.masked_state),
                "skyline_status": summary.skyline_status,
            },
        )
        return 0
    lines = [
        f"协议：{summary.protocol.value}",
        f"代理服务：{'运行中' if summary.proxy_service_active else '未运行'}",
        f"Caddy 服务：{'运行中' if summary.caddy_service_active else '未运行'}",
        f"本月流量：{'未采样' if usage is None else usage['used_bytes']}",
    ]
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
                "node_uris": list(info.node_uris),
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
        _write_json(out, {"written_files": list(result.written_files)})
        return 0
    _write_lines(
        out,
        [
            f"已发布产物：{len(result.written_files)} 个"
            if result.written_files
            else "本地配置已更新（未部署订阅）"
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
    gcore_token: SecretStr | None = None
    if spec.cdn_provider == "cloudfront":
        aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
        aws_secret = prompt_secret(
            io,
            "AWS Secret Access Key",
            env_var=AWS_SECRET_ENV,
            required=False,
        )
        if aws_key_id is None and aws_secret is not None:
            aws_key_id = prompt_text(io, "AWS Access Key ID")
    if spec.cdn_provider == "gcore":
        # 非 TTY（cron / CI / sudo -n）只读环境变量：apply-cloud 缺 Token 就静默降不成。
        gcore_token = _gcore_token_from_env(io)
        if gcore_token is None and io.is_tty():
            gcore_token = _prompt_gcore_token(io)
        if gcore_token is None:
            raise CloudApiError(
                "apply-cloud 需要 Gcore API Token 才能收敛 reality-gcore 的云端资源；"
                "请设置 EASY_X_GCORE_API_TOKEN 后重跑 sudo easy_x apply-cloud"
            )
    state = lifecycle.apply_cloud(
        container,
        cf_token=_env_secret(io, CF_TOKEN_ENV),
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
        gcore_api_token=gcore_token,
        confirm_takeover=partial(_confirm_dns_takeover, io),
        retry_zone_setting=partial(prompt_zone_setting_retry, io) if io.is_tty() else None,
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
    if args.config_file is None:
        if not io.is_tty():
            raise UserInputError("edit-sub 需要 --config-file，或在交互终端中直接运行")
        state = StateStore(container.fs, container.paths).load_state()
        if not state.deploy_subscription:
            # 未部署订阅时没有可编辑的订阅面：先拒绝，不要先问一遍再报错。
            raise ConfigError("本机未部署订阅：需重新安装并选择部署订阅后才能编辑订阅")
        name: str | None = prompt_sub_download_name(io, state.sub_download_name)
        document = prompt_subscription_document(
            io,
            state.subscription_config.to_json_dict(include_secrets=True),
            shown=state.subscription_config.to_json_dict(include_secrets=False),
        )
    else:
        path = Path(args.config_file)
        try:
            loaded: object = json.loads(_read_bytes(container, path).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UserInputError(f"{path} 不是合法 JSON") from exc
        if not isinstance(loaded, Mapping):
            raise UserInputError(f"{path} 必须是 JSON 对象")
        document, name = loaded, None
    tokens = document.get("allowedTokens")
    if not isinstance(tokens, Mapping):
        raise UserInputError("订阅配置必须包含 allowedTokens 对象")
    nodes = document.get("nodes")
    result = lifecycle.edit_subscription(container, document, sub_download_name=name)
    if args.json:
        _write_json(
            out,
            {
                "written_files": list(result.written_files),
                "allowed_tokens": sorted(tokens),
                "external_nodes": [
                    node["name"] for node in nodes if isinstance(node, Mapping)
                ]
                if isinstance(nodes, list)
                else [],
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"订阅已更新，产物 {len(result.written_files)} 个",
            f"授权用户名：{', '.join(sorted(tokens))}",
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
            f"已用流量：{outcome.usage.used_bytes} / {outcome.limit_bytes} 字节",
            f"状态迁移：{outcome.transition}",
        ],
    )
    return 0


def _cmd_update_core(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    versions = lifecycle.update_cores(container, arch=_resolve_arch(args.arch))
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
        sampled = container.runner.run(
            ["journalctl", "-k", "--no-pager", "--since", args.since]
        )
        if sampled.returncode != 0:
            raise ExternalCommandError(f"journalctl 退出码 {sampled.returncode}")
        summary = analyze_probe_logs(
            sampled.stdout.splitlines(), my_ips=args.my_ip, top_n=args.top
        )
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
                [
                    "修复本地问题后重跑 sudo easy_x cleanup-partial；确需放弃续装可用 "
                    "sudo easy_x purge-cloud 清理云端残留（缺 AWS 凭据时不会清理 CloudFront/ACM）"
                ]
                if report.non_critical_errors or report.retained_cloud_inventory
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


def _require_gcore_mode(container: ServiceContainer, command: str) -> State:
    """Load the state and refuse a Gcore-only command on the other three modes."""
    state = StateStore(container.fs, container.paths).load_state()
    if get_topology(state.protocol).cdn_provider != "gcore":
        raise ConfigError(
            f"{command} 只适用于 reality-gcore 模式，本机当前是 {state.protocol.value}"
        )
    return state


def _cmd_gcore_refresh_ips(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    state = _require_gcore_mode(container, "gcore-refresh-ips")
    report = gcore_ips.refresh_gcore_cdn_ips(
        container, on_step=lambda message: io.write(f"{message}\n")
    )
    if not report.entries and report.warnings:
        raise CloudApiError("；".join(report.warnings))
    # 缓存变了就重发一次订阅：Mihomo 的 CDN-AUTO 组跟着新节点走，不必再手工 apply。
    written: tuple[str, ...] = ()
    if state.deploy_subscription:
        published = subscription_txn.publish_subscription_transaction(container, state)
        written = published.written_files
    if args.json:
        _write_json(
            out,
            {
                "entries": [
                    {
                        "carrier_tag": entry.carrier_tag,
                        "slot": entry.slot,
                        "ip": entry.ip,
                        "pop": entry.pop,
                        "carrier_asn": entry.carrier_asn,
                        "p50_ms": entry.p50_ms,
                        "p90_ms": entry.p90_ms,
                        "loss_ratio": entry.loss_ratio,
                        "score_ms": entry.score_ms,
                    }
                    for entry in report.entries
                ],
                "pending_carriers": list(report.pending_carriers),
                "warnings": list(report.warnings),
                "written_files": list(written),
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"Gcore 优选节点：{len(report.entries)} 个"
            "（p50/p90/loss 为只读诊断指标，仅供参考，未参与筛选或淘汰）",
            *(
                f"  {CARRIER_LABELS[entry.carrier_tag]}{entry.slot} {entry.ip} pop={entry.pop} "
                f"p50={entry.p50_ms:.2f}ms p90={entry.p90_ms:.2f}ms "
                f"loss={entry.loss_ratio:.1f}% score={entry.score_ms:.2f}"
                for entry in report.entries
            ),
            *(
                f"待补探测运营商：{'、'.join(str(asn) for asn in report.pending_carriers)}"
                if report.pending_carriers
                else []
            ),
            *(f"警告：{warning}" for warning in report.warnings),
            *(
                [f"已重发订阅产物：{len(written)} 个"]
                if written
                else ["未部署订阅：仅刷新缓存，无需重发订阅产物"]
            ),
        ],
    )
    return 0


def _cmd_gcore_refresh_origins(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    _require_gcore_mode(container, "gcore-refresh-origins")
    warnings = gcore_origins.refresh_gcore_origin_cidrs(container)
    if warnings:
        # 失败时保留旧 JSON 与旧内核 set，仅以非零码让 systemd journal 记下这次失败。
        raise CloudApiError("；".join(warnings))
    cidrs = gcore_origins.read_gcore_origin_cidrs(container)
    if args.json:
        _write_json(out, {"ipv4_cidrs": list(cidrs)})
        return 0
    _write_lines(
        out, [f"Gcore 回源 IP 清单已刷新：{len(cidrs)} 条 IPv4 CIDR 已原子加载到 nftables"]
    )
    return 0


def _cmd_gcore_origin_apply(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    _require_gcore_mode(container, "gcore-origin-apply")
    gcore_origins.apply_gcore_origin_snapshot(container)
    if args.json:
        _write_json(out, {"restored": True})
        return 0
    _write_lines(out, ["已从快照恢复 Gcore 回源白名单"])
    return 0


def _cmd_purge_cloud(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    all_zones = bool(args.all)
    domains = list(args.domain)
    zone: str | None = args.zone
    if not all_zones and zone is None:
        if not io.is_tty():
            raise UserInputError(
                "purge-cloud 需要 --zone 或 --all（也可在交互终端中选择清理范围）"
            )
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
                        value
                        if not value
                        else validate_fqdn(value, field_name="target_domain")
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
        "将删除 Token 可见的所有 Zone 与 AWS 账号下归属 easy_x 的 CloudFront/ACM 资源"
        "（不按域名收敛），确认继续"
        if all_zones
        else "将删除 easy_x 拥有的云资源，确认继续",
    )
    cf_token = prompt_secret(io, "Cloudflare API Token", env_var=CF_TOKEN_ENV)
    if cf_token is None:
        raise UserInputError("purge-cloud 需要 Cloudflare API Token")
    # Gcore Token：非 TTY 只读环境变量；TTY 下仅在作用域命中 Gcore 痕迹时才提示一次。
    gcore_token = _gcore_token_from_env(io)
    report = cloud_purge.run_purge_cloud(
        container,
        zone_name=zone,
        all_zones=all_zones,
        cf_token=cf_token,
        target_domains=tuple(domains),
        aws_access_key_id=env_credential(io, AWS_KEY_ID_ENV),
        aws_secret_access_key=_env_secret(io, AWS_SECRET_ENV),
        gcore_api_token=gcore_token,
        prompt_gcore_token=(
            partial(_prompt_gcore_token, io) if gcore_token is None and io.is_tty() else None
        ),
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
    # Gcore Token：非 TTY 只读环境变量，绝不调 prompt_secret；缺失时由 run_uninstall
    # 记入 cloud_errors（含待删资源 ID）并保留 state.json，CLI 以退出码 6 退出。
    gcore_token = _gcore_token_from_env(io)
    if gcore_token is None and spec.cdn_provider == "gcore" and io.is_tty():
        gcore_token = _prompt_gcore_token(io)
    aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
    aws_password = _env_secret(io, AWS_SECRET_ENV)
    # AWS 凭据不像 Cloudflare Token 那样落盘，交互卸载只能现场问，否则云端清不掉。
    if (
        (aws_key_id is None or aws_password is None)
        and io.is_tty()
        and spec.cdn_provider == "cloudfront"
    ):
        aws_key_id = aws_key_id or prompt_text(
            io, "AWS Access Key ID（留空跳过 CloudFront 与 ACM 清理）", default=""
        )
        if aws_key_id:
            aws_password = aws_password or prompt_secret(
                io, "AWS Secret Access Key（输入不回显）"
            )
    report = uninstall.run_uninstall(
        container,
        cf_token=_env_secret(io, CF_TOKEN_ENV),
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_password,
        gcore_api_token=gcore_token,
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
                [
                    "已保留 state.json 与 cloudflare.token，修复后重跑 "
                    "sudo easy_x uninstall 即可收敛"
                ]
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
    edit_parser.add_argument(
        "--config-file", help="订阅配置 JSON 文件；省略时在交互终端里粘贴录入"
    )

    _add_json(sub.add_parser("renew-cert", help="续期证书"))
    _add_json(sub.add_parser("tcp-resume", help="内核重启后续装 Skyline Speeder"))
    _add_json(sub.add_parser("cdn-traffic-sync", help="采样并执行 CDN 流量保护"))
    _add_json(sub.add_parser("probe-log-apply", help="恢复 GFW 探针日志规则（开机单元调用）"))
    _add_json(sub.add_parser("gcore-refresh-ips", help="刷新 Gcore 优选边缘 IP 并重发订阅"))
    _add_json(sub.add_parser("gcore-refresh-origins", help="刷新 Gcore 回源 IP 白名单"))
    _add_json(
        sub.add_parser("gcore-origin-apply", help="从快照恢复 Gcore 回源白名单（开机单元调用）")
    )

    update_parser = _add_json(
        sub.add_parser("update-core", help="更新核心（Xray 最新版 + 固定版 Caddy）")
    )
    update_parser.add_argument("--arch", choices=("amd64", "arm64"))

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
    "probe-log-apply": _cmd_probe_log_apply,
    "gcore-refresh-ips": _cmd_gcore_refresh_ips,
    "gcore-refresh-origins": _cmd_gcore_refresh_origins,
    "gcore-origin-apply": _cmd_gcore_origin_apply,
    "update-core": _cmd_update_core,
    "upgrade": _cmd_upgrade,
    "cleanup-partial": _cmd_cleanup_partial,
    "purge-cloud": _cmd_purge_cloud,
    "uninstall": _cmd_uninstall,
}
