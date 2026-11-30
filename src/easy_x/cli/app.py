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
from typing import TextIO, cast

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
    prompt_confirm,
    prompt_secret,
    prompt_text,
)
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    EasyXError,
    ExternalCommandError,
    RollbackError,
    StateError,
    UserInputError,
    VerificationError,
)
from easy_x.domain.models import SecretStr, TcpAcceleration
from easy_x.domain.topology import get_topology
from easy_x.ports.cloud import DnsRecord
from easy_x.workflows import cloud_purge, host_init, install, lifecycle, traffic_guard, uninstall
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore

DEFAULT_VERSION = "0.6.3"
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
    (RollbackError, 8),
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
    return [
        f"协议：{info.protocol.value}",
        *(
            f"订阅（{username}）：{url}"
            for username, url in info.subscription_urls.items()
        ),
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


def _resolve_arch(explicit: str | None) -> str:
    return resolve_local_arch(platform.machine()) if explicit is None else explicit


def _require_confirmation(io: PromptIO, args: argparse.Namespace, label: str) -> None:
    if prompt_confirm(
        io, label, assume_yes=bool(args.yes), non_interactive=bool(args.non_interactive)
    ):
        return
    raise UserInputError("需要 --yes 或交互确认后才执行该操作")


def _confirm_dns_takeover(
    io: PromptIO, record: DnsRecord, new_content: str, *, non_interactive: bool = False
) -> bool:
    """Ask before overwriting a same-name DNS record easy_x does not own."""
    return prompt_confirm(
        io,
        f"DNS 记录 {record.record_type} {record.name} 已存在且不属于 easy_x"
        f"（当前内容 {record.content}，注释 {record.comment or '空'}），"
        f"接管并覆盖为 {new_content}",
        non_interactive=non_interactive,
    )


def _add_init_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tcp-acceleration", choices=("skyline", "bbr", "default"))
    parser.add_argument("--no-bbr", action="store_true")
    parser.add_argument("--ssh-port", type=int)


def _parse_init_options(args: argparse.Namespace) -> tuple[TcpAcceleration | None, int | None]:
    if args.no_bbr and args.tcp_acceleration in {"skyline", "bbr"}:
        raise UserInputError("--no-bbr 与 --tcp-acceleration 不能同时指定")
    if args.ssh_port is not None and not 1 <= args.ssh_port <= 65535:
        raise UserInputError("--ssh-port 必须位于 1..65535")
    tcp_acceleration = (
        None if args.tcp_acceleration is None else cast(TcpAcceleration, args.tcp_acceleration)
    )
    if args.no_bbr:
        tcp_acceleration = "default"
    return tcp_acceleration, args.ssh_port


def _cmd_init(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    tcp_acceleration, ssh_port = _parse_init_options(args)
    result = host_init.run_init(
        container,
        tcp_acceleration=tcp_acceleration,
        ssh_port=ssh_port,
        arch=_resolve_arch(args.arch),
        force=bool(args.force),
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
        return 0
    _write_lines(
        out,
        [
            (
                "服务器初始化已完成（无需变更）"
                if result.status == "already_initialized"
                else "服务器初始化已完成"
            ),
            *(f"警告：{warning}" for warning in result.warnings),
            "下一步：sudo easy_x install",
        ],
    )
    return 0


def _cmd_install(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    if args.camouflage_seed < 1:
        raise UserInputError("--camouflage-seed 必须 >= 1")
    tcp_acceleration, ssh_port = _parse_init_options(args)
    if StateStore(container.fs, container.paths).state_exists():
        raise StateError("已存在 state.json，拒绝覆盖已安装节点")
    # 主机初始化是否可用不依赖交互答案：先校验，避免填完凭据才被拒。
    host_init.assert_init_ready(
        container, tcp_acceleration=tcp_acceleration, ssh_port=ssh_port
    )
    answers = collect_install_answers(io, vars(args), http=container.http)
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
            scheduled_reboot_hour=args.reboot_hour,
            camouflage=args.camouflage,
            camouflage_seed=args.camouflage_seed,
            verify_public=bool(args.verify_public),
        ),
        confirm_takeover=partial(_confirm_dns_takeover, io),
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
        return 0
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
    result = lifecycle.apply_local(
        container,
        blocked=bool(args.blocked),
        unblock=bool(args.unblock),
        on_step=lambda message: io.write(f"{message}\n"),
    )
    if args.json:
        _write_json(out, {"written_files": list(result.written_files)})
        return 0
    _write_lines(out, [f"已发布产物：{len(result.written_files)} 个"])
    return 0


def _cmd_apply_cloud(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    non_interactive = bool(args.non_interactive)
    current = StateStore(container.fs, container.paths).load_state()
    aws_key_id: str | None = None
    aws_secret: SecretStr | None = None
    if get_topology(current.protocol).cdn_provider == "cloudfront":
        aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
        aws_secret = prompt_secret(
            io,
            "AWS Secret Access Key",
            env_var=AWS_SECRET_ENV,
            required=False,
            non_interactive=non_interactive,
        )
        if aws_key_id is None and aws_secret is not None:
            aws_key_id = prompt_text(io, "AWS Access Key ID", non_interactive=non_interactive)
    state = lifecycle.apply_cloud(
        container,
        cf_token=_env_secret(io, CF_TOKEN_ENV),
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
        confirm_takeover=partial(_confirm_dns_takeover, io, non_interactive=non_interactive),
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
    _write_lines(
        out,
        [
            f"云端已收敛：{state.protocol.value}",
            f"Cloudflare Zone：{state.cloudflare_zone_id}",
            f"节点域名：{state.cf_node_domain}",
        ],
    )
    return 0


def _cmd_edit_sub(
    args: argparse.Namespace, container: ServiceContainer, io: PromptIO, out: TextIO
) -> int:
    path = Path(args.config_file)
    try:
        loaded: object = json.loads(_read_bytes(container, path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UserInputError(f"{path} 不是合法 JSON") from exc
    if not isinstance(loaded, Mapping):
        raise UserInputError(f"{path} 必须是 JSON 对象")
    result = lifecycle.edit_subscription(container, loaded)
    if args.json:
        _write_json(
            out,
            {
                "written_files": list(result.written_files),
                "allowed_tokens": sorted(loaded["allowedTokens"]),
                "external_nodes": [
                    node["name"] for node in loaded.get("nodes", []) if isinstance(node, Mapping)
                ]
                if isinstance(loaded.get("nodes"), list)
                else [],
            },
        )
        return 0
    _write_lines(
        out,
        [
            f"订阅已更新，产物 {len(result.written_files)} 个",
            f"授权用户名：{', '.join(sorted(loaded['allowedTokens']))}",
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
    try:
        report = uninstall.run_cleanup_partial(container)
    except RollbackError as exc:
        progress = StateStore(container.fs, container.paths).load_progress()
        retained = [] if progress is None else list(progress.retained_cloud_inventory)
        if args.json:
            _write_json(
                out, {"error": str(exc), "retained_cloud_inventory": retained}
            )
            return 8
        _write_lines(
            out,
            [
                *([f"已建云端资源：{item}" for item in retained] or ["已建云端资源：无记录"]),
                "修复本地问题后重跑 cleanup-partial；如确认放弃续装，可删除 "
                f"{container.paths.install_progress_file} 后执行 sudo easy_x purge-cloud"
                "（install-identity.json 保留，同域重装会沿用节点身份）",
            ],
        )
        raise
    if args.json:
        _write_json(
            out,
            {
                "reverted_steps": list(report.reverted_steps),
                "non_critical_errors": [list(entry) for entry in report.non_critical_errors],
                "retained_cloud_inventory": list(report.retained_cloud_inventory),
            },
        )
        return 1 if report.non_critical_errors else 0
    _write_lines(
        out,
        [
            *(f"已回滚：{step}" for step in report.reverted_steps),
            *(f"警告（{step}）：{msg}" for step, msg in report.non_critical_errors),
            *(f"云端残留（需另行清理）：{item}" for item in report.retained_cloud_inventory),
            "云端资源需另行清理：sudo easy_x purge-cloud"
            "（缺 AWS 凭据时不会清理 CloudFront/ACM）",
        ],
    )
    return 1 if report.non_critical_errors else 0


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
    non_interactive = bool(args.non_interactive)
    _require_confirmation(io, args, "将删除 easy_x 拥有的云资源，确认继续")
    zone = prompt_text(
        io, "Cloudflare 区域", default=args.zone, non_interactive=non_interactive
    )
    cf_token = prompt_secret(
        io, "Cloudflare API Token", env_var=CF_TOKEN_ENV, non_interactive=non_interactive
    )
    if cf_token is None:
        raise UserInputError("purge-cloud 需要 Cloudflare API Token")
    report = cloud_purge.run_purge_cloud(
        container,
        zone_name=zone,
        cf_token=cf_token,
        target_domains=tuple(args.domain),
        aws_access_key_id=env_credential(io, AWS_KEY_ID_ENV),
        aws_secret_access_key=_env_secret(io, AWS_SECRET_ENV),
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
    aws_key_id = env_credential(io, AWS_KEY_ID_ENV)
    aws_password = _env_secret(io, AWS_SECRET_ENV)
    if (aws_key_id is None or aws_password is None) and io.is_tty() and not args.non_interactive:
        # AWS 凭据不像 Cloudflare Token 那样落盘，交互卸载只能现场问，否则云端清不掉。
        state = StateStore(container.fs, container.paths).load_state()
        if get_topology(state.protocol).cdn_provider == "cloudfront":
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
    )
    rollback = report.local_rollback
    exit_code = 6 if report.cloud_errors else (1 if rollback.non_critical_errors else 0)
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
            *(f"警告（{step}）：{msg}" for step, msg in rollback.non_critical_errors),
            *(f"保留待重试：{entry}" for entry in rollback.retained_cloud_inventory),
        ],
    )
    return exit_code


def _add_json(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument("--json", action="store_true")
    return parser


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="easy_x", description="双拓扑代理一键部署工具")
    try:
        version = metadata.version("easy-x")
    except metadata.PackageNotFoundError:
        version = DEFAULT_VERSION
    parser.add_argument("--version", action="version", version=f"easy_x {version}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_parser = _add_json(sub.add_parser("init", help="初始化服务器（swap、TCP、SSH、防火墙）"))
    _add_init_options(init_parser)
    init_parser.add_argument("--arch", choices=("amd64", "arm64"))
    init_parser.add_argument("--force", action="store_true", help=argparse.SUPPRESS)
    install_parser = sub.add_parser("install", help="安装一种拓扑")
    install_parser.add_argument("--protocol", help="协议名或模式编号 1-2")
    install_parser.add_argument("--ipv4", help="VPS 公网 IPv4")
    install_parser.add_argument("--cf-zone", help="Cloudflare 区域")
    install_parser.add_argument("--cf-node-domain", help="节点域名")
    install_parser.add_argument("--cf-node-prefix", help="节点名")
    install_parser.add_argument("--sub-download-name", help="订阅下载名")
    install_parser.add_argument("--direct-domain", help="直连域名")
    install_parser.add_argument("--direct-node-name", help="直连节点名")
    install_parser.add_argument("--subscription-domain", help="订阅域名")
    install_parser.add_argument("--cf-origin-domain", help="回源域名")
    install_parser.add_argument("--arch", choices=("amd64", "arm64"))
    _add_init_options(install_parser)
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

    apply_cloud_parser = _add_json(sub.add_parser("apply-cloud", help="收敛云端资源"))
    apply_cloud_parser.add_argument("--non-interactive", action="store_true")

    edit_parser = _add_json(sub.add_parser("edit-sub", help="发布新的订阅配置"))
    edit_parser.add_argument("--config-file", required=True)

    _add_json(sub.add_parser("renew-cert", help="续期证书"))
    _add_json(sub.add_parser("tcp-resume", help="内核重启后续装 Skyline Speeder"))
    _add_json(sub.add_parser("cdn-traffic-sync", help="采样并执行 CDN 流量保护"))
    _add_json(sub.add_parser("probe-log-apply", help="恢复 GFW 探针日志规则（开机单元调用）"))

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
    cleanup_parser.add_argument("--non-interactive", action="store_true")

    purge_parser = _add_json(sub.add_parser("purge-cloud", help="无本地状态清理云资源"))
    purge_parser.add_argument("--yes", action="store_true")
    purge_parser.add_argument("--non-interactive", action="store_true")
    purge_parser.add_argument("--zone", help="Cloudflare 区域")
    purge_parser.add_argument("--domain", action="append", default=[], metavar="FQDN")

    uninstall_parser = _add_json(sub.add_parser("uninstall", help="卸载并清理云资源"))
    uninstall_parser.add_argument("--yes", action="store_true")
    uninstall_parser.add_argument("--non-interactive", action="store_true")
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
    "update-core": _cmd_update_core,
    "upgrade": _cmd_upgrade,
    "cleanup-partial": _cmd_cleanup_partial,
    "purge-cloud": _cmd_purge_cloud,
    "uninstall": _cmd_uninstall,
}
