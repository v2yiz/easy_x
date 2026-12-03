"""Interactive prompts, hidden secret input and the injectable CLI terminal surface."""

import contextlib
import getpass
import json
import os
import re
import secrets
import string
import sys
import termios
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, TypeVar

from easy_x.adapters.cloudflare import validate_cf_token
from easy_x.domain.constants import (
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import EasyXError, UserInputError, ValidationError
from easy_x.domain.models import SecretStr, TcpAcceleration
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_allowed_tokens,
    validate_fqdn,
    validate_gcore_token,
    validate_globalping_token,
    validate_ipv4,
    validate_local_node_name,
    validate_sub_download_name,
    validate_token_value,
)
from easy_x.ports.system import HttpClient

# 导入即启用行编辑：没有 readline 时 input() 走 stdio 整行读，方向键、Ctrl-U
# 与粘贴标记会作为字面转义文本混进输入值。
with contextlib.suppress(ImportError):  # pragma: no cover - 精简镜像可能不带 readline
    import readline  # noqa: F401

# 终端把光标键/括号粘贴标记一次一个字节交过来，它们是 CSI（ESC [ … 终止符，
# 终止符除此之外还有 '~'）或 SS3（ESC O …）；剔除后再清掉残留控制字符，
# 只保留行内的制表符与换行（多行粘贴的 JSON 需要保留换行）。
_TERMINAL_ESCAPES = re.compile(r"\x1b\[[0-9;?]*[~A-Za-z]|\x1bO[A-Za-z]")
_TERMINAL_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _strip_terminal_input(value: str) -> str:
    """Drop the escape/control bytes the terminal hands over with the typed line."""
    return _TERMINAL_CONTROL_CHARS.sub("", _TERMINAL_ESCAPES.sub("", value))


class PromptIO(Protocol):
    """Terminal surface the CLI talks to, injectable so tests never block on stdin."""

    def read_line(self, label: str, *, flush_pending: bool = True) -> str: ...

    def read_secret(self, label: str) -> str: ...

    def write(self, message: str) -> None: ...

    def is_tty(self) -> bool: ...

    def get_env(self, name: str) -> str | None: ...


class StdioPromptIO:
    """Default PromptIO over stdin/stderr with an isolated view of the environment."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = os.environ if env is None else env

    def read_line(self, label: str, *, flush_pending: bool = True) -> str:
        # 粘贴常会多带换行符，留在 tty 缓冲里会把后面带默认值的提问连环跳过；读前清掉。
        # 多行粘贴（订阅 JSON、Token 续行）要在后续读取里接着用，由调用方关掉这一步。
        # 非终端（管道、测试替身）没有输入缓冲，tcflush 报的错直接忽略。
        if flush_pending:
            with contextlib.suppress(OSError, ValueError, termios.error):
                termios.tcflush(sys.stdin, termios.TCIFLUSH)
        self.write(label)
        # 只有终端同时承载 stdout 时才借用 readline：它把回显写到 stdout，
        # stdout 被重定向时按键会混进文件（--json 的输出就会被撕开）。
        # 回车的空答案是合法输入（由调用方补默认值），只有 EOF 算输入已关闭。
        if sys.stdout.isatty():
            try:
                return _strip_terminal_input(input())
            except EOFError as exc:
                raise UserInputError("标准输入已关闭，无法读取交互输入") from exc
        line = sys.stdin.readline()
        if not line:
            raise UserInputError("标准输入已关闭，无法读取交互输入")
        return _strip_terminal_input(line.removesuffix("\n"))

    def read_secret(self, label: str) -> str:
        try:
            return _strip_terminal_input(getpass.getpass(label))
        except EOFError as exc:
            raise UserInputError("标准输入已关闭，无法读取密钥输入") from exc

    def write(self, message: str) -> None:
        sys.stderr.write(message)
        sys.stderr.flush()

    def is_tty(self) -> bool:
        return sys.stdin.isatty()

    def get_env(self, name: str) -> str | None:
        return self._env.get(name)


def prompt_text(
    io: PromptIO,
    label: str,
    *,
    default: str | None = None,
    validator: Callable[[str], str] | None = None,
) -> str:
    """Return one text answer from the terminal; no terminal means no answer."""
    if not io.is_tty():
        raise UserInputError(f"需要在终端中交互输入：{label}")
    hint = "" if default is None else f"（默认 {default}）"
    while True:
        answer = io.read_line(f"{label}{hint}: ").strip()
        resolved = answer or default
        if resolved is None:
            io.write(f"错误：{label} 不能为空，请重新输入\n")
            continue
        if validator is None:
            return resolved
        try:
            return validator(resolved)
        except EasyXError as exc:
            io.write(f"输入无效：{exc}，请重新输入\n")


def prompt_secret(
    io: PromptIO,
    label: str,
    *,
    env_var: str | None = None,
    default: str | None = None,
    required: bool = True,
    validator: Callable[[SecretStr], object] | None = None,
) -> SecretStr | None:
    """Return a secret from the environment or a hidden prompt, never from argv."""
    if env_var is not None:
        from_env = io.get_env(env_var)
        if from_env is not None and from_env.strip():
            secret = SecretStr(from_env.strip())
            if validator is not None:
                validator(secret)
            return secret
    if not io.is_tty():
        raise UserInputError(f"需要在终端中交互输入：{label}")
        secret = SecretStr(default)
        if validator is not None:
            validator(secret)
        return secret
    while True:
        answer = io.read_secret(f"{label}: ").strip()
        if not answer and default is not None:
            answer = default
        if not answer:
            if not required:
                return None
            io.write(f"错误：{label} 不能为空，请重新输入\n")
            continue
        secret = SecretStr(answer)
        if validator is None:
            return secret
        try:
            validator(secret)
            return secret
        except EasyXError as exc:
            io.write(f"输入无效：{exc}，请重新输入\n")


def prompt_confirm(
    io: PromptIO,
    label: str,
    *,
    assume_yes: bool = False,
) -> bool:
    """Return whether a destructive action may proceed."""
    if assume_yes:
        return True
    if not io.is_tty():
        raise UserInputError(f"需要在终端中确认：{label}")
    return io.read_line(f"{label} [y/N]: ").strip().lower() in {"y", "yes"}


_SSH_PORT_DEFAULT = 22222

_ACCELERATION_CHOICES: tuple[tuple[TcpAcceleration, str], ...] = (
    (
        "skyline",
        "Skyline Speeder（推荐；内核低于 6.12 会先装 Zabbly 内核，"
        "重启后 sudo easy_x tcp-resume 续装）",
    ),
    ("bbr", "内核自带 BBR + fq（不引入外部组件）"),
    ("default", "不加速（只禁用 IPv6）"),
)

# 1-1023 全是特权/常见服务端口，这里再挡掉 easy_x 自己要绑的端口与常见服务端口。
_RESERVED_SSH_PORTS = frozenset(
    {
        PORT_PUBLIC_HTTPS,
        PORT_LOCAL_CDN_BACKEND,
        PORT_LOCAL_REALITY_CAMOUFLAGE,
        1433,
        1521,
        2181,
        2375,
        3000,
        3306,
        5000,
        5432,
        5601,
        6379,
        6443,
        8000,
        8009,
        8080,
        8081,
        8443,
        8888,
        9000,
        9090,
        9200,
        9418,
        11211,
        15672,
        27017,
    }
)


def prompt_tcp_acceleration(io: PromptIO) -> TcpAcceleration:
    """Ask which TCP acceleration mode the host initialization should apply."""
    io.write("TCP 加速模式（首次初始化时确定，之后不支持切换）：\n")
    modes: dict[str, TcpAcceleration] = {}
    for index, (mode, note) in enumerate(_ACCELERATION_CHOICES, start=1):
        modes[str(index)] = mode
        io.write(f"  {index}. {mode} - {note}\n")
    while True:
        answer = io.read_line("加速模式（1-3，默认 1）: ").strip() or "1"
        if answer in modes:
            return modes[answer]
        io.write("输入无效：请输入 1、2 或 3\n")


_REBOOT_HOUR_DEFAULT = 4

# CDN 优选地址：10 位前缀（首位字母，其后字母或数字）+ 按模式拼接的泛域名后缀。
_CDN_EDGE_SUFFIXES: Mapping[str, str] = {
    "cloudfront": "cloudfront.182682.xyz",
    "cloudflare": "cloudflare.182682.xyz",
}
_CDN_EDGE_PREFIX_RE = re.compile(r"[a-z][a-z0-9]{9}")
_CDN_EDGE_TAIL_ALPHABET = string.digits + string.ascii_lowercase


def prompt_scheduled_reboot(io: PromptIO) -> int | None:
    """Ask which daily reboot schedule to install; ``None`` installs no timer."""
    io.write(
        "定时重启策略（每天重启一次，让内核与加速组件回到干净状态）：\n"
        f"  1. 每天凌晨 {_REBOOT_HOUR_DEFAULT} 点重启（默认）\n"
        "  2. 自定义每天几点重启（0-23）\n"
        "  3. 不配置定时重启\n"
    )
    while True:
        choice = io.read_line("重启策略（1-3，默认 1）: ").strip() or "1"
        if choice == "1":
            return _REBOOT_HOUR_DEFAULT
        if choice == "3":
            return None
        if choice != "2":
            io.write("输入无效：请输入 1、2 或 3\n")
            continue
        while True:
            raw = io.read_line(
                f"每天重启的小时（0-23，默认 {_REBOOT_HOUR_DEFAULT}）: "
            ).strip() or str(_REBOOT_HOUR_DEFAULT)
            if raw.isascii() and raw.isdigit() and int(raw) <= 23:
                return int(raw)
            io.write("输入无效：小时必须是 0-23 之间的整数\n")


def prompt_residue_action(io: PromptIO, *, protocol: str, stage: str) -> str:
    """Ask what to do with an interrupted install: resume, cleanup or cancel."""
    io.write(
        f"检测到上次未完成的 {protocol} 安装（中断于 {stage} 阶段）：\n"
        "  1. 继续上次安装（保留已完成的配置、证书与云端资源，默认）\n"
        "  2. 清理本机残留后重新安装（云端资源保留，需要时另用 purge-cloud 清理）\n"
        "  3. 取消（不改动机器）\n"
    )
    while True:
        choice = io.read_line("处理方式（1-3，默认 1）: ").strip() or "1"
        if choice == "1":
            return "resume"
        if choice == "2":
            return "cleanup"
        if choice == "3":
            return "cancel"
        io.write("输入无效：请输入 1、2 或 3\n")


def prompt_zone_setting_retry(io: PromptIO, message: str) -> None:
    """Hold the run until the operator fixed one zone setting in the dashboard."""
    io.read_line(f"{message}；改好后按回车重试（Ctrl+C 退出，本工具不修改 Zone 级设置）: ")


def prompt_purge_scope(io: PromptIO) -> str:
    """Ask whether purge-cloud targets one zone or every zone the token can see."""
    io.write(
        "清理范围：\n"
        "  1. 指定域名所在 Zone 的 easy_x 资源（默认）\n"
        "  2. Token 可见的所有 Zone\n"
    )
    while True:
        choice = io.read_line("请选择（1-2，默认 1）: ").strip() or "1"
        if choice == "1":
            return "zone"
        if choice == "2":
            return "all"
        io.write("输入无效：请输入 1 或 2\n")


def prompt_sub_download_name(io: PromptIO, default: str) -> str:
    """Ask the subscription name the client shows, keeping ``default`` on Enter."""
    return prompt_text(
        io,
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）",
        default=default,
        validator=lambda value: _zh_validate(
            lambda: validate_sub_download_name(value),
            "订阅名称格式无效（仅支持 1-64 位字母、数字、._-）",
        ),
    )


def prompt_subscription_document(
    io: PromptIO, default: Mapping[str, object], *, shown: Mapping[str, object]
) -> Mapping[str, object]:
    """Read one pasted subscription document; Enter keeps ``default`` untouched.

    ``shown`` is the same document with secrets masked: the current value goes to the
    terminal for reference, but pasted tokens never end up in the scrollback.
    """
    io.write(
        "订阅配置 JSON（allowedTokens=用户 Token，nodes=聚合节点，可选 cdnEdgeAddress；"
        "直接回车保留当前值，粘贴完成后单独回车结束）:\n"
        f"{json.dumps(shown, ensure_ascii=False)}\n"
    )
    lines: list[str] = []
    while True:
        # 只清掉上一提问留下的换行；开贴后剩下的续行还要接着读，不能清。
        line = io.read_line("> ", flush_pending=not lines)
        if line.strip():
            lines.append(line)
        if not lines:
            return default
        try:
            loaded: object = json.loads("\n".join(lines))
        except json.JSONDecodeError:
            if line.strip():
                continue  # 粘贴还没结束
            io.write("输入无效：订阅配置 JSON 无法解析，请重新粘贴\n")
            lines.clear()
            continue
        if not isinstance(loaded, Mapping):
            io.write("输入无效：订阅配置必须是 JSON 对象\n")
            lines.clear()
            continue
        return loaded


def prompt_grub_pc(io: PromptIO, *, disks: Sequence[str]) -> str | None:
    """Choose what grub-pc should do when it cannot ask for a boot device itself.

    Returns the whole-disk device to run ``grub-install`` against, or ``None`` to keep the
    boot loader untouched (the safe default: nothing but ``grub.cfg`` gets rewritten).
    """
    io.write(
        "grub-pc 无法在无人值守下确定引导盘（不回答就无法完成配置）：\n"
        "  1. 跳过写引导器（默认；不碰磁盘，引导代码保持现状，之后可 "
        "sudo dpkg-reconfigure grub-pc 补写）\n"
        "  2. 指定引导盘并写入（会执行 grub-install，选错盘会导致无法开机）\n"
    )
    if disks:
        io.write(f"  本机磁盘：{'、'.join(disks)}\n")
    while True:
        choice = io.read_line("grub-pc 选项（1-2，默认 1）: ").strip() or "1"
        if choice == "1":
            return None
        if choice != "2":
            io.write("输入无效：请输入 1 或 2\n")
            continue
        device = io.read_line("引导盘（整盘设备，如 /dev/vda）: ").strip()
        if device.startswith("/dev/") and len(device) > len("/dev/") and not device.endswith("/"):
            return device
        io.write("输入无效：请填写整盘设备路径，如 /dev/vda\n")


def prompt_ssh_port(
    io: PromptIO,
    *,
    current_ports: Sequence[int],
    listening_ports: Collection[int],
) -> int | None:
    """Pick the sshd port for a fresh host; ``None`` keeps the ports already in use."""
    shown = "、".join(str(port) for port in current_ports)
    io.write(
        "SSH 端口（迁移后需在云厂商安全组同步放行新端口）：\n"
        f"  1. 迁到 {_SSH_PORT_DEFAULT}（默认，减少 22 端口被扫描的噪音）\n"
        f"  2. 保持现状（sshd 当前监听 {shown}）\n"
        "  3. 手工输入\n"
    )
    while True:
        choice = io.read_line("SSH 端口选项（1-3）: ").strip() or "1"
        if choice == "2":
            return None
        if choice not in {"1", "3"}:
            io.write("输入无效：请选择 1、2 或 3\n")
            continue
        raw = (
            str(_SSH_PORT_DEFAULT)
            if choice == "1"
            else io.read_line("SSH 端口号（1024-65535）: ").strip()
        )
        if not (raw.isascii() and raw.isdigit()) or not 1024 <= int(raw) <= 65535:
            io.write("输入无效：SSH 端口必须是 1024-65535 之间的数字（1-1023 是特权端口）\n")
            continue
        port = int(raw)
        if port in _RESERVED_SSH_PORTS:
            io.write(f"输入无效：{port} 是 easy_x 或常见服务占用的端口，请换一个\n")
            continue
        if port in listening_ports and port not in current_ports:
            io.write(f"输入无效：{port} 已被本机其它服务监听，请换一个\n")
            continue
        return port


CF_TOKEN_ENV = "EASY_X_CF_TOKEN"
AWS_KEY_ID_ENV = "EASY_X_AWS_ACCESS_KEY_ID"
AWS_SECRET_ENV = "EASY_X_AWS_SECRET_ACCESS_KEY"
GCORE_TOKEN_ENV = "EASY_X_GCORE_API_TOKEN"
GLOBALPING_TOKEN_ENV = "GLOBALPING_TOKEN"

_MODE_DESCRIPTIONS: Mapping[ProtocolId, str] = {
    ProtocolId.REALITY: "VLESS Reality 直连（单 443，无 CDN、无 AWS），仅需 Cloudflare Token",
    ProtocolId.REALITY_CLOUDFRONT: (
        "VLESS Reality 直连 + CloudFront (WebSocket)，需 Cloudflare Token + AWS 密钥"
    ),
    ProtocolId.REALITY_CLOUDFLARE: (
        "VLESS Reality 直连 + CloudFlare (XHTTP)，需 Cloudflare Token"
    ),
    ProtocolId.REALITY_GCORE: (
        "VLESS Reality 直连 + Gcore (WebSocket)，需 Cloudflare Token + Gcore Token + "
        "Globalping Token"
    ),
}

_DEFAULT_SUB_DOWNLOAD_NAME = "EASY-X"

_PROMPTED_FIELDS: tuple[tuple[str, str, str, str | None], ...] = (
    ("cf_zone", "Cloudflare 根域名（如 example.com）", "always", None),
    ("direct_domain", "直连域名（一级子域名，如 direct.example.com）", "reality", None),
    ("cf_node_domain", "CDN 节点域名（一级子域名，如 node.example.com）", "cloudflare", None),
    (
        "subscription_domain",
        "订阅域名（一级子域名，兼作 CloudFront 节点域名，如 sub.example.com）",
        "cloudfront",
        None,
    ),
    (
        "subscription_domain",
        "订阅域名（一级子域名，兼作 Gcore CDN 节点域名，如 sub.example.com）",
        "gcore",
        None,
    ),
    (
        "subscription_domain",
        "订阅域名（一级子域名，如 sub.example.com）",
        "pure",
        None,
    ),
    ("direct_node_name", "直连节点名称（客户端显示名，如 reality）", "reality", "reality"),
    ("cf_node_prefix", "CDN 节点名称（客户端显示名，如 cdn）", "cdn", "cdn"),
    (
        "sub_download_name",
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）",
        "always",
        _DEFAULT_SUB_DOWNLOAD_NAME,
    ),
)


_FIELD_LABELS: Mapping[str, str] = {
    **{name: label.split("（", 1)[0] for name, label, _, _ in _PROMPTED_FIELDS},
    "cf_origin_domain": "回源域名",
}

_ZONE_SUBDOMAIN_PREFIXES: Mapping[str, str] = {
    "cf_node_domain": "node",
    "direct_domain": "direct",
    "subscription_domain": "sub",
}


@dataclass(frozen=True)
class InstallAnswers:
    """Every value the install prompt layer collects before the workflow runs."""

    protocol: ProtocolId
    deploy_subscription: bool
    fields: Mapping[str, str]
    cdn_edge_address: str | None
    cf_token: SecretStr
    allowed_tokens: Mapping[str, SecretStr]
    aws_access_key_id: str | None
    aws_secret_access_key: SecretStr | None
    gcore_api_token: SecretStr | None = None
    globalping_token: SecretStr | None = None


def env_credential(io: PromptIO, name: str) -> str | None:
    """One environment credential, normalised to None when absent or blank."""
    value = io.get_env(name)
    if value is None or not value.strip():
        return None
    return value.strip()


_T = TypeVar("_T")


def _zh_validate(fn: Callable[[], _T], message: str) -> _T:
    try:
        return fn()
    except ValidationError:
        raise ValidationError(message) from None


def _validate_fqdn_choice(
    field_name: str, value: str, collected: Mapping[str, str], conflicts: tuple[str, ...]
) -> str:
    display = _FIELD_LABELS.get(field_name, field_name)
    example = "example.com" if field_name == "cf_zone" else "sub.example.com"
    normalized = _zh_validate(
        lambda: validate_fqdn(value, field_name=field_name),
        f"{display}格式无效（请填写合法域名，如 {example}）",
    )
    for other in conflicts:
        taken = collected.get(other)
        if taken is None or normalized != taken:
            continue
        if other == "cf_zone":
            raise ValidationError(f"{display}不能是根域名 {taken}，请改用一级子域名")
        other_display = _FIELD_LABELS.get(other, other)
        raise ValidationError(f"{display}不能与{other_display}（{taken}）相同")
    return normalized


def _validate_node_choice(
    field_name: str, value: str, collected: Mapping[str, str], other: str | None = None
) -> str:
    display = _FIELD_LABELS.get(field_name, field_name)
    normalized = validate_local_node_name(value, field_name=display)
    if other is not None and normalized == collected.get(other):
        other_display = _FIELD_LABELS.get(other, other)
        raise ValidationError(f"{display}不能与{other_display}（{normalized}）相同")
    return normalized


_OWNER_TOKEN_PROMPT = (
    "订阅访问密码（Owner Token，用于订阅链接 ?token=... 鉴权；输入单个 "
    '8-128 位 Token，或多用户 JSON {"user1": "token1", ...}，可粘贴多行；'
    "直接回车自动生成，输入会明文回显）: "
)
_OWNER_TOKEN_CONTINUE = "> "


def _read_token_answer(io: PromptIO) -> str:
    """One access-password answer line, auto-generated when the operator just hits Enter."""
    return io.read_line(_OWNER_TOKEN_PROMPT).strip() or secrets.token_urlsafe(24)


def collect_install_answers(io: PromptIO, *, http: HttpClient | None = None) -> InstallAnswers:
    """Prompt every install value in the order the workflow consumes it."""
    io.write("可选部署模式：\n")
    ordered = sorted(TOPOLOGIES.values(), key=lambda entry: entry.mode_number)
    max_mode_number = ordered[-1].mode_number
    for item in ordered:
        io.write(
            f"  {item.mode_number}. {item.protocol.value} - {_MODE_DESCRIPTIONS[item.protocol]}\n"
        )
    modes = {str(spec.mode_number): spec.protocol for spec in TOPOLOGIES.values()}
    while True:
        answer = io.read_line(f"部署模式（1-{max_mode_number}，默认 1）: ").strip() or "1"
        if answer in modes:
            protocol = modes[answer]
            break
        io.write(f"输入无效：请输入 1 到 {max_mode_number} 之间的序号\n")
    spec = get_topology(protocol)
    # 订阅部署开关决定后面“订阅域名/订阅名称/访问密码”三问是否出现，所以紧跟模式选择。
    io.write(
        "是否部署订阅：\n"
        "  1. 部署（默认；订阅链接用 Token 鉴权，客户端可一键导入）\n"
        "  2. 不部署（不建订阅站点与订阅证书，安装结束只输出节点链接）\n"
    )
    while True:
        choice = io.read_line("订阅部署（1-2，默认 1）: ").strip() or "1"
        if choice in {"1", "2"}:
            break
        io.write("输入无效：请输入 1 或 2\n")
    deploy_subscription = choice == "1"
    detected_ipv4: str | None = None
    if http is not None:
        for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me"):
            try:
                response = http.request("GET", url, timeout=3.0)
                ip = validate_ipv4(response.body.decode("utf-8", errors="ignore").strip())
                if response.status == 200 and not is_ssrf_private_ipv4(ip):
                    detected_ipv4 = ip
                    break
            except (ValidationError, OSError):
                continue
    fields: dict[str, str] = {}
    field_validators: Mapping[str, Callable[[str], str]] = {
        "cf_zone": lambda v: _validate_fqdn_choice("cf_zone", v, fields, ()),
        "direct_domain": lambda v: _validate_fqdn_choice(
            "direct_domain", v, fields, ("cf_zone",)
        ),
        "cf_node_domain": lambda v: _validate_fqdn_choice(
            "cf_node_domain", v, fields, ("cf_zone", "direct_domain")
        ),
        "subscription_domain": lambda v: _validate_fqdn_choice(
            "subscription_domain", v, fields, ("cf_zone", "direct_domain")
        ),
        "cf_origin_domain": lambda v: _validate_fqdn_choice(
            "cf_origin_domain", v, fields, ("cf_zone", "subscription_domain")
        ),
        "direct_node_name": lambda v: _validate_node_choice("direct_node_name", v, fields),
        "cf_node_prefix": lambda v: _validate_node_choice(
            "cf_node_prefix", v, fields, "direct_node_name"
        ),
        "sub_download_name": lambda v: _zh_validate(
            lambda: validate_sub_download_name(v),
            "订阅名称格式无效（仅支持 1-64 位字母、数字、._-）",
        ),
        "ipv4": lambda v: _zh_validate(
            lambda: validate_ipv4(v),
            "VPS 公网 IPv4 格式无效（如 203.0.113.10）",
        ),
    }
    for name, label, kind, tty_default in _PROMPTED_FIELDS:
        applicable = (
            kind == "always"
            or (kind == "cdn" and spec.cdn_provider != "none")
            or (kind == "pure" and spec.cdn_provider == "none")
            or (kind == "cloudflare" and spec.cdn_provider == "cloudflare")
            or (kind == "reality" and spec.direct_reality)
            or (kind == "cloudfront" and spec.cdn_provider == "cloudfront")
            or (kind == "gcore" and spec.cdn_provider == "gcore")
        )
        if not deploy_subscription and (
            name == "sub_download_name"
            or (name == "subscription_domain" and spec.cdn_provider == "none")
        ):
            # 不部署订阅：订阅名与模式 1 的订阅域名都不再需要。
            applicable = False
        if not applicable:
            continue
        zone = fields.get("cf_zone")
        if name == "cf_node_prefix" and spec.cdn_provider == "gcore":
            # 模式 4 的节点名 = 前缀 + 运营商 + 槽位（如 CDN移动1），默认前缀用 CDN。
            default: str | None = "CDN"
        elif name in _ZONE_SUBDOMAIN_PREFIXES and zone:
            default = f"{_ZONE_SUBDOMAIN_PREFIXES[name]}.{zone}"
        else:
            default = tty_default
        fields[name] = prompt_text(io, label, default=default, validator=field_validators[name])
    fields.setdefault("sub_download_name", _DEFAULT_SUB_DOWNLOAD_NAME)
    # 订阅访问密码允许粘贴多行 JSON，与 IPv4 一并在字段循环之后按固定顺序处理。
    # 不部署订阅时不问密码：内部仍生成一个 Token，状态结构与卸载/恢复都需要它。
    owner_tokens: dict[str, SecretStr] | None = (
        None if deploy_subscription else {"owner": SecretStr(secrets.token_urlsafe(24))}
    )
    buffered = _read_token_answer(io) if deploy_subscription else ""
    while owner_tokens is None:
        candidate = buffered.strip()
        if not candidate:
            io.write("输入无效：订阅访问密码不能为空\n")
            buffered = _read_token_answer(io)
            continue
        if not candidate.startswith("{"):
            try:
                owner_tokens = {"owner": validate_token_value(candidate)}
            except ValidationError:
                io.write("输入无效：Owner Token 格式无效（需 8-128 位字母、数字或 . _ ~ -）\n")
                buffered = _read_token_answer(io)
            continue
        try:
            pairs = json.loads(candidate, object_pairs_hook=list)
        except json.JSONDecodeError as exc:
            if exc.pos < len(candidate):
                io.write('输入无效：订阅访问密码解析失败（应为 {"用户": "Token"} 的 JSON 对象）\n')
                buffered = _read_token_answer(io)
                continue
            # 粘贴的后续行留在 tty 缓冲里，这一读必须取到它，不能先清空。
            line = io.read_line(_OWNER_TOKEN_CONTINUE, flush_pending=False).strip()
            if not line:
                io.write("输入无效：订阅访问密码的 JSON 未闭合，请重新输入\n")
                buffered = _read_token_answer(io)
            else:
                buffered += "\n" + line
            continue
        if not isinstance(pairs, list) or not all(
            isinstance(pair, tuple) and len(pair) == 2 for pair in pairs
        ):
            io.write('输入无效：订阅访问密码必须是 JSON 对象（{"用户": "Token"}）\n')
            buffered = _read_token_answer(io)
            continue
        if len(dict(pairs)) != len(pairs):
            io.write("输入无效：订阅访问密码含重复用户名\n")
            buffered = _read_token_answer(io)
            continue
        # 表校验失败（非法用户名/非法 token/重复值）与其它非法输入一样重问，不中止安装。
        try:
            owner_tokens = validate_allowed_tokens(dict(pairs))
        except ValidationError as exc:
            io.write(f"输入无效：{exc}\n")
            buffered = _read_token_answer(io)
    # CDN 优选地址：默认是现生成的 10 位前缀，回车采用；按拓扑拼固定泛域名后缀。
    # 无 CDN 的拓扑没有边地址，Gcore（自行分配 account CNAME）也不问，直接留空。
    cdn_edge_address: str | None = None
    if spec.cdn_provider in _CDN_EDGE_SUFFIXES:
        default_prefix = secrets.choice(string.ascii_lowercase) + "".join(
            secrets.choice(_CDN_EDGE_TAIL_ALPHABET) for _ in range(9)
        )
        while True:
            answer = io.read_line(f"CDN 优选前缀 [{default_prefix}]（回车采用）: ").strip()
            prefix = answer or default_prefix
            if _CDN_EDGE_PREFIX_RE.fullmatch(prefix) is not None:
                cdn_edge_address = f"{prefix}.{_CDN_EDGE_SUFFIXES[spec.cdn_provider]}"
                break
            io.write("CDN 优选前缀无效：只能输入 10 位前缀（首位小写字母，其后小写字母或数字）\n")
    fields["ipv4"] = prompt_text(
        io,
        "VPS 公网 IPv4",
        default=detected_ipv4,
        validator=field_validators["ipv4"],
    )
    cf_token = prompt_secret(
        io,
        "Cloudflare API Token（输入不回显）",
        validator=lambda secret: _zh_validate(
            lambda: validate_cf_token(secret),
            "Cloudflare API Token 格式无效（需 20-512 位字母、数字、_ 或 -）",
        ),
    )
    if cf_token is None:
        raise UserInputError("安装需要 Cloudflare API Token")
    aws_key_id: str | None = None
    aws_secret: SecretStr | None = None
    gcore_api_token: SecretStr | None = None
    globalping_token: SecretStr | None = None
    if spec.cdn_provider == "cloudfront":
        aws_key_id = prompt_text(
            io,
            "AWS Access Key ID（CloudFront 管理凭据，AKIA 开头的 20 位大写字母/数字）",
        )
        aws_secret = prompt_secret(io, "AWS Secret Access Key（输入不回显）")
        if aws_secret is None:
            raise UserInputError("安装需要 AWS Secret Access Key")
        # 模式 2 只有一个订阅域名与一个回源域名：节点名与回源 SNI 都复用它们。
        fields["cf_node_domain"] = fields["subscription_domain"]
        fields["cf_origin_domain"] = fields["direct_domain"]
    if spec.cdn_provider == "gcore":
        io.write(
            "Gcore CDN 说明：\n"
            "  - 需要带 CDN 读写权限的 Gcore Permanent API Token，本工具不会把它落盘\n"
            "  - 订阅域名的 _acme-challenge 会委派给 Gcore Managed DNS 自动签发边缘证书；"
            "账号未开启 Managed DNS 时安装会在云端阶段失败\n"
            "  - Gcore CDN 的 AUP 对代理流量有限制，请把 CDN 当作直连 Reality 之外的备用通道\n"
            "  - 优选 IP 需要 Globalping Token（按探针次数计费，认证后 500 tests/小时）\n"
        )
        gcore_api_token = prompt_secret(
            io,
            "Gcore API Token（输入不回显）",
            env_var=GCORE_TOKEN_ENV,
            validator=validate_gcore_token,
        )
        globalping_token = prompt_secret(
            io,
            "Globalping API Token（输入不回显）",
            env_var=GLOBALPING_TOKEN_ENV,
            validator=validate_globalping_token,
        )
        if gcore_api_token is None:
            raise UserInputError("安装需要 Gcore API Token")
        if globalping_token is None:
            raise UserInputError("安装需要 Globalping API Token")
        # 模式 4 与模式 2 对称：订阅域名兼作 CDN 节点域名，回源域名复用直连域名。
        fields["cf_node_domain"] = fields["subscription_domain"]
        fields["cf_origin_domain"] = fields["direct_domain"]
    return InstallAnswers(
        protocol=protocol,
        deploy_subscription=deploy_subscription,
        fields=fields,
        cdn_edge_address=cdn_edge_address,
        cf_token=cf_token,
        allowed_tokens=owner_tokens,
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
        gcore_api_token=gcore_api_token,
        globalping_token=globalping_token,
    )
