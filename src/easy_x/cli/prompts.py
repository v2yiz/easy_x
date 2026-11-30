"""Interactive prompts, hidden secret input and the injectable CLI terminal surface."""

import getpass
import json
import os
import secrets
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol, TypeVar

from easy_x.adapters.cloudflare import validate_cf_token
from easy_x.domain.errors import EasyXError, UserInputError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_allowed_tokens,
    validate_fqdn,
    validate_ipv4,
    validate_local_node_name,
    validate_sub_download_name,
    validate_token_value,
)
from easy_x.ports.system import HttpClient


class PromptIO(Protocol):
    """Terminal surface the CLI talks to, injectable so tests never block on stdin."""

    def read_line(self, label: str) -> str: ...

    def read_secret(self, label: str) -> str: ...

    def write(self, message: str) -> None: ...

    def is_tty(self) -> bool: ...

    def get_env(self, name: str) -> str | None: ...


class StdioPromptIO:
    """Default PromptIO over stdin/stderr with an isolated view of the environment."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = os.environ if env is None else env

    def read_line(self, label: str) -> str:
        self.write(label)
        try:
            return input()
        except EOFError as exc:
            raise UserInputError("标准输入已关闭，无法读取交互输入") from exc

    def read_secret(self, label: str) -> str:
        try:
            return getpass.getpass(label)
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
    non_interactive: bool = False,
) -> str:
    """Return a text value from the flag default, the terminal, or fail fast."""
    if non_interactive or not io.is_tty():
        if default is None:
            raise UserInputError(f"非交互模式缺少必填项：{label}")
        return default if validator is None else validator(default)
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
    non_interactive: bool = False,
) -> SecretStr | None:
    """Return a secret from the environment, default or hidden prompt, never from argv."""
    if env_var is not None:
        from_env = io.get_env(env_var)
        if from_env is not None and from_env.strip():
            secret = SecretStr(from_env.strip())
            if validator is not None:
                validator(secret)
            return secret
    if non_interactive or not io.is_tty():
        if default is None:
            if required:
                raise UserInputError(f"非交互模式缺少必填项：{label}")
            return None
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
    non_interactive: bool = False,
) -> bool:
    """Return whether a destructive action may proceed."""
    if assume_yes:
        return True
    if non_interactive or not io.is_tty():
        return False
    return io.read_line(f"{label} [y/N]: ").strip().lower() in {"y", "yes"}


class _IncompleteTokenTable(UserInputError):
    """A pasted multi-line token table is still open; the prompt keeps reading the paste."""


def parse_token_table(raw: str, *, allow_single_token: bool) -> dict[str, SecretStr]:
    """Parse one access token or a ``{"user": "token"}`` JSON object into a token table."""
    candidate = raw.strip()
    if not candidate:
        raise ValidationError("订阅访问密码不能为空")
    if candidate.startswith("{"):
        try:
            pairs = json.loads(candidate, object_pairs_hook=list)
        except json.JSONDecodeError as exc:
            # A paste is still in progress when the parser ran out of buffer; anything it
            # rejected before the end is a genuinely malformed document.
            if exc.pos >= len(candidate):
                raise _IncompleteTokenTable("订阅访问密码的 JSON 未闭合") from None
            raise ValidationError(
                '订阅访问密码解析失败（应为 {"用户": "Token"} 的 JSON 对象）'
            ) from None
        if not isinstance(pairs, list) or not all(
            isinstance(pair, tuple) and len(pair) == 2 for pair in pairs
        ):
            raise ValidationError('订阅访问密码必须是 JSON 对象（{"用户": "Token"}）')
        if len(dict(pairs)) != len(pairs):
            raise ValidationError("订阅访问密码含重复用户名")
        return validate_allowed_tokens(dict(pairs))
    if not allow_single_token:
        raise ValidationError(
            f'{ALLOWED_TOKENS_ENV} 必须是 JSON 对象（{{"用户": "Token"}}）'
        )
    try:
        return {"owner": validate_token_value(candidate)}
    except ValidationError:
        raise ValidationError("Owner Token 格式无效（需 8-128 位字母、数字或 . _ ~ -）") from None


def parse_protocol(value: str) -> ProtocolId:
    """Resolve a protocol name or its 1..2 mode number to a ProtocolId."""
    token = value.strip()
    if token.isdigit():
        number = int(token)
        for spec in TOPOLOGIES.values():
            if spec.mode_number == number:
                return spec.protocol
        raise UserInputError(f"未知模式编号：{token}")
    return get_topology(token).protocol


CF_TOKEN_ENV = "EASY_X_CF_TOKEN"
OWNER_TOKEN_ENV = "EASY_X_OWNER_TOKEN"
ALLOWED_TOKENS_ENV = "EASY_X_ALLOWED_TOKENS"
AWS_KEY_ID_ENV = "EASY_X_AWS_ACCESS_KEY_ID"
AWS_SECRET_ENV = "EASY_X_AWS_SECRET_ACCESS_KEY"

_MODE_DESCRIPTIONS: Mapping[ProtocolId, str] = {
    ProtocolId.REALITY_CLOUDFRONT: (
        "VLESS Reality 直连 + CloudFront (WebSocket)，需 Cloudflare Token + AWS 密钥"
    ),
    ProtocolId.REALITY_CLOUDFLARE: (
        "VLESS Reality 直连 + CloudFlare (XHTTP)，需 Cloudflare Token"
    ),
}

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
    ("direct_node_name", "直连节点名称（客户端显示名，如 reality）", "reality", "reality"),
    ("cf_node_prefix", "CDN 节点名称（客户端显示名，如 cdn）", "always", "cdn"),
    (
        "sub_download_name",
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）",
        "always",
        "EASY-X",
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
    fields: Mapping[str, str]
    cf_token: SecretStr
    allowed_tokens: Mapping[str, SecretStr]
    aws_access_key_id: str | None
    aws_secret_access_key: SecretStr | None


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


def collect_install_answers(
    io: PromptIO,
    defaults: Mapping[str, object],
    *,
    http: HttpClient | None = None,
) -> InstallAnswers:
    """Prompt every install value, honouring the flags and the environment first."""
    interactive = io.is_tty()
    # Credentials from the environment are resolved before any prompt so a conflicting or
    # malformed token table fails fast instead of after the operator answered every field.
    raw_owner = env_credential(io, OWNER_TOKEN_ENV)
    raw_allowed = env_credential(io, ALLOWED_TOKENS_ENV)
    if raw_owner is not None and raw_allowed is not None:
        raise UserInputError(
            f"{OWNER_TOKEN_ENV} 与 {ALLOWED_TOKENS_ENV} 不能同时设置，请只保留其中一个"
        )
    owner_tokens: Mapping[str, SecretStr] | None = None
    if raw_owner is not None:
        owner_tokens = parse_token_table(raw_owner, allow_single_token=True)
    elif raw_allowed is not None:
        owner_tokens = parse_token_table(raw_allowed, allow_single_token=False)
    raw_protocol = defaults.get("protocol")
    if raw_protocol is None:
        if interactive:
            io.write("可选部署模式：\n")
            for item in sorted(TOPOLOGIES.values(), key=lambda entry: entry.mode_number):
                io.write(
                    f"  {item.mode_number}. {item.protocol.value} - "
                    f"{_MODE_DESCRIPTIONS[item.protocol]}\n"
                )
        protocol = ProtocolId(
            prompt_text(
                io,
                "部署模式（1-2 或协议名）",
                default="1" if interactive else None,
                validator=lambda raw: _zh_validate(
                    lambda: parse_protocol(raw).value,
                    "部署模式无效（请输入 1、2 或协议名）",
                ),
            )
        )
    else:
        protocol = _zh_validate(
            lambda: parse_protocol(str(raw_protocol)),
            "部署模式无效（请输入 1、2 或协议名）",
        )
    spec = get_topology(protocol)
    detected_ipv4: str | None = None
    if http is not None and interactive and not defaults.get("ipv4"):
        for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me"):
            try:
                response = http.request("GET", url, timeout=3.0)
                ip = validate_ipv4(response.body.decode("utf-8", errors="ignore").strip())
                if response.status == 200 and not is_ssrf_private_ipv4(ip):
                    detected_ipv4 = ip
                    break
            except (EasyXError, OSError):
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
            or (kind == "cloudflare" and spec.cdn_provider == "cloudflare")
            or (kind == "reality" and spec.direct_reality)
            or (kind == "cloudfront" and spec.cdn_provider == "cloudfront")
        )
        if not applicable:
            continue
        explicit = defaults.get(name)
        zone = fields.get("cf_zone")
        fallback: str | None = (
            f"{_ZONE_SUBDOMAIN_PREFIXES[name]}.{zone}"
            if name in _ZONE_SUBDOMAIN_PREFIXES and zone
            else tty_default
        )
        default = (
            explicit
            if isinstance(explicit, str) and explicit
            else (fallback if interactive else None)
        )
        fields[name] = prompt_text(
            io,
            label,
            default=default,
            validator=field_validators[name],
        )
    # 订阅访问密码允许粘贴多行 JSON，与 IPv4 一并在字段循环之后按固定顺序处理。
    if owner_tokens is None:
        if not interactive:
            raise UserInputError(
                f"非交互模式缺少必填项：{OWNER_TOKEN_ENV} 或 {ALLOWED_TOKENS_ENV}"
            )
        buffered = _read_token_answer(io)
        while owner_tokens is None:
            try:
                owner_tokens = parse_token_table(buffered, allow_single_token=True)
            except _IncompleteTokenTable:
                line = io.read_line(_OWNER_TOKEN_CONTINUE).strip()
                if not line:
                    io.write("输入无效：订阅访问密码的 JSON 未闭合，请重新输入\n")
                    buffered = _read_token_answer(io)
                else:
                    buffered += "\n" + line
            except EasyXError as exc:
                io.write(f"输入无效：{exc}，请重新输入\n")
                buffered = _read_token_answer(io)
    explicit_ipv4 = defaults.get("ipv4")
    fields["ipv4"] = prompt_text(
        io,
        "VPS 公网 IPv4",
        default=(
            explicit_ipv4
            if isinstance(explicit_ipv4, str) and explicit_ipv4
            else (detected_ipv4 if interactive else None)
        ),
        validator=field_validators["ipv4"],
    )
    cf_token = prompt_secret(
        io,
        "Cloudflare API Token（输入不回显）",
        env_var=CF_TOKEN_ENV,
        validator=lambda secret: _zh_validate(
            lambda: validate_cf_token(secret),
            "Cloudflare API Token 格式无效（需 20-512 位字母、数字、_ 或 -）",
        ),
    )
    if cf_token is None or owner_tokens is None:
        raise UserInputError(f"{protocol.value} 需要 Cloudflare API Token 与 Owner Token")
    aws_key_id: str | None = None
    aws_secret: SecretStr | None = None
    if spec.cdn_provider == "cloudfront":
        aws_key_id = env_credential(io, AWS_KEY_ID_ENV) or prompt_text(
            io,
            "AWS Access Key ID（CloudFront 管理凭据，AKIA 开头的 20 位大写字母/数字）",
        )
        aws_secret = prompt_secret(
            io,
            "AWS Secret Access Key（输入不回显）",
            env_var=AWS_SECRET_ENV,
        )
        if aws_secret is None:
            raise UserInputError("安装需要 AWS Secret Access Key")
        explicit_cf_node = defaults.get("cf_node_domain")
        fields["cf_node_domain"] = (
            field_validators["cf_node_domain"](explicit_cf_node)
            if isinstance(explicit_cf_node, str) and explicit_cf_node
            else fields["subscription_domain"]
        )
        explicit_origin = defaults.get("cf_origin_domain")
        fields["cf_origin_domain"] = (
            field_validators["cf_origin_domain"](explicit_origin)
            if isinstance(explicit_origin, str) and explicit_origin
            else fields["direct_domain"]
        )
    return InstallAnswers(
        protocol=protocol,
        fields=fields,
        cf_token=cf_token,
        allowed_tokens=owner_tokens,
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
    )
