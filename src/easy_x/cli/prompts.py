"""Interactive prompts, hidden secret input and the injectable CLI terminal surface."""

import getpass
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from easy_x.domain.errors import UserInputError
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import TOPOLOGIES, ProtocolId, get_topology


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
        value: str = default
    else:
        hint = "" if default is None else f"（默认 {default}）"
        answer = io.read_line(f"{label}{hint}: ").strip()
        resolved = answer or default
        if resolved is None:
            raise UserInputError(f"{label} 不能为空")
        value = resolved
    return value if validator is None else validator(value)


def prompt_secret(
    io: PromptIO,
    label: str,
    *,
    env_var: str | None = None,
    required: bool = True,
    non_interactive: bool = False,
) -> SecretStr | None:
    """Return a secret from the environment or a hidden prompt, never from argv."""
    if env_var is not None:
        from_env = io.get_env(env_var)
        if from_env is not None and from_env.strip():
            return SecretStr(from_env.strip())
    if non_interactive or not io.is_tty():
        if required:
            raise UserInputError(f"非交互模式缺少必填项：{label}")
        return None
    answer = io.read_secret(f"{label}: ").strip()
    if not answer:
        if required:
            raise UserInputError(f"{label} 不能为空")
        return None
    return SecretStr(answer)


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
AWS_KEY_ID_ENV = "EASY_X_AWS_ACCESS_KEY_ID"
AWS_SECRET_ENV = "EASY_X_AWS_SECRET_ACCESS_KEY"

_PROMPTED_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("cf_zone", "Cloudflare 区域", "always"),
    ("cf_node_domain", "节点域名", "always"),
    ("cf_node_prefix", "节点名", "always"),
    ("sub_download_name", "订阅下载名", "always"),
    ("ipv4", "VPS 公网 IPv4", "always"),
    ("direct_domain", "直连域名", "reality"),
    ("direct_node_name", "直连节点名", "reality"),
    ("subscription_domain", "订阅域名", "cloudfront"),
    ("cf_origin_domain", "回源域名", "cloudfront"),
)


@dataclass(frozen=True)
class InstallAnswers:
    """Every value the install prompt layer collects before the workflow runs."""

    protocol: ProtocolId
    fields: Mapping[str, str]
    cf_token: SecretStr
    owner_token: SecretStr
    aws_access_key_id: str | None
    aws_secret_access_key: SecretStr | None


def env_credential(io: PromptIO, name: str) -> str | None:
    """One environment credential, normalised to None when absent or blank."""
    value = io.get_env(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def collect_install_answers(
    io: PromptIO, defaults: Mapping[str, object], *, non_interactive: bool
) -> InstallAnswers:
    """Prompt every install value, honouring the flags and the environment first."""
    raw_protocol = defaults.get("protocol")
    protocol = (
        parse_protocol(str(raw_protocol))
        if raw_protocol is not None
        else parse_protocol(
            prompt_text(io, "部署模式（1-2 或协议名）", non_interactive=non_interactive)
        )
    )
    spec = get_topology(protocol)
    cf_token = prompt_secret(
        io, "Cloudflare API Token", env_var=CF_TOKEN_ENV, non_interactive=non_interactive
    )
    owner_token = prompt_secret(
        io, "Owner Token", env_var=OWNER_TOKEN_ENV, non_interactive=non_interactive
    )
    if cf_token is None or owner_token is None:
        raise UserInputError(f"{protocol.value} 需要 Cloudflare API Token 与 Owner Token")
    aws_key_id: str | None = None
    aws_secret: SecretStr | None = None
    if spec.cdn_provider == "cloudfront":
        aws_key_id = env_credential(io, AWS_KEY_ID_ENV) or prompt_text(
            io, "AWS Access Key ID", non_interactive=non_interactive
        )
        aws_secret = prompt_secret(
            io, "AWS Secret Access Key", env_var=AWS_SECRET_ENV, non_interactive=non_interactive
        )
        if aws_secret is None:
            raise UserInputError("安装需要 AWS Secret Access Key")
    candidates: dict[str, str] = {}
    for name, _, kind in _PROMPTED_FIELDS:
        applicable = (
            kind == "always"
            or (kind == "reality" and spec.direct_reality)
            or (kind == "cloudfront" and spec.cdn_provider == "cloudfront")
        )
        if applicable:
            value = defaults.get(name)
            candidates[name] = value if isinstance(value, str) else ""
    fields = {
        name: prompt_text(
            io, label, default=candidates[name] or None, non_interactive=non_interactive
        )
        for name, label, _ in _PROMPTED_FIELDS
        if name in candidates
    }
    return InstallAnswers(
        protocol=protocol,
        fields=fields,
        cf_token=cf_token,
        owner_token=owner_token,
        aws_access_key_id=aws_key_id,
        aws_secret_access_key=aws_secret,
    )
