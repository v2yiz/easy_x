"""Command runner: no shell, hard timeout, and secret redaction in the output."""

import os
import subprocess
from collections.abc import Mapping, Sequence

from easy_x.domain.errors import ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.system import CommandResult

# 子进程默认不继承 easy_x 自己的凭据环境变量，只透传启动器自己的两个。
_ENV_PASSTHROUGH: frozenset[str] = frozenset({"EASY_X_INSTALL_DIR", "EASY_X_BIN_PATH"})


class SubprocessCommandRunner:
    """Runs external commands without a shell and never echoes secrets."""

    def __init__(
        self, *, default_timeout: float = 60.0, redacted_secrets: Sequence[SecretStr] = ()
    ) -> None:
        self._default_timeout = default_timeout
        self._secrets = tuple(
            secret.reveal() for secret in redacted_secrets if secret.reveal() != ""
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = ("EASY_X_",),
    ) -> CommandResult:
        if not argv:
            raise ValidationError("command argv must not be empty")
        command = [str(argument) for argument in argv]
        effective_timeout = self._default_timeout if timeout is None else timeout
        merged_env = {
            str(key): value
            for key, value in os.environ.items()
            if str(key) in _ENV_PASSTHROUGH or not str(key).startswith(clear_env_prefixes)
        }
        if env is not None:
            merged_env.update({str(key): str(value) for key, value in env.items()})
        try:
            completed = subprocess.run(
                command,
                shell=False,
                check=False,
                input=input_data,
                capture_output=True,
                timeout=effective_timeout,
                env=merged_env,
            )
        except subprocess.TimeoutExpired:
            raise ExternalCommandError(
                f"{command[0]} timed out after {effective_timeout:g} seconds"
            ) from None
        except OSError as exc:
            reason = exc.strerror if exc.strerror is not None else exc.__class__.__name__
            raise ExternalCommandError(f"{command[0]} could not be executed: {reason}") from None
        return CommandResult(
            returncode=completed.returncode,
            stdout=self._redact(completed.stdout.decode("utf-8", "replace")),
            stderr=self._redact(completed.stderr.decode("utf-8", "replace")),
        )

    def _redact(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "***")
        return text
