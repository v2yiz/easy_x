"""Tests split from orig_adapters.py."""

import sys
import time

import pytest

from easy_x.adapters.process import SubprocessCommandRunner
from easy_x.domain.errors import (
    ExternalCommandError,
    ValidationError,
)
from easy_x.domain.models import SecretStr


def test_command_runner_runs_with_merged_environment() -> None:
    runner = SubprocessCommandRunner()
    script = "import os; print(os.environ.get('EASY_X_PROBE', '')); print('PATH' in os.environ)"
    result = runner.run([sys.executable, "-c", script], env={"EASY_X_PROBE": "yes"})
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["yes", "True"]


def test_command_runner_hides_easy_x_credentials_from_children(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EASY_X_CF_TOKEN", "cf-token-must-not-leak")
    monkeypatch.setenv("EASY_X_AWS_SECRET_ACCESS_KEY", "aws-secret-must-not-leak")
    monkeypatch.setenv("EASY_X_INSTALL_DIR", "/usr/local/lib/easy_x")
    script = (
        "import os; print(os.environ.get('EASY_X_CF_TOKEN', 'absent')); "
        "print(os.environ.get('EASY_X_AWS_SECRET_ACCESS_KEY', 'absent')); "
        "print(os.environ.get('EASY_X_INSTALL_DIR', 'absent'))"
    )

    result = SubprocessCommandRunner().run([sys.executable, "-c", script])

    assert result.stdout.splitlines() == ["absent", "absent", "/usr/local/lib/easy_x"]


def test_command_runner_passes_unprefixed_environment_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EASY_X_CF_TOKEN", "cf-token-must-not-leak")
    monkeypatch.setenv("UNRELATED_VISIBLE", "visible")
    script = (
        "import os; print(os.environ.get('EASY_X_CF_TOKEN', 'absent')); "
        "print(os.environ.get('UNRELATED_VISIBLE', 'absent'))"
    )

    result = SubprocessCommandRunner().run([sys.executable, "-c", script])

    assert result.stdout.splitlines() == ["absent", "visible"]


def test_command_runner_pins_the_c_locale(monkeypatch: pytest.MonkeyPatch) -> None:
    """解析 ufw 输出的命令不能受宿主机 locale 影响（zh_CN 会把状态头本地化）。"""
    monkeypatch.setenv("LC_ALL", "zh_CN.UTF-8")
    # Python 的 gettext 优先读 LANGUAGE，`LC_ALL=C` 拦不住（ufw 是 Python CLI）。
    monkeypatch.setenv("LANGUAGE", "zh_CN:zh")
    script = (
        "import os; print(os.environ.get('LC_ALL', 'absent')); "
        "print(os.environ.get('LANGUAGE', 'absent'))"
    )

    result = SubprocessCommandRunner().run([sys.executable, "-c", script])

    assert result.stdout.splitlines() == ["C", "absent"]


def test_command_runner_times_out_and_rejects_empty_argv() -> None:
    runner = SubprocessCommandRunner()
    started = time.monotonic()
    with pytest.raises(ExternalCommandError) as failure:
        runner.run(
            [sys.executable, "-c", "import time; time.sleep(5)", "easy_x-reboot.timer"],
            timeout=0.3,
        )
    assert time.monotonic() - started < 5.0
    message = str(failure.value)
    assert "timed out after 0.3 seconds" in message
    assert "easy_x-reboot.timer" in message
    with pytest.raises(ValidationError):
        runner.run([])


def test_command_runner_redacts_secrets_and_hides_argv() -> None:
    secret = SecretStr("s3cr3t-token-value")
    runner = SubprocessCommandRunner(redacted_secrets=[secret])
    result = runner.run([sys.executable, "-c", "print('token=s3cr3t-token-value')"])
    assert "s3cr3t-token-value" not in result.stdout
    assert "***" in result.stdout
    with pytest.raises(ExternalCommandError) as failure:
        runner.run(["/nonexistent-easy-x-binary", "s3cr3t-token-value"])
    assert "s3cr3t-token-value" not in str(failure.value)
    with pytest.raises(ExternalCommandError) as timeout_failure:
        runner.run(
            [sys.executable, "-c", "import time; time.sleep(5)", "s3cr3t-token-value"],
            timeout=0.3,
        )
    assert "s3cr3t-token-value" not in str(timeout_failure.value)
