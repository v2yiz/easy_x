"""AWS CLI v2 auto-install: pipeline order, signature trust, soft failure and cleanup."""

import hashlib
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from easy_x.adapters.aws_cli import ensure_aws_cli
from easy_x.adapters.aws_cli_key import AWS_CLI_PGP_KEY, AWS_CLI_PGP_KEY_SHA256
from easy_x.domain.constants import (
    AWS_CLI_INSTALL_SCRIPT_SIG_URL,
    AWS_CLI_INSTALL_SCRIPT_URL,
    AWS_CLI_PGP_FINGERPRINT,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError
from easy_x.ports.system import CommandResult

_FINGERPRINT = AWS_CLI_PGP_FINGERPRINT.replace(" ", "").upper()
_STALE_FINGERPRINT = "0123456789ABCDEF" * 2 + "01234567"
_SUBKEY_FINGERPRINT = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
_READY = "aws-cli/2.40.1 Python/3.12 Linux"
_MINIMUM = "aws-cli/2.36.12 Python/3.12 Linux"
_DEPENDENCIES = ("ca-certificates", "curl", "gnupg", "unzip")


def _installed() -> dict[str, str]:
    return {package: "install ok installed" for package in _DEPENDENCIES}


def _show_keys(fingerprint: str = _FINGERPRINT, *, private: bool = False) -> str:
    lines = ["tru::1:1704067200:0:3:1:5"]
    if private:
        lines.append("sec:u:4096:1:A6310ACC4672475C:1704067200:::::::23::0:")
    lines.extend(
        [
            "pub:u:4096:1:A6310ACC4672475C:1704067200:::u:::scESC:::+:::23::0:",
            f"fpr:::::::::{fingerprint}:",
            "uid:u::::1704067200::HASH::AWS CLI Team <aws-cli@amazon.com>::::::::::0:",
            "sub:u:4096:1:89ABCDEF01234567:1704067200::::::e:::+:::23:",
            f"fpr:::::::::{_SUBKEY_FINGERPRINT}:",
        ]
    )
    return "\n".join(lines) + "\n"


def _verify_status(
    record: str = "GOODSIG", fingerprint: str = _FINGERPRINT, primary: str | None = None
) -> str:
    subject = _FINGERPRINT if primary is None else primary
    return (
        "[GNUPG:] NEWSIG\n"
        f"[GNUPG:] {record} 0ACC4672475C AWS CLI Team <aws-cli@amazon.com>\n"
        f"[GNUPG:] VALIDSIG {fingerprint} 2024-01-01 1704067200 0 4 0 1 10 00 {subject}\n"
    )


@dataclass(frozen=True)
class _Call:
    """One recorded command: argv, environment and stdin payload."""

    argv: tuple[str, ...]
    env: Mapping[str, str] | None
    input_data: bytes | None


class _FakeHost:
    """Scripted host: answers every external command and applies its file side effects."""

    def __init__(self, work_root: Path, *, versions: Sequence[str | None]) -> None:
        self.work_root = work_root
        self.versions = list(versions)
        self.arch = "x86_64"
        self.dependencies = _installed()
        self.show_keys = _show_keys()
        self.verify_stdout = _verify_status()
        self.verify_returncode = 0
        self.install_returncode = 0
        self.install_stderr = ""
        self.remove_returncode = 0
        self.remove_stderr = ""
        self.mktemp_path: str | None = None
        self.download_failures: set[str] = set()
        self.raise_for: set[str] = set()
        self.gnupg_mkdir_failure = False
        self.gnupg_mkdir_returncode = 0
        self.work_dir_mkdir_returncode = 0
        self.show_keys_returncode = 0
        self.remove_failure = False
        self.created = ""
        self.calls: list[_Call] = []

    def command_names(self) -> list[str]:
        return [call.argv[0] for call in self.calls]

    def argv_of(self, name: str) -> list[tuple[str, ...]]:
        return [call.argv for call in self.calls if call.argv[0] == name]

    def _next_version(self) -> CommandResult:
        version = self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]
        if version is None:
            raise ExternalCommandError("aws could not be executed: No such file or directory")
        return CommandResult(0, f"{version} Python/3.12 Linux", "")

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = ("EASY_X_",),
    ) -> CommandResult:
        command = tuple(str(argument) for argument in argv)
        self.calls.append(_Call(command, env, input_data))
        head = command[0]
        if head in self.raise_for:
            raise ExternalCommandError(f"{head} could not be executed: Permission denied")
        if head == "mkdir" and self.gnupg_mkdir_failure and "-m" in command:
            raise ExternalCommandError("mkdir could not be executed: Permission denied")
        if head == "aws":
            return self._next_version()
        if head == "uname":
            return CommandResult(0, f"{self.arch}\n", "")
        if head == "dpkg-query":
            lines = [f"{package}\t{status}" for package, status in self.dependencies.items()]
            incomplete = any(
                status != "install ok installed" for status in self.dependencies.values()
            )
            return CommandResult(1 if incomplete else 0, "\n".join(lines) + "\n", "")
        if head == "apt-get":
            if "remove" in command:
                return CommandResult(self.remove_returncode, "", self.remove_stderr)
            return CommandResult(0, "", "")
        if head == "mkdir":
            if "-m" not in command and self.work_dir_mkdir_returncode != 0:
                return CommandResult(self.work_dir_mkdir_returncode, "", "mkdir: cannot create")
            if "-m" in command and self.gnupg_mkdir_returncode != 0:
                return CommandResult(self.gnupg_mkdir_returncode, "", "mkdir: cannot create")
            return CommandResult(0, "", "")
        if head == "find":
            for leftover in self.work_root.glob("aws-cli.*"):
                shutil.rmtree(leftover, ignore_errors=True)
            return CommandResult(0, "", "")
        if head == "mktemp":
            self.created = (
                tempfile.mkdtemp(prefix="aws-cli.", dir=self.work_root)
                if self.mktemp_path is None
                else self.mktemp_path
            )
            return CommandResult(0, f"{self.created}\n", "")
        if head == "curl":
            target = Path(command[command.index("-o") + 1])
            if command[-1] in self.download_failures:
                return CommandResult(22, "", "curl: (22) 404 Not Found")
            target.write_text("stub", encoding="utf-8")
            return CommandResult(0, "", "")
        if head == "gpg":
            if "--show-keys" in command and self.show_keys_returncode != 0:
                return CommandResult(self.show_keys_returncode, self.show_keys, "gpg: no data")
            if "--show-keys" in command:
                return CommandResult(0, self.show_keys, "")
            if "--import" in command:
                return CommandResult(0, "", "")
            return CommandResult(self.verify_returncode, self.verify_stdout, "")
        if head == "bash":
            return CommandResult(self.install_returncode, "", self.install_stderr)
        if head == "rm":
            if self.remove_failure:
                raise ExternalCommandError("rm could not be executed: Permission denied")
            shutil.rmtree(Path(command[-1]), ignore_errors=True)
            return CommandResult(0, "", "")
        raise AssertionError(f"unexpected command: {command}")


def test_ensure_aws_cli_returns_the_installed_version_without_following_latest(
    tmp_path: Path,
) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM])
    steps: list[str] = []

    version = ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=steps.append)

    assert version == "aws-cli/2.36.12"
    assert host.command_names() == ["aws"]
    assert steps == []


def test_ensure_aws_cli_follow_latest_walks_the_whole_pipeline(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM])

    version = ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    assert version == "aws-cli/2.36.12"
    names = host.command_names()
    assert names.count("curl") == 2
    assert names.count("gpg") == 3
    assert {"dpkg-query", "mktemp", "bash", "find"} <= set(names)
    [download] = [
        call.argv for call in host.calls if call.argv[0] == "curl" and call.argv[-1].endswith(
            "install.sh"
        )
    ]
    assert download[download.index("--max-time") + 1] == "120"
    [script_call] = host.argv_of("bash")
    assert script_call[1:] == (f"{host.created}/install.sh", "--system")
    bash_env = next(call.env for call in host.calls if call.argv[0] == "bash")
    assert bash_env is not None
    assert bash_env["TMPDIR"] == host.created
    assert bash_env["AWS_CLI_INSTALL_SKIP_SIGNATURE_VERIFICATION"] == "false"
    assert names.index("bash") < names.index("rm") < len(names) - 1
    assert names[-1] == "aws"
    assert list(tmp_path.glob("aws-cli.*")) == []


@pytest.mark.parametrize(
    "current",
    [None, "aws-cli/1.29.10 Python/3.11 Linux", "aws-cli/2.36.11 Python/3.12 Linux"],
)
def test_ensure_aws_cli_installs_when_the_installed_cli_is_missing_or_too_old(
    tmp_path: Path, current: str | None
) -> None:
    host = _FakeHost(tmp_path, versions=[current, _READY])
    steps: list[str] = []

    version = ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=steps.append)

    assert version == "aws-cli/2.40.1"
    assert host.argv_of("bash")
    assert host.command_names().count("aws") == 2
    # 未达标提示带回步骤 1 已知的信息（旧版本号或缺失原因），且保持单行。
    assert steps[0].endswith("；开始自动安装官方版本")
    assert "\n" not in steps[0]
    if current is None:
        assert steps[0].startswith("未检测到可用的 AWS CLI v2")
        assert "could not be executed" in steps[0]
    else:
        assert f"当前为 {current.split()[0]}" in steps[0]


@pytest.mark.parametrize(
    ("statuses", "missing"),
    [
        (
            {**_installed(), "unzip": "deinstall ok config-files"},
            ["unzip"],
        ),
        (
            {**_installed(), "unzip": "install ok half-configured"},
            ["unzip"],
        ),
        (
            {package: status for package, status in _installed().items() if package != "unzip"},
            ["unzip"],
        ),
        (_installed(), []),
    ],
)
def test_ensure_aws_cli_treats_only_fully_installed_packages_as_present(
    tmp_path: Path, statuses: dict[str, str], missing: list[str]
) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM])
    host.dependencies = statuses

    ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    apt = host.argv_of("apt-get")
    assert [argv for argv in apt if "update" in argv] == (
        [] if not missing else [("apt-get", "-o", "DPkg::Lock::Timeout=300", "update")]
    )
    installs = [argv for argv in apt if "install" in argv]
    if not missing:
        assert installs == []
        return
    assert len(installs) == 1
    assert installs[0][-len(missing) :] == tuple(missing)


def test_ensure_aws_cli_installs_the_missing_dependencies_before_downloading(
    tmp_path: Path,
) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM])
    host.dependencies = {"ca-certificates": "install ok installed"}

    ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    names = host.command_names()
    assert names.index("apt-get") < names.index("curl")
    install = next(argv for argv in host.argv_of("apt-get") if "install" in argv)
    assert install[-4:] == ("--no-install-recommends", "curl", "gnupg", "unzip")
    assert "curl" in install


@pytest.mark.parametrize(
    "status_output",
    [
        pytest.param(_verify_status("BADSIG"), id="badsig"),
        pytest.param(_verify_status("ERRSIG"), id="errsig"),
        pytest.param(_verify_status("REVKEYSIG"), id="revkeysig"),
        pytest.param(_verify_status("NO_PUBKEY"), id="no-pubkey"),
        pytest.param(_verify_status("NODATA"), id="nodata"),
        pytest.param(_verify_status("EXPSIG"), id="expsig"),
        pytest.param(_verify_status("NEWSIG"), id="no-valid-signature"),
        pytest.param(
            _verify_status("GOODSIG", _STALE_FINGERPRINT, primary=_STALE_FINGERPRINT),
            id="validsig-fingerprint",
        ),
    ],
)
def test_ensure_aws_cli_refuses_untrusted_installer_signatures(
    tmp_path: Path, status_output: str
) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.verify_stdout = status_output

    with pytest.raises(CloudApiError):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("bash") == []


@pytest.mark.parametrize(
    "shown_keys",
    [
        pytest.param(_show_keys(_STALE_FINGERPRINT), id="public-key-fingerprint"),
        pytest.param(_show_keys(private=True), id="private-key-block"),
    ],
)
def test_ensure_aws_cli_refuses_an_unexpected_embedded_key(
    tmp_path: Path, shown_keys: str
) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.show_keys = shown_keys

    with pytest.raises(CloudApiError):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("bash") == []


def test_ensure_aws_cli_refuses_an_embedded_key_with_a_stale_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    monkeypatch.setattr("easy_x.adapters.aws_cli.AWS_CLI_PGP_KEY_SHA256", "0" * 64)

    with pytest.raises(CloudApiError, match="公钥与固定摘要不一致"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("bash") == []


def test_ensure_aws_cli_accepts_a_signing_subkey_of_the_pinned_key(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None, _READY])
    # VALIDSIG 第 1 字段是签名子钥、末尾字段是内嵌主钥：同一主钥下的子钥必须放行。
    host.verify_stdout = _verify_status(fingerprint=_SUBKEY_FINGERPRINT, primary=_FINGERPRINT)

    version = ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert version == "aws-cli/2.40.1"
    assert host.argv_of("bash")


def test_ensure_aws_cli_accepts_an_expired_signature_of_the_pinned_key(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None, _READY])
    host.verify_stdout = _verify_status("EXPKEYSIG")
    host.verify_returncode = 1
    steps: list[str] = []

    version = ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=steps.append)

    assert version == "aws-cli/2.40.1"
    assert host.argv_of("bash")
    assert any("公钥已过期" in step for step in steps)


def test_ensure_aws_cli_refuses_an_unsupported_cpu_before_any_download(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.arch = "s390x"

    with pytest.raises(CloudApiError, match="不支持的 CPU 架构"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.command_names() == ["aws", "uname"]


def test_ensure_aws_cli_falls_back_after_removing_a_masking_apt_package(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[_READY, "aws-cli/1.29.10 Python/3.11 Linux", _READY])

    version = ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    assert version == "aws-cli/2.40.1"
    removes = [argv for argv in host.argv_of("apt-get") if "remove" in argv]
    assert removes == [("apt-get", "-o", "DPkg::Lock::Timeout=300", "remove", "-y", "awscli")]
    [remove_call] = [
        call for call in host.calls if call.argv[0] == "apt-get" and "remove" in call.argv
    ]
    assert remove_call.env is not None
    assert remove_call.env["DEBIAN_FRONTEND"] == "noninteractive"


def test_ensure_aws_cli_reports_a_recheck_failure_with_a_path_hint(tmp_path: Path) -> None:
    host = _FakeHost(
        tmp_path, versions=[_READY, "aws-cli/1.29.10 Python/3.11 Linux", "aws-cli/1.29.10"]
    )

    with pytest.raises(CloudApiError, match="PATH 中 /usr/local/bin"):
        ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    assert len([argv for argv in host.argv_of("apt-get") if "remove" in argv]) == 1


def test_ensure_aws_cli_reports_apt_failures_instead_of_a_path_hint(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[_READY, "aws-cli/1.29.10 Python/3.11 Linux"])
    host.remove_returncode = 1
    host.remove_stderr = "REMOVEMARK dpkg was interrupted, run dpkg --configure -a"

    with pytest.raises(CloudApiError) as excinfo:
        ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    # 卸载失败时不能只报 PATH：要带出 apt 的真实错误与 dpkg 状态提示。
    message = str(excinfo.value)
    assert "REMOVEMARK" in message
    assert "PATH 中 /usr/local/bin" in message
    assert "dpkg" in message


def test_ensure_aws_cli_soft_fails_only_after_rechecking_a_working_cli(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM])
    host.install_returncode = 1
    steps: list[str] = []

    version = ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=steps.append)

    assert version == "aws-cli/2.36.12"
    skipped = next(step for step in steps if step.startswith("已跳过："))
    assert f"当前 {version} 仍满足下限" in skipped


def test_ensure_aws_cli_hard_fails_with_both_reasons_when_the_recheck_also_fails(
    tmp_path: Path,
) -> None:
    host = _FakeHost(tmp_path, versions=[_MINIMUM, None])
    host.install_returncode = 1
    host.install_stderr = "SCRIPTMARK installer exploded"

    with pytest.raises(CloudApiError) as excinfo:
        ensure_aws_cli(host, follow_latest=True, work_root=tmp_path, on_step=None)

    # 原始安装失败与二次复核失败都必须留在文案里，否则排查时只剩“复核失败”。
    message = str(excinfo.value)
    assert "SCRIPTMARK" in message
    assert "复核也失败" in message
    assert "未检测到可用的 AWS CLI v2" in message


def test_ensure_aws_cli_removes_the_temporary_directory_when_preparing_it_fails(
    tmp_path: Path,
) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.gnupg_mkdir_failure = True

    with pytest.raises(CloudApiError, match="mkdir 执行失败"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.created
    assert host.argv_of("curl") == []
    assert list(tmp_path.glob("aws-cli.*")) == []


def test_ensure_aws_cli_fails_when_the_work_directory_cannot_be_created(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.work_dir_mkdir_returncode = 1

    with pytest.raises(CloudApiError, match="创建 AWS CLI 工作目录失败"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    # 还没创建临时目录，不该有任何后续写入或下载动作。
    assert {"mktemp", "curl", "gpg"}.isdisjoint(host.command_names())


def test_ensure_aws_cli_fails_when_the_key_directory_cannot_be_created(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.gnupg_mkdir_returncode = 1

    with pytest.raises(CloudApiError, match="创建 AWS CLI 密钥目录失败"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("curl") == []
    assert list(tmp_path.glob("aws-cli.*")) == []


def test_ensure_aws_cli_fails_when_the_embedded_key_cannot_be_shown(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.show_keys_returncode = 2

    with pytest.raises(CloudApiError, match="gpg --show-keys 校验内置公钥失败"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("bash") == []
    assert not [
        call for call in host.calls if call.argv[0] == "gpg" and "--show-keys" not in call.argv
    ]
    assert list(tmp_path.glob("aws-cli.*")) == []


def test_ensure_aws_cli_wraps_external_command_failures(tmp_path: Path) -> None:
    for command in ("curl", "gpg", "bash"):
        host = _FakeHost(tmp_path, versions=[None])
        host.raise_for = {command}
        with pytest.raises(CloudApiError, match=f"{command} 执行失败"):
            ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)
        assert list(tmp_path.glob("aws-cli.*")) == []


def test_ensure_aws_cli_keeps_the_result_when_cleanup_fails(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None, _READY])
    host.remove_failure = True

    version = ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert version == "aws-cli/2.40.1"


@pytest.mark.parametrize("created", ["", "/tmp/not-ours"])
def test_ensure_aws_cli_refuses_an_unexpected_temporary_directory(
    tmp_path: Path, created: str
) -> None:
    host = _FakeHost(tmp_path, versions=[None])
    host.mktemp_path = created

    with pytest.raises(CloudApiError, match="临时目录不可用"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.argv_of("curl") == []


def test_ensure_aws_cli_sweeps_stale_temporary_directories(tmp_path: Path) -> None:
    leftover = tmp_path / "aws-cli.stale"
    leftover.mkdir()
    host = _FakeHost(tmp_path, versions=[None])
    host.download_failures = {AWS_CLI_INSTALL_SCRIPT_URL}

    with pytest.raises(CloudApiError, match="下载"):
        ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert not leftover.exists()
    assert list(tmp_path.glob("aws-cli.*")) == []


def test_ensure_aws_cli_removes_its_temporary_directory_after_success(tmp_path: Path) -> None:
    host = _FakeHost(tmp_path, versions=[None, _READY])

    ensure_aws_cli(host, follow_latest=False, work_root=tmp_path, on_step=None)

    assert host.created.startswith(f"{tmp_path}/aws-cli.")
    assert list(tmp_path.glob("aws-cli.*")) == []
    assert hashlib.sha256(AWS_CLI_PGP_KEY.encode("utf-8")).hexdigest() == AWS_CLI_PGP_KEY_SHA256
    assert AWS_CLI_PGP_KEY.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    assert AWS_CLI_PGP_KEY.endswith("-----END PGP PUBLIC KEY BLOCK-----")


def test_ensure_aws_cli_signature_urls_point_at_the_official_installer() -> None:
    assert AWS_CLI_INSTALL_SCRIPT_URL == "https://awscli.amazonaws.com/v2/install.sh"
    assert f"{AWS_CLI_INSTALL_SCRIPT_URL}.sig" == AWS_CLI_INSTALL_SCRIPT_SIG_URL
    assert len(_FINGERPRINT) == 40
