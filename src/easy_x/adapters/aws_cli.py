"""Official AWS CLI v2 install: pinned key, signature check and the vendored installer."""

import hashlib
import re
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path

from easy_x.adapters.aws_cli_key import AWS_CLI_PGP_KEY, AWS_CLI_PGP_KEY_SHA256
from easy_x.domain.constants import (
    AWS_CLI_INSTALL_SCRIPT_SIG_URL,
    AWS_CLI_INSTALL_SCRIPT_URL,
    AWS_CLI_MIN_VERSION,
    AWS_CLI_PGP_FINGERPRINT,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError
from easy_x.ports.system import CommandResult, CommandRunner

_AWS_CLI_VERSION_RE = re.compile(r"aws-cli/(\d+)\.(\d+)\.(\d+)")
_SUPPORTED_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64"})
_DEPENDENCY_PACKAGES = ("ca-certificates", "curl", "gnupg", "unzip")
_GPG_PRIVATE_RECORDS = frozenset({"sec", "crt", "grp"})
_GPG_SUBKEY_RECORDS = frozenset({"sub", "ssb", "uid", "uat"})
# 任一状态出现都说明签名不可信，此时绝不能再执行安装脚本。
_GPG_REJECTED_STATUSES = frozenset(
    {"BADSIG", "ERRSIG", "REVKEYSIG", "NO_PUBKEY", "NODATA", "EXPSIG"}
)
_GPG_VALID_STATUSES = frozenset({"GOODSIG", "EXPKEYSIG"})
_APT_LOCK = ("-o", "DPkg::Lock::Timeout=300")
_APT_CONFFILE = ("-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")
_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
_MINIMUM_TEXT = ".".join(str(part) for part in AWS_CLI_MIN_VERSION)
_FINGERPRINT = AWS_CLI_PGP_FINGERPRINT.replace(" ", "").upper()
_DETAIL_LIMIT = 300


def _run(
    runner: CommandRunner,
    argv: list[str],
    *,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
    input_data: bytes | None = None,
) -> CommandResult:
    """Run one external command, reporting a missing binary or timeout as a cloud failure."""
    try:
        return runner.run(argv, timeout=timeout, env=env, input_data=input_data)
    except ExternalCommandError as exc:
        raise CloudApiError(f"{argv[0]} 执行失败：{exc}") from None


def _tail(result: CommandResult) -> str:
    """Trailing non-empty output lines of one failed command, bounded for a single line."""
    lines = [line.strip() for line in f"{result.stderr}\n{result.stdout}".splitlines()]
    return " | ".join(line for line in lines if line)[-_DETAIL_LIMIT:]


def verify_aws_cli_version(runner: CommandRunner) -> str:
    """The installed ``aws-cli/2.x.y`` release, or ``CloudApiError`` below the minimum."""
    try:
        result = runner.run(["aws", "--version"])
    except ExternalCommandError as exc:
        raise CloudApiError(
            f"未检测到可用的 AWS CLI v2（需要 >= {_MINIMUM_TEXT}）：{exc}"
        ) from None
    output = f"{result.stdout} {result.stderr}".strip()
    if result.returncode != 0:
        raise CloudApiError(
            f"aws --version 执行失败（退出码 {result.returncode}）：{_tail(result)}"
        )
    match = _AWS_CLI_VERSION_RE.search(output)
    if match is None:
        raise CloudApiError(
            f"无法识别 AWS CLI 版本（需要 v2 >= {_MINIMUM_TEXT}）：{_tail(result)}"
        )
    parsed = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if parsed < AWS_CLI_MIN_VERSION:
        raise CloudApiError(
            f"模式 3 Flat-Rate Free 套餐需要 AWS CLI v2 >= {_MINIMUM_TEXT}，"
            f"当前为 {match.group(0)}"
        )
    return match.group(0)


def ensure_aws_cli(
    runner: CommandRunner,
    *,
    follow_latest: bool,
    work_root: Path,
    on_step: Callable[[str], None] | None,
) -> str:
    """Make ``aws`` an AWS CLI v2 at or above the minimum, installing the official release.

    已达标且不跟随最新时只读 ``aws --version`` 立即返回；其余情况一律走完整流水线：
    架构门禁 → 依赖自足 → 临时目录 → 下载脚本与签名 → 内嵌公钥验签 → 执行官方脚本 → 复核。
    ``follow_latest`` 只影响失败处理：升级前已达标时，步骤 2–8 的失败先实测复核，
    仍满足下限就作为软失败继续；复核（步骤 9）失败永不软失败。
    """
    notify = (lambda _message: None) if on_step is None else on_step
    try:
        prior_version = verify_aws_cli_version(runner)
        prior_reason = ""
    except CloudApiError as exc:
        prior_version = None
        prior_reason = str(exc)
    if prior_version is not None and not follow_latest:
        return prior_version
    if prior_version is None:
        notify(f"{prior_reason}；开始自动安装官方版本")
    else:
        notify(f"开始：跟随最新 AWS CLI v2（当前 {prior_version}）")
    try:
        machine = _run(runner, ["uname", "-m"]).stdout.strip()
        if machine not in _SUPPORTED_ARCHES:
            raise CloudApiError(f"不支持的 CPU 架构，无法自动安装 AWS CLI v2：{machine}")
        query = _run(
            runner, ["dpkg-query", "-W", "-f=${Package}\t${Status}\n", *_DEPENDENCY_PACKAGES]
        )
        if query.returncode not in (0, 1):
            raise CloudApiError(f"dpkg-query 查询依赖状态失败：{_tail(query)}")
        installed: set[str] = set()
        for line in query.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) == 2 and fields[1] == "install ok installed":
                installed.add(fields[0])
        missing = [package for package in _DEPENDENCY_PACKAGES if package not in installed]
        if missing:
            notify(f"开始：安装 AWS CLI 依赖（{'、'.join(missing)}）")
            updated = _run(
                runner, ["apt-get", *_APT_LOCK, "update"], timeout=600.0, env=_APT_ENV
            )
            if updated.returncode != 0:
                raise CloudApiError(f"apt-get update 失败：{_tail(updated)}")
            installed_packages = _run(
                runner,
                [
                    "apt-get",
                    *_APT_LOCK,
                    *_APT_CONFFILE,
                    "install",
                    "-y",
                    "--no-install-recommends",
                    *missing,
                ],
                timeout=900.0,
                env=_APT_ENV,
            )
            if installed_packages.returncode != 0:
                raise CloudApiError(
                    f"安装缺失依赖包失败（{'、'.join(missing)}）：{_tail(installed_packages)}；"
                    "可先执行 sudo dpkg --configure -a 修复未配置完的包后重试"
                )
            notify("已完成：安装 AWS CLI 依赖")
        work_dir = _run(runner, ["mkdir", "-p", str(work_root)])
        if work_dir.returncode != 0:
            raise CloudApiError(f"创建 AWS CLI 工作目录失败：{_tail(work_dir)}")
        # 历史残留清扫是尽力而为：清不掉最多占点磁盘，不影响本次安装。
        with suppress(ExternalCommandError):
            runner.run(
                [
                    "find",
                    str(work_root),
                    "-maxdepth",
                    "1",
                    "-name",
                    "aws-cli.*",
                    "-type",
                    "d",
                    "-exec",
                    "rm",
                    "-rf",
                    "{}",
                    "+",
                ]
            )
        created = _run(runner, ["mktemp", "-d", f"{work_root}/aws-cli.XXXXXX"]).stdout.strip()
        if (
            not created
            or "\x00" in created
            or not created.startswith(f"{work_root}/aws-cli.")
            or not Path(created).is_dir()
        ):
            # 防变量异常导致后面的 rm -rf 删错目录。
            raise CloudApiError(f"AWS CLI 临时目录不可用（mktemp 返回 {created!r}）")
        try:
            script = Path(created) / "install.sh"
            signature = Path(f"{script}.sig")
            gpg_home = f"{created}/gnupg"
            key_dir = _run(runner, ["mkdir", "-p", "-m", "700", gpg_home])
            if key_dir.returncode != 0:
                raise CloudApiError(f"创建 AWS CLI 密钥目录失败：{_tail(key_dir)}")
            for url, target, max_time, timeout in (
                (AWS_CLI_INSTALL_SCRIPT_URL, script, "120", 150.0),
                (AWS_CLI_INSTALL_SCRIPT_SIG_URL, signature, "30", 60.0),
            ):
                downloaded = _run(
                    runner,
                    [
                        "curl",
                        "--proto",
                        "=https",
                        "--tlsv1.2",
                        "-fsSL",
                        "--retry",
                        "3",
                        "--retry-delay",
                        "2",
                        "--connect-timeout",
                        "30",
                        "--max-time",
                        max_time,
                        "-o",
                        str(target),
                        url,
                    ],
                    timeout=timeout,
                )
                if downloaded.returncode != 0:
                    raise CloudApiError(f"下载 {url} 失败：{_tail(downloaded)}")
            key_bytes = AWS_CLI_PGP_KEY.encode("utf-8")
            if hashlib.sha256(key_bytes).hexdigest() != AWS_CLI_PGP_KEY_SHA256:
                raise CloudApiError("内置 AWS CLI 公钥与固定摘要不一致，拒绝安装")
            shown = _run(
                runner,
                [
                    "gpg",
                    "--batch",
                    "--no-autostart",
                    "--homedir",
                    gpg_home,
                    "--show-keys",
                    "--with-colons",
                    "-",
                ],
                input_data=key_bytes,
            )
            if shown.returncode != 0:
                raise CloudApiError(f"gpg --show-keys 校验内置公钥失败：{_tail(shown)}")
            fingerprints: set[str] = set()
            in_public_block = False
            for line in shown.stdout.splitlines():
                fields = line.split(":")
                record = fields[0]
                if record in _GPG_PRIVATE_RECORDS:
                    fingerprints = set()
                    break
                if record == "pub":
                    in_public_block = True
                    continue
                if record in _GPG_SUBKEY_RECORDS:
                    in_public_block = False
                    continue
                if record == "fpr" and in_public_block and len(fields) > 9 and fields[9]:
                    fingerprints.add(fields[9])
                    in_public_block = False
            if fingerprints != {_FINGERPRINT}:
                raise CloudApiError("内置 AWS CLI 公钥指纹与固定值不一致，拒绝安装")
            _run(
                runner,
                ["gpg", "--batch", "--no-autostart", "--homedir", gpg_home, "--import", "-"],
                input_data=key_bytes,
            )
            verified = _run(
                runner,
                [
                    "gpg",
                    "--batch",
                    "--no-autostart",
                    "--homedir",
                    gpg_home,
                    "--status-fd",
                    "1",
                    "--verify",
                    str(signature),
                    str(script),
                ],
            )
            status_fields = [
                line.removeprefix("[GNUPG:] ").split()
                for line in verified.stdout.splitlines()
                if line.startswith("[GNUPG:] ")
            ]
            statuses = {fields[0] for fields in status_fields if fields}
            rejected = statuses & _GPG_REJECTED_STATUSES
            if rejected:
                raise CloudApiError(f"install.sh 签名校验被拒绝（{', '.join(sorted(rejected))}）")
            if not statuses & _GPG_VALID_STATUSES:
                raise CloudApiError("install.sh 缺少 AWS CLI 公钥的有效签名")
            valid = [fields for fields in status_fields if fields[:1] == ["VALIDSIG"]]
            # VALIDSIG 字段 1 是签名密钥、末尾字段是主钥：同主钥的签名子钥也放行。
            if not any(_FINGERPRINT in fields[1:2] + fields[10:] for fields in valid):
                raise CloudApiError("install.sh 的签名指纹与内置 AWS CLI 公钥不一致")
            if verified.returncode != 0 and "EXPKEYSIG" not in statuses:
                raise CloudApiError(
                    f"gpg --verify 失败（退出码 {verified.returncode}）：{_tail(verified)}"
                )
            if "EXPKEYSIG" in statuses:
                notify("提示：内置 AWS CLI 公钥已过期，建议升级 easy_x 以更新内置公钥")
            notify("开始：执行官方 AWS CLI 安装脚本")
            executed = _run(
                runner,
                ["bash", str(script), "--system"],
                timeout=900.0,
                env={"TMPDIR": created, "AWS_CLI_INSTALL_SKIP_SIGNATURE_VERIFICATION": "false"},
            )
            if executed.returncode != 0:
                raise CloudApiError(
                    f"官方 AWS CLI 安装脚本失败（退出码 {executed.returncode}）：{_tail(executed)}"
                )
        finally:
            with suppress(ExternalCommandError):
                runner.run(["rm", "-rf", created])
    except CloudApiError as exc:
        if prior_version is None:
            raise
        try:
            current = verify_aws_cli_version(runner)
        except CloudApiError as recheck:
            raise CloudApiError(
                f"AWS CLI 跟随最新失败（{exc}），复核也失败（{recheck}）"
            ) from None
        notify(f"已跳过：AWS CLI 跟随最新失败（{exc}），当前 {current} 仍满足下限")
        return current
    try:
        version = verify_aws_cli_version(runner)
    except CloudApiError as exc:
        # 复核不通过说明二进制已不可用：先摘掉 apt 的旧包遮蔽，再判一次，仍失败就报错。
        removed = _run(
            runner,
            ["apt-get", *_APT_LOCK, "remove", "-y", "awscli"],
            timeout=600.0,
            env=_APT_ENV,
        )
        if removed.returncode != 0:
            raise CloudApiError(
                f"AWS CLI v2 安装后复核失败（{exc}），apt-get remove awscli 也失败"
                f"（{_tail(removed)}）；请检查 PATH 中 /usr/local/bin 是否优先于 "
                "/usr/bin 与 dpkg 状态"
            ) from None
        try:
            version = verify_aws_cli_version(runner)
        except CloudApiError:
            raise CloudApiError(
                f"AWS CLI v2 安装后复核仍低于 {_MINIMUM_TEXT}（{exc}）；"
                "请检查 PATH 中 /usr/local/bin 是否优先于 /usr/bin"
            ) from None
    notify(f"已完成：AWS CLI v2 就绪（{version}）")
    return version
