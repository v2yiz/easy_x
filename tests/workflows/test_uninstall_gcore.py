"""Uninstall tests for mode 4 plus the no-``nft`` regression for modes 1/2/3."""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path

from easy_x.adapters.nftables import NftablesOriginSetAdapter
from easy_x.domain.constants import GCORE_ORIGIN_NFT_TABLE
from easy_x.domain.errors import ExternalCommandError
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import ProtocolId
from easy_x.ports.system import CommandResult
from easy_x.workflows import uninstall
from tests.workflows.support import _GCORE_TOKEN, _Host, _install, _Runner


class _NoNftRunner:
    """CommandRunner double whose ``nft`` binary is missing from the host."""

    def __init__(self, base: _Runner) -> None:
        self._base = base
        self.nft_calls = 0

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = ("EASY_X_",),
    ) -> CommandResult:
        if argv and argv[0] == "nft":
            self.nft_calls += 1
            raise ExternalCommandError("nft could not be executed: No such file or directory")
        return self._base.run(
            argv,
            timeout=timeout,
            env=env,
            input_data=input_data,
            clear_env_prefixes=clear_env_prefixes,
        )


def test_uninstall_gcore_cleans_cloud_and_local(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)

    report = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert report.cloud_errors == ()
    for label in (
        "gcore:cdn_resource:4242",
        "gcore:edge_cert:9001",
        "gcore:origin_group:101",
        "cloudflare:dns:origin.example.com",
        "cloudflare:dns:node.example.com",
        "cloudflare:dns:_acme-challenge.node.example.com",
    ):
        assert label in report.cloud_deleted
    assert host.gcore.deleted
    assert host.origin_ip_set.removed == [GCORE_ORIGIN_NFT_TABLE]
    assert not host.paths.globalping_token_file.exists()
    assert not host.paths.gcore_cdn_ips_file.exists()
    assert not host.paths.gcore_origin_ips_file.exists()
    assert not host.paths.gcore_origin_nft_file.exists()
    assert not host.paths.state_file.exists()
    assert not (host.paths.etc_dir / "cloudflare.token").exists()
    for unit in (
        "easy_x-gcore-origin-apply.service",
        "easy_x-gcore-ip-refresh.timer",
        "easy_x-gcore-origin-refresh.timer",
    ):
        assert not (host.paths.systemd_dir / unit).exists()


def test_uninstall_gcore_survives_a_second_run_with_cloud_404(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.cloudflare.failures.add("delete_owned")
    first = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )
    assert first.cloud_errors
    assert host.paths.state_file.exists()

    host.cloudflare.failures.clear()
    second = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert second.cloud_errors == ()
    # 资源已在第一次删掉：第二次拿到 404，按已删处理。
    assert "gcore:cdn_resource:4242" in second.cloud_deleted
    assert not host.paths.state_file.exists()


def test_uninstall_gcore_without_a_token_keeps_state_for_retry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)

    report = uninstall.run_uninstall(host.container)

    assert any("EASY_X_GCORE_API_TOKEN" in error for error in report.cloud_errors)
    assert any("4242" in error for error in report.cloud_errors)
    assert host.gcore.deleted == []
    assert host.paths.state_file.exists()
    # 本地回滚仍必须执行：Globalping Token 已经删掉。
    assert not host.paths.globalping_token_file.exists()


def test_uninstall_mode_one_never_calls_nft(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)

    report = uninstall.run_uninstall(host.container)

    assert report.local_rollback.non_critical_errors == ()
    assert host.origin_ip_set.removed == []
    assert not host.paths.state_file.exists()


def test_uninstall_gcore_cleans_a_real_snapshot_without_the_nft_binary(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    # 真实部署会把规则快照落盘；这里补上，才能盖住“快照已在磁盘 + nft 二进制缺失”分支。
    host.paths.gcore_origin_nft_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.gcore_origin_nft_file.write_text(
        f"add table inet {GCORE_ORIGIN_NFT_TABLE}\n", encoding="utf-8"
    )
    no_nft = _NoNftRunner(host.runner)
    host.container = replace(
        host.container,
        runner=no_nft,
        origin_ip_set=NftablesOriginSetAdapter(
            no_nft,
            host.store,
            snapshot_file=host.paths.gcore_origin_nft_file,
        ),
    )

    report = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert report.local_rollback.non_critical_errors == ()
    assert no_nft.nft_calls == 1
    assert not host.paths.gcore_origin_nft_file.exists()
    assert not host.paths.state_file.exists()


def test_uninstall_gcore_treats_a_missing_nft_binary_as_cleaned(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    no_nft = _NoNftRunner(host.runner)
    host.container = replace(
        host.container,
        runner=no_nft,
        origin_ip_set=NftablesOriginSetAdapter(
            no_nft,
            host.store,
            snapshot_file=host.paths.gcore_origin_nft_file,
        ),
    )

    report = uninstall.run_uninstall(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert report.local_rollback.non_critical_errors == ()
    assert no_nft.nft_calls == 1
    assert not host.paths.state_file.exists()
    assert not host.paths.globalping_token_file.exists()
