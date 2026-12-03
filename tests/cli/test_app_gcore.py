"""Mode 4 CLI contracts: interactive prompts, token pass-through and Gcore subcommands."""

import json
from io import StringIO
from pathlib import Path

import pytest

from easy_x.cli.app import main
from easy_x.domain.constants import CF_MANAGED_COMMENT, PORT_LOCAL_CDN_BACKEND
from easy_x.domain.models import SecretStr, State
from easy_x.ports.cloud import DnsRecord, GcoreCdnResource, GcoreOriginGroup
from tests.cli.support import (
    _CF_TOKEN,
    _GCORE_ACCOUNT_CNAME,
    _GCORE_TOKEN,
    _GLOBALPING_TOKEN,
    _OWNER_TOKEN,
    _FakeIO,
    _Host,
    _mode1_state,
    _mode2_state,
    _mode4_state,
    _seed_camouflage,
)

_GCORE_TOKEN_PROMPT = "Gcore API Token（输入不回显"

_GEOFEED = "\n".join(f"198.51.{100 + index}.0/24,HK,,," for index in range(8))
_CDN_NETS = ("198.51.0.0/16",)

# 模式 4：加速模式 → 部署模式 → 订阅部署 → 根域名 → 直连域名 → 订阅/节点域名
# → 两个节点名 → 订阅名 → Owner Token → VPS IPv4 → 定时重启 → 收尾菜单；
# CF/Gcore/Globalping 三个 Token 全部走不回显输入。
_MODE4_LINES = [
    "2",  # 加速模式 bbr
    "4",  # 部署模式 reality-gcore
    "1",  # 订阅部署：部署
    "example.com",
    "direct.example.com",
    "node.example.com",
    "",  # 直连节点名默认 reality
    "",  # CDN 节点名默认 cdn
    "",  # 订阅名称默认 EASY-X
    _OWNER_TOKEN,
    "203.0.113.10",
    "",  # 定时重启策略：默认每天凌晨 4 点
    "",  # 收尾菜单：稍后自己重启
]


def _install_mode4(
    host: _Host, *, env: dict[str, str] | None = None, secrets: list[str] | None = None
) -> tuple[int, str, str, _FakeIO]:
    io = _FakeIO(
        tty=True,
        env={} if env is None else env,
        lines=list(_MODE4_LINES),
        secrets=[_CF_TOKEN, _GCORE_TOKEN, _GLOBALPING_TOKEN] if secrets is None else secrets,
    )
    out, err = StringIO(), StringIO()
    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue(), io


def test_install_mode4_collects_tokens_skips_cdn_prefix_and_prints_cname(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")

    code, out, err, io = _install_mode4(host)

    assert code == 0, err or out
    rendered = "".join(io.written)
    assert "4. reality-gcore" in rendered
    # Gcore 自己分配 account CNAME：10 位优选前缀那一问必须整段跳过。
    assert "CDN 优选前缀" not in rendered
    assert "Gcore API Token（输入不回显）: " in rendered
    assert "Globalping API Token（输入不回显）: " in rendered
    payload = json.loads(out)
    assert payload["protocol"] == "reality-gcore"
    assert payload["domains"]["gcore_cdn_cname"] == _GCORE_ACCOUNT_CNAME
    assert payload["domains"]["subscription_domain"] == "node.example.com"
    # 两个 Token 只进适配器与 0600 凭据文件，不进任何输出流。
    assert host.gcore.tokens == [_GCORE_TOKEN]
    assert host.paths.globalping_token_file.read_text(encoding="utf-8").strip() == (
        _GLOBALPING_TOKEN
    )
    assert host.paths.globalping_token_file.stat().st_mode & 0o777 == 0o600
    for stream in (out, err):
        assert _GCORE_TOKEN not in stream
        assert _GLOBALPING_TOKEN not in stream
    state = host.state_store.load_state()
    assert state.cf_node_domain == "node.example.com"
    assert state.cf_origin_domain == "direct.example.com"
    # 完整走完云端 + 本地阶段：Gcore 资源已建、优选 timer 已装。
    assert "cdn_resource:node.example.com" in host.gcore.calls
    assert (state.gcore_cdn_resource_id, state.gcore_edge_cert_id) == (4242, 9001)


def test_install_mode4_reads_both_tokens_from_the_environment(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")

    code, out, err, io = _install_mode4(
        host,
        env={
            "EASY_X_GCORE_API_TOKEN": _GCORE_TOKEN,
            "GLOBALPING_TOKEN": _GLOBALPING_TOKEN,
        },
        secrets=[_CF_TOKEN],
    )

    assert code == 0, err or out
    rendered = "".join(io.written)
    assert "Gcore API Token（输入不回显）: " not in rendered
    assert "Globalping API Token（输入不回显）: " not in rendered
    assert host.gcore.tokens == [_GCORE_TOKEN]
    assert json.loads(out)["domains"]["gcore_cdn_cname"] == _GCORE_ACCOUNT_CNAME


def _seed_cloudflare_cname(host: _Host) -> None:
    host.cloudflare.records = (
        DnsRecord(
            id="rec-cname",
            record_type="CNAME",
            name="node.example.com",
            content=_GCORE_ACCOUNT_CNAME,
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
    )


def test_apply_cloud_mode4_passes_the_env_token_and_never_writes_an_a_record(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_cloudflare_cname(host)

    code, out, err = _run_gcore_command(
        host,
        ["apply-cloud", "--json"],
        env={"EASY_X_CF_TOKEN": _CF_TOKEN, "EASY_X_GCORE_API_TOKEN": _GCORE_TOKEN},
    )

    assert code == 0, err or out
    assert host.gcore.tokens == [_GCORE_TOKEN]
    assert "cloudflare.upsert:node.example.com" in host.calls.entries
    assert "cloudflare.ns_delegation:_acme-challenge.node.example.com" in host.calls.entries
    assert _GCORE_TOKEN not in out
    assert _GCORE_TOKEN not in err


def test_apply_cloud_mode4_without_a_token_is_an_actionable_exit_six(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    io = _FakeIO(tty=False, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out, err = StringIO(), StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6
    assert "EASY_X_GCORE_API_TOKEN" in json.loads(out.getvalue())["error"]
    # 非 TTY 绝不调 read_secret：_FakeIO 会在没脚本化密钥时直接断言失败。
    assert not any(_GCORE_TOKEN_PROMPT in label for label in io.written)
    assert host.gcore.tokens == []


def test_apply_cloud_mode4_tty_prompts_for_the_token_once(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_cloudflare_cname(host)
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, secrets=[_GCORE_TOKEN])
    out, err = StringIO(), StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert sum(_GCORE_TOKEN_PROMPT in label for label in io.written) == 1
    assert host.gcore.tokens == [_GCORE_TOKEN]


def test_apply_cloud_mode4_tty_blank_token_still_exits_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, secrets=[""])
    out, err = StringIO(), StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6
    assert "EASY_X_GCORE_API_TOKEN" in json.loads(out.getvalue())["error"]
    assert sum(_GCORE_TOKEN_PROMPT in label for label in io.written) == 1
    assert host.gcore.tokens == []


def _run_gcore_command(
    host: _Host,
    argv: list[str],
    *,
    tty: bool = False,
    env: dict[str, str] | None = None,
    lines: list[str] | None = None,
    secrets: list[str] | None = None,
) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    code = main(
        argv,
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=tty, env=env, lines=lines or [], secrets=secrets or []),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def test_uninstall_mode4_without_a_token_keeps_state_and_exits_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())

    code, out, err = _run_gcore_command(
        host, ["uninstall", "--yes", "--json"], env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )

    assert code == 6, err or out
    payload = json.loads(out)
    assert any("EASY_X_GCORE_API_TOKEN" in entry for entry in payload["cloud_errors"])
    assert any("4242" in entry for entry in payload["cloud_errors"])
    assert payload["reverted_steps"]
    # 本地回滚照常完成，但云端没清干净就必须保留 state.json 供重试。
    assert host.paths.state_file.exists()
    assert host.gcore.deleted == []


def test_uninstall_mode4_with_the_env_token_deletes_cloud_and_state(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    host.gcore.resources[4242] = GcoreCdnResource(
        resource_id=4242,
        user_cname="node.example.com",
        account_cname=_GCORE_ACCOUNT_CNAME,
        origin_group_id=101,
        status="active",
        ssl_enabled=True,
        ssl_data=9001,
        origin_header_present=True,
    )
    host.gcore.origin_groups[101] = GcoreOriginGroup(
        group_id=101, name="easy_x-node.example.com", origin_domain="origin.example.com"
    )
    host.gcore.issued_certs.add(9001)

    code, out, err = _run_gcore_command(
        host,
        ["uninstall", "--yes", "--json"],
        env={"EASY_X_CF_TOKEN": _CF_TOKEN, "EASY_X_GCORE_API_TOKEN": _GCORE_TOKEN},
    )

    assert code == 0, err or out
    assert host.gcore.deleted == [
        "gcore:cdn_resource:4242",
        "gcore:edge_cert:9001",
        "gcore:origin_group:101",
    ]
    assert not host.paths.state_file.exists()
    assert not host.paths.globalping_token_file.exists()


def test_uninstall_mode4_tty_prompts_once_and_a_blank_answer_still_exits_six(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, secrets=[""])
    out, err = StringIO(), StringIO()

    code = main(
        ["uninstall", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6
    assert sum(_GCORE_TOKEN_PROMPT in label for label in io.written) == 1
    assert host.paths.state_file.exists()


def _seed_gcore_dns_traces(host: _Host) -> None:
    host.cloudflare.records = (
        DnsRecord(
            id="rec-ns",
            record_type="NS",
            name="_acme-challenge.node.example.com",
            content="ns1.gcorelabs.net",
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
        DnsRecord(
            id="rec-cname",
            record_type="CNAME",
            name="node.example.com",
            content=_GCORE_ACCOUNT_CNAME,
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
    )


def test_purge_cloud_with_gcore_traces_and_no_token_exits_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _seed_gcore_dns_traces(host)
    io = _FakeIO(tty=False, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out, err = StringIO(), StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6, err.getvalue()
    errors = json.loads(out.getvalue())["errors"]
    assert any("EASY_X_GCORE_API_TOKEN" in entry for entry in errors)
    assert not any(_GCORE_TOKEN_PROMPT in label for label in io.written)


def test_purge_cloud_with_the_env_token_deletes_the_scoped_gcore_resource(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _seed_gcore_dns_traces(host)
    host.gcore.resources[4242] = GcoreCdnResource(
        resource_id=4242,
        user_cname="node.example.com",
        account_cname=_GCORE_ACCOUNT_CNAME,
        origin_group_id=101,
        status="active",
        ssl_enabled=True,
        ssl_data=9001,
        origin_header_present=True,
    )
    host.gcore.origin_groups[101] = GcoreOriginGroup(
        group_id=101, name="easy_x-node.example.com", origin_domain="origin.example.com"
    )
    host.gcore.issued_certs.add(9001)

    code, out, err = _run_gcore_command(
        host,
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        env={"EASY_X_CF_TOKEN": _CF_TOKEN, "EASY_X_GCORE_API_TOKEN": _GCORE_TOKEN},
    )

    assert code == 0, err or out
    payload = json.loads(out)
    assert payload["errors"] == []
    assert "gcore:cdn_resource:4242" in payload["deleted"]


def test_purge_cloud_tty_blank_token_still_exits_six(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _seed_gcore_dns_traces(host)
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, secrets=[""])
    out, err = StringIO(), StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6, err.getvalue()
    assert sum(_GCORE_TOKEN_PROMPT in label for label in io.written) == 1
    errors = json.loads(out.getvalue())["errors"]
    assert any("EASY_X_GCORE_API_TOKEN" in entry for entry in errors)


@pytest.mark.parametrize("tty", [False, True])
def test_purge_cloud_without_gcore_traces_never_prompts(tmp_path: Path, tty: bool) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=tty, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out, err = StringIO(), StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue()
    payload = json.loads(out.getvalue())
    assert payload["errors"] == []
    assert any("gcore" in entry for entry in payload["skipped"])
    assert not any(_GCORE_TOKEN_PROMPT in label for label in io.written)


def test_gcore_refresh_ips_prints_read_only_diagnostics_and_republishes(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_camouflage(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips", "--json"])

    assert code == 0, err or out
    payload = json.loads(out)
    assert len(payload["entries"]) == 6
    assert {entry["carrier_tag"] for entry in payload["entries"]} == {"CT", "CU", "CM"}
    for entry in payload["entries"]:
        assert {"p50_ms", "p90_ms", "loss_ratio", "score_ms"} <= set(entry)
    assert payload["pending_carriers"] == []
    assert payload["written_files"]
    assert set(host.globalping.tokens) == {_GLOBALPING_TOKEN}
    assert "CDN-AUTO" in host.paths.subscription_dir.joinpath("mihomo.yaml").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("enforced", [True, False])
def test_gcore_refresh_ips_keeps_the_traffic_block(tmp_path: Path, enforced: bool) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_camouflage(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "period": "2026-05",
                "used_bytes": 999999999999,
                "last_uplink": 0,
                "last_downlink": 0,
                "blocked": True,
                "enforced": enforced,
            }
        ),
        encoding="utf-8",
    )

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips", "--json"])

    # 熔断期间的两小时优选刷新不能把 Caddy 改回放行，也不能把检查点写成已解封。
    assert code == 0, err or out
    caddy = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "respond 503" in caddy
    assert f"reverse_proxy 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}" not in caddy
    usage = json.loads(host.paths.traffic_state_file.read_text(encoding="utf-8"))
    assert usage["blocked"] is True and usage["enforced"] is True


def test_gcore_refresh_ips_text_output_reports_the_loss_ceiling(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_camouflage(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips"])

    assert code == 0, err or out
    assert "平均丢包 >20% 已在排序前剔除" in out and "20% 保留" in out
    assert "p50=" in out and "p90=" in out and "loss=" in out
    assert "电信1" in out and "移动2" in out


def test_gcore_refresh_ips_fails_when_no_carrier_was_updated(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_camouflage(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS
    # 合并探测一轮就把额度花到不够覆盖任何运营商。
    host.globalping.remaining = 10

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips", "--json"])

    # 一个运营商都没探完：必须非零退出，否则 24h TTL 告警永远不会触发。
    assert code == 6
    assert "未完整完成" in json.loads(out)["error"]
    assert not host.paths.caddy_config.exists()


def test_gcore_refresh_ips_never_republishes_with_a_state_deleted_mid_probe(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())
    _seed_camouflage(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = _CDN_NETS

    def _uninstall_during_the_probe() -> None:
        host.globalping.on_call = None
        host.paths.state_file.unlink()

    host.globalping.on_call = _uninstall_during_the_probe

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips", "--json"])

    # 探测期间 state.json 被删（uninstall）：不握锁的探测不能把刚删的订阅与 Caddyfile 写回去。
    assert code == 4
    assert "uninstall" in json.loads(out)["error"]
    assert host.globalping.calls
    assert not host.paths.caddy_config.exists()
    # 本轮解析出的缓存也不留孤儿文件。
    assert not host.paths.gcore_cdn_ips_file.exists()


def test_gcore_refresh_ips_without_a_globalping_token_fails_loudly(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_mode4_state())

    code, out, err = _run_gcore_command(host, ["gcore-refresh-ips", "--json"])

    assert code == 6
    assert "Globalping Token" in json.loads(out)["error"]
    assert host.globalping.calls == []


@pytest.mark.parametrize("argv", [["gcore-refresh-ips", "--json"]])
@pytest.mark.parametrize("state", [_mode1_state(), _mode2_state()])
def test_gcore_commands_refuse_other_modes(
    tmp_path: Path, argv: list[str], state: State
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(state)

    code, out, err = _run_gcore_command(host, argv)

    assert code == 4
    assert "只适用于 reality-gcore 模式" in json.loads(out)["error"]
    assert host.globalping.calls == []
