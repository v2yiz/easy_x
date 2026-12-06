"""Preferred-IP refresh, H2 precheck, teardown and CLI tests for mode 3."""

import base64
import json
from collections.abc import Mapping
from dataclasses import replace
from io import StringIO
from pathlib import Path

import pytest

from easy_x.adapters.cloudflare import CloudflareAdapter, probe_tls_h2
from easy_x.adapters.globalping import GlobalpingAdapter
from easy_x.cli.app import main
from easy_x.domain.cdn_ip_pool import HttpProbeSample, SelectedEdgeIp, TcpProbeSample
from easy_x.domain.constants import (
    CDN_OPTIMIZER_CARRIER_ASNS,
    CDN_OPTIMIZER_PROBES_PER_CARRIER,
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES,
    CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES,
)
from easy_x.domain.errors import CloudApiError, StateError, ValidationError
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import ProtocolId, required_listen_ports
from easy_x.domain.validators import validate_local_node_name
from easy_x.ports.probe import GlobalpingQuota, HttpProbeRequest, TcpProbeRequest
from easy_x.ports.system import HttpResponse
from easy_x.workflows import cdn_ip_refresh, install, uninstall
from tests.cli.support import (
    _FakeIO,
    _mode1_state,
    _mode2_state,
    _seed_camouflage,
    _subscription_document,
)
from tests.cli.support import (
    _Host as _CliHost,
)
from tests.workflows.support import (
    _GLOBALPING_TOKEN,
    _Host,
    _init,
    _install,
    _progress,
    _request,
)


def test_build_cloudflare_candidate_pool_filters_rejected_h2_ips(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudflare.h2_rejected_ips.add("103.21.244.10")

    candidates = cdn_ip_refresh.build_candidate_pool(
        host.container, sni="node.example.com", max_candidates=10
    )

    assert len(candidates) == 10
    assert "103.21.244.10" not in {candidate.ip for candidate in candidates}
    assert host.cloudflare.h2_checked_sni == ["node.example.com"]


def test_cloudflare_cold_start_and_regular_refresh_budget_sizes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(
        host,
        ProtocolId.REALITY_CLOUDFLARE,
        globalping_token=SecretStr(_GLOBALPING_TOKEN),
    )

    # 首次冷启动：无历史缓存，按 30 候选做 H2 预检和 Globalping TCP+HTTPS 探测。
    assert len(host.globalping.calls) == CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES
    assert len(host.globalping.http_calls) == CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES
    assert host.cloudflare.h2_checked_sni == ["node.example.com"]
    assert host.paths.cloudflare_cdn_ips_file.exists()
    timer = host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.timer"
    assert timer.exists()
    assert "OnActiveSec=3h" in timer.read_text(encoding="utf-8")
    assert "OnUnitActiveSec=3h" in timer.read_text(encoding="utf-8")
    mihomo = (host.paths.subscription_dir / "mihomo.yaml").read_text(encoding="utf-8")
    proxies_section, rest = mihomo.split("proxy-groups:", 1)
    proxy_groups = rest.split("\nrule-providers:", 1)[0]
    removed_groups = (
        "备用-CDN-AUTO",
        "备用-CDN-AUTO-均衡",
        "备用-CDN-固定",
        "备用-CDN-均衡",
        "备用-CDN-均载",
    )
    for removed in removed_groups:
        assert f"name: {removed}" not in proxy_groups
    assert '    - name: "edge"' in proxy_groups
    cdn_balance = proxy_groups.split('- name: "edge"', 1)[1].split("\n    - name:", 1)[0]
    assert "type: load-balance" in cdn_balance
    assert "strategy: round-robin" in cdn_balance
    assert "hidden: true" in cdn_balance
    assert "lazy: false" in cdn_balance
    for suffix, domain in CLOUDFLARE_FIXED_EDGE_ENDPOINTS:
        assert f'"edge-{suffix}"' in cdn_balance
        assert f'server: "{domain}"' in proxies_section
    # 模式 3 的 Mihomo PROXY 只保留直连与均载组（默认沿用 cf_node_prefix），不平铺 6 个大厂节点。
    proxy_group = proxy_groups.split("- name: PROXY", 1)[1].split("\n    - name:", 1)[0]
    assert '"direct-node"' in proxy_group
    assert '"edge"' in proxy_group
    assert '  - name: "edge"' not in proxies_section
    assert '"edge1"' not in mihomo
    for suffix, _domain in CLOUDFLARE_FIXED_EDGE_ENDPOINTS:
        assert f'"edge-{suffix}"' not in proxy_group
    assert proxy_group.index('        - "direct-node"') < proxy_group.index('        - "edge"')
    base64_uris = (
        base64.b64decode((host.paths.subscription_dir / "base64.txt").read_bytes())
        .decode("utf-8")
        .splitlines()
    )
    assert any(uri.endswith("#edge1") for uri in base64_uris)
    assert any(uri.endswith("#edge-Shopify") for uri in base64_uris)

    # 二次日常刷新：已有缓存，按 24 候选（含历史精英复检）探测。
    host.globalping.calls.clear()
    host.globalping.http_calls.clear()
    host.globalping.remaining = 500
    state = host.state_store.load_state()
    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container,
        sni=state.cf_node_domain,
    )

    assert len(host.globalping.calls) == CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES
    assert len(host.globalping.http_calls) == CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES
    assert report.updated_carriers == CDN_OPTIMIZER_CARRIER_ASNS
    assert report.pending_carriers == ()
    endpoints = cdn_ip_refresh.load_preferred_cdn_endpoints(host.container, state)
    # 渲染给模式 3 客户端的节点必须按 IP 去重。
    ips = [ip for _name, ip in endpoints]
    assert len(ips) == len(set(ips))
    assert len(ips) >= 1


def test_cloudflare_without_globalping_token_keeps_classic_single_node(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFLARE)

    assert host.globalping.calls == []
    assert not host.paths.cloudflare_cdn_ips_file.exists()
    assert not (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.timer").exists()
    mihomo = (host.paths.subscription_dir / "mihomo.yaml").read_text(encoding="utf-8")
    proxies_section, proxy_groups = mihomo.split("proxy-groups:", 1)
    assert "name: 备用-CDN-AUTO" not in mihomo
    # 没填 Globalping Token 时不启用动态优选，Mihomo 同样只保留直连与均载组（默认 cf_node_prefix）。
    assert '    - name: "edge"' in proxy_groups
    assert '        - "edge"' in proxy_groups
    assert '  - name: "edge"' not in proxies_section
    for suffix, domain in CLOUDFLARE_FIXED_EDGE_ENDPOINTS:
        assert f'"edge-{suffix}"' in mihomo
        assert f'server: "{domain}"' in mihomo


def test_cloudflare_without_subscription_skips_refresh_and_timer(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    # 不部署订阅时 Caddyfile 里没有 @easy_x_sub 处理器，真实 Caddy 对订阅路径回 404；
    # 这个 http double 默认固定回 403，所以按既有约定显式覆盖（同 test_wf_verification）。
    host.http.override = {"token=invalid": 404}
    _install(
        host,
        ProtocolId.REALITY_CLOUDFLARE,
        deploy_subscription=False,
        globalping_token=SecretStr(_GLOBALPING_TOKEN),
    )

    # 优选只服务订阅产物：不部署订阅时既不装 3h 定时器，也不跑这次冷启动探测。
    assert host.globalping.calls == []
    assert host.cloudflare.h2_checked_sni == []
    assert not host.paths.cloudflare_cdn_ips_file.exists()
    assert not host.paths.globalping_token_file.exists()
    assert not (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.timer").exists()
    assert not (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.service").exists()


def test_cloudflare_uninstall_and_cleanup_partial_remove_timer_cache_and_token(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(
        host,
        ProtocolId.REALITY_CLOUDFLARE,
        globalping_token=SecretStr(_GLOBALPING_TOKEN),
    )
    assert host.paths.cloudflare_cdn_ips_file.exists()
    assert host.paths.globalping_token_file.exists()
    assert (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.timer").exists()

    report = uninstall.run_uninstall(host.container)

    assert report.cloud_errors == ()
    assert not host.paths.cloudflare_cdn_ips_file.exists()
    assert not host.paths.globalping_token_file.exists()
    assert not (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.timer").exists()
    assert not (host.paths.systemd_dir / "easy_x-cloudflare-ip-refresh.service").exists()

    # cleanup-partial 也要同步清掉模式 3 的优选缓存与 Globalping Token。
    host.store.write_atomic(host.paths.cloudflare_cdn_ips_file, b"{}\n", mode=0o600)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.state_store.save_progress(
        _progress(ProtocolId.REALITY_CLOUDFLARE, ("maintenance_timers", "preferred_cdn_ip_state"))
    )

    partial = uninstall.run_cleanup_partial(host.container)

    assert "preferred_cdn_ip_state" in partial.reverted_steps
    assert not host.paths.cloudflare_cdn_ips_file.exists()
    assert not host.paths.globalping_token_file.exists()


def test_state_from_json_dict_rejects_mode3_external_node_colliding_with_preferred_slot() -> None:
    raw = _mode2_state().to_json_dict(include_secrets=True)
    raw["subscription_config"] = json.loads(_subscription_document("edge1"))

    with pytest.raises(StateError, match="edge1"):
        State.from_json_dict(raw)

    raw_fixed = _mode2_state().to_json_dict(include_secrets=True)
    raw_fixed["subscription_config"] = json.loads(_subscription_document("edge-Shopify"))
    with pytest.raises(StateError, match="edge-Shopify"):
        State.from_json_dict(raw_fixed)

    # cdnGroupName 不能与直连节点名、大厂固定节点名冲突。
    raw_group_direct = _mode2_state().to_json_dict(include_secrets=True)
    sub_direct = json.loads(_subscription_document("custom-ext"))
    sub_direct["cdnGroupName"] = "direct-edge"
    raw_group_direct["subscription_config"] = sub_direct
    with pytest.raises(StateError, match="cdnGroupName"):
        State.from_json_dict(raw_group_direct)

    raw_group_fixed = _mode2_state().to_json_dict(include_secrets=True)
    sub_fixed = json.loads(_subscription_document("custom-ext"))
    sub_fixed["cdnGroupName"] = "edge-Shopify"
    raw_group_fixed["subscription_config"] = sub_fixed
    with pytest.raises(StateError, match="cdnGroupName"):
        State.from_json_dict(raw_group_fixed)

    # 合法自定义名（含 emoji 与中文）应可落盘再读回。
    raw_custom = _mode2_state().to_json_dict(include_secrets=True)
    sub_custom = json.loads(_subscription_document("custom-ext"))
    sub_custom["cdnGroupName"] = "🇺🇸VMISS-均载"
    raw_custom["subscription_config"] = sub_custom
    reloaded = State.from_json_dict(raw_custom)
    assert reloaded.subscription_config.cdn_group_name == "🇺🇸VMISS-均载"
    stored = reloaded.to_json_dict()["subscription_config"]
    assert isinstance(stored, dict)
    assert stored["cdnGroupName"] == "🇺🇸VMISS-均载"

    assert validate_local_node_name("备用-CDN-均载") == "备用-CDN-均载"
    assert validate_local_node_name("AUTO") == "AUTO"
    assert validate_local_node_name("CDN-FALLBACK") == "CDN-FALLBACK"


def test_edit_sub_can_repair_state_with_legacy_colliding_external_node(tmp_path: Path) -> None:
    host = _CliHost(tmp_path / "root")
    _seed_camouflage(host)
    raw = _mode2_state().to_json_dict(include_secrets=True)
    raw["subscription_config"] = json.loads(_subscription_document("edge-Shopify"))
    host.paths.state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.state_file.write_text(json.dumps(raw, ensure_ascii=False) + "\n", encoding="utf-8")

    # 常规 load_state 仍严格拦截，避免静默渲染出重名节点。
    with pytest.raises(StateError, match="edge-Shopify"):
        host.state_store.load_state()

    # 但 edit-sub 必须能打开并替换掉重名外部节点，无需用户手改 state.json。
    fixed_file = tmp_path / "fixed.json"
    fixed_file.write_text(_subscription_document("custom-shopify"), encoding="utf-8")
    out, err = StringIO(), StringIO()
    code = main(
        ["edit-sub", "--config-file", str(fixed_file), "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue() or out.getvalue()
    repaired = host.state_store.load_state()
    assert [node.name for node in repaired.subscription_config.nodes] == ["custom-shopify"]

    # 交互式 edit-sub 同样必须能读出与保留组名（PROXY）冲突的旧 state.json 并自愈。
    raw_reserved = _mode2_state().to_json_dict(include_secrets=True)
    raw_reserved["subscription_config"] = json.loads(_subscription_document("PROXY"))
    host.paths.state_file.write_text(
        json.dumps(raw_reserved, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    tty_io = _FakeIO(tty=True, lines=["", _subscription_document("renamed-fixed")])
    tty_out, tty_err = StringIO(), StringIO()
    tty_code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=tty_io,
        stdout=tty_out,
        stderr=tty_err,
    )
    assert tty_code == 0, tty_err.getvalue() or tty_out.getvalue()
    assert [node.name for node in host.state_store.load_state().subscription_config.nodes] == [
        "renamed-fixed"
    ]
    tty_io.assert_all_lines_consumed()


def test_state_from_json_dict_rejects_direct_node_name_colliding_with_preferred_slot() -> None:
    raw = _mode2_state().to_json_dict(include_secrets=True)
    # 直连节点名占用 <prefix><序号>：缓存生成后会渲染出两个同名节点。
    raw["direct_node_name"] = "edge1"

    with pytest.raises(StateError, match="direct_node_name"):
        State.from_json_dict(raw)


def test_install_rejects_mode3_direct_node_name_colliding_with_preferred_slot(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)

    with pytest.raises(ValidationError, match="固定节点名"):
        install.run_install(
            host.container,
            _request(ProtocolId.REALITY_CLOUDFLARE, direct_node_name="edge6"),
        )


def test_preferred_ip_cache_round_trips_and_warns_when_stale(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(
        host, ProtocolId.REALITY_CLOUDFLARE, globalping_token=SecretStr(_GLOBALPING_TOKEN)
    )
    state = host.state_store.load_state()
    cache = cdn_ip_refresh.read_preferred_ip_cache(host.container)
    assert cache is not None
    assert cache.pending_carriers == ()

    written = cdn_ip_refresh.write_preferred_ip_cache(
        host.container,
        cache.entries,
        (4837,),
        next_retry_after_utc="2026-05-01T13:00:00Z",
        updated_at_utc="2026-04-01T00:00:00Z",
    )
    assert written.pending_carriers == (4837,)
    assert cdn_ip_refresh.read_preferred_ip_cache(host.container) == written

    warnings: list[str] = []
    endpoints = cdn_ip_refresh.load_preferred_cdn_endpoints(
        host.container, state, on_warning=warnings.append
    )
    assert endpoints
    # 假时钟是 2026-05-01：写入的 updated_at 已超过 24h TTL，必须提醒查定时器。
    assert warnings and "easy_x-cloudflare-ip-refresh.timer" in warnings[0]


def test_cli_refresh_ips_supports_mode3_and_enforces_guards(tmp_path: Path) -> None:
    host = _CliHost(tmp_path / "root")
    host.state_store.save_state(_mode2_state())
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    _seed_camouflage(host)

    out, err = StringIO(), StringIO()
    code = main(
        ["refresh-ips", "--candidates", "12", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue() or out.getvalue()
    assert len(host.globalping.calls) == 12
    payload = json.loads(out.getvalue())
    assert len(payload["entries"]) == 6
    assert payload["written_files"]
    # JSON 里要能对上订阅节点名（去重后序号顺延），否则自动化无法关联到客户端节点。
    assert any(entry["node_name"] for entry in payload["entries"])
    # 额度账本要到得了消费端：12 个候选 × 12 额度，起终点能对上 500 的窗口。
    quota = payload["quota"]
    per_candidate = len(CDN_OPTIMIZER_CARRIER_ASNS) * CDN_OPTIMIZER_PROBES_PER_CARRIER * 2
    assert quota["credits_spent"] == 12 * per_candidate
    assert quota["started_with"] == 500
    assert quota["remaining"] == 500 - 12 * per_candidate
    assert quota["reset_at_utc"] is None

    # 文本输出要把订阅里的节点名与运营商槽位一起打出来（去重后序号会顺延）。
    text_out = StringIO()
    text_code = main(
        ["refresh-ips", "--candidates", "12"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=text_out,
        stderr=StringIO(),
    )
    assert text_code == 0
    assert "edge1（" in text_out.getvalue()

    # --candidates < 1 必须报 UserInputError（退出码 2）。
    bad_out, bad_err = StringIO(), StringIO()
    bad_code = main(
        ["refresh-ips", "--candidates", "0", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=bad_out,
        stderr=bad_err,
    )
    assert bad_code == 2
    assert "--candidates" in json.loads(bad_out.getvalue())["error"]

    # 不支持 IP 优选的模式（如 mode 1 reality）必须报 ConfigError（退出码 4）。
    reality_host = _Host(tmp_path / "reality")
    _install(reality_host, ProtocolId.REALITY)
    r_out, r_err = StringIO(), StringIO()
    r_code = main(
        ["refresh-ips", "--json"],
        container=reality_host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=r_out,
        stderr=r_err,
    )
    assert r_code == 4
    assert "refresh-ips" in json.loads(r_out.getvalue())["error"]


def test_cloudflare_adapter_fetches_official_cidrs_and_filters_h2_in_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _StubHttp:
        def __init__(self) -> None:
            self.urls: list[str] = []

        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            self.urls.append(url)
            if "client/v4/ips" in url:
                return HttpResponse(status=503, headers={}, body=b"")
            return HttpResponse(
                status=200,
                headers={},
                body=b"104.16.0.0/13\n172.64.0.0/13\nnot-a-cidr\n",
            )

    http = _StubHttp()
    adapter = CloudflareAdapter(http)

    assert adapter.fetch_official_ipv4_cidrs() == ("104.16.0.0/13", "172.64.0.0/13")
    assert len(http.urls) == 2

    passing = {"104.16.1.10", "104.16.3.10", "104.16.4.10"}
    monkeypatch.setattr(
        "easy_x.adapters.cloudflare.probe_tls_h2",
        lambda ip, *, sni, timeout=1.5: ip in passing and sni == "node.example.com",
    )
    assert adapter.filter_tls_h2_candidates(
        ("104.16.0.10", "104.16.1.10", "104.16.2.10", "104.16.3.10", "104.16.4.10"),
        sni="node.example.com",
        limit=2,
    ) == ("104.16.1.10", "104.16.3.10")
    assert adapter.filter_tls_h2_candidates((), sni="node.example.com", limit=2) == ()
    assert probe_tls_h2("127.0.0.1", sni="example.com", timeout=0.05) is False


def _seed_old_cache(host: _Host) -> tuple[SelectedEdgeIp, ...]:
    old = (
        SelectedEdgeIp("104.16.1.10", "T2", 4134, "CT", 1, 50.0, 60.0, 0.0, 54.0),
        SelectedEdgeIp("104.16.2.10", "T2", 4837, "CU", 1, 55.0, 65.0, 0.0, 59.0),
        SelectedEdgeIp("104.16.3.10", "T2", 9808, "CM", 1, 60.0, 70.0, 0.0, 64.0),
    )
    cdn_ip_refresh.write_preferred_ip_cache(
        host.container,
        old,
        (),
        updated_at_utc="2026-04-30T10:00:00Z",
    )
    return old


def test_refresh_slices_carriers_and_keeps_unfinished_cache(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    old = _seed_old_cache(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    # 每候选 2 次测量（TCP+HTTP）：合并段探完 4 个（8 次调用）后余额跌到 32，
    # 够为 1 家运营商（4134）补完剩余 8 个（32/4=8，16 次切片调用），其余两家保留旧缓存。
    host.globalping.remaining_plan = [
        200, 194, 188, 182, 176, 170, 164, 32,
        30, 28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8, 6, 4, 2, 0,
    ]

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=12
    )

    assert report.updated_carriers == (4134,)
    assert report.pending_carriers == (4837, 9808)
    assert report.warnings
    by_asn = {entry.carrier_asn: entry for entry in report.entries}
    assert by_asn[4837].ip == old[1].ip
    assert by_asn[9808].ip == old[2].ip
    cache = cdn_ip_refresh.read_preferred_ip_cache(host.container)
    assert cache is not None and cache.pending_carriers == (4837, 9808)


def test_refresh_waits_out_a_short_globalping_reset_window(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    # 第 1 个候选探完（第 2 次调用）上报 12（不够剩余 5×12=60）触发等待；窗口重置后回到 500。
    host.globalping.remaining_plan = [18, 12, 500, 494, 488, 482, 476, 470, 464, 458, 452, 446]
    host.globalping.reset_seconds = 15

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=6
    )

    assert host.clock.sleeps == [16]
    assert report.updated_carriers == CDN_OPTIMIZER_CARRIER_ASNS
    assert report.pending_carriers == ()


def test_refresh_handles_429_retry_after_header_and_persists_retry_time(tmp_path: Path) -> None:
    class _RateLimitedHttp:
        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            return HttpResponse(
                status=429, headers={"X-RateLimit-Reset": "900"}, body=b"rate limited"
            )

    host = _Host(tmp_path)
    old = _seed_old_cache(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    adapter = GlobalpingAdapter(_RateLimitedHttp(), host.clock)
    container = replace(host.container, globalping=adapter)

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        container, sni="node.example.com", max_candidates=6
    )

    assert report.updated_carriers == ()
    assert report.pending_carriers == CDN_OPTIMIZER_CARRIER_ASNS
    assert report.entries == old
    cache = cdn_ip_refresh.read_preferred_ip_cache(container)
    assert cache is not None
    assert cache.updated_at_utc == "2026-04-30T10:00:00Z"
    assert cache.next_retry_after_utc == "2026-05-01T12:15:00Z"
    # 冷却时点要同时进告警：定时器只回一份 journal，运维得从输出里看到何时才有额度。
    assert any("2026-05-01T12:15:00Z" in warning for warning in report.warnings)


def test_refresh_keeps_old_carrier_entries_when_all_candidates_exceed_loss_ceiling(
    tmp_path: Path,
) -> None:
    class _PartialLossGlobalping:
        def measure_tcp(
            self,
            request: TcpProbeRequest,
            *,
            token: SecretStr,
            timeout_seconds: float = 30.0,
        ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
            samples = tuple(
                TcpProbeSample(
                    target_ip=request.target_ip,
                    carrier_asn=asn,
                    probe_city="",
                    probe_country="CN",
                    rtts_ms=() if asn == 4134 else (40.0, 42.0),
                    loss_ratio=100.0 if asn == 4134 else 0.0,
                )
                for asn in request.carrier_asns
            )
            return samples, GlobalpingQuota(remaining=400, limit=500, reset_seconds=None)

        def measure_http(
            self,
            request: HttpProbeRequest,
            *,
            token: SecretStr,
            timeout_seconds: float = 30.0,
        ) -> tuple[tuple[HttpProbeSample, ...], GlobalpingQuota]:
            samples = tuple(
                HttpProbeSample(
                    target_ip=request.target_ip,
                    carrier_asn=asn,
                    probe_city="",
                    probe_country="CN",
                    http_ok=asn != 4134,
                    ttfb_ms=None if asn == 4134 else 250.0,
                )
                for asn in request.carrier_asns
            )
            return samples, GlobalpingQuota(remaining=394, limit=500, reset_seconds=None)

    host = _Host(tmp_path)
    old = _seed_old_cache(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    container = replace(host.container, globalping=_PartialLossGlobalping())

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        container, sni="node.example.com", max_candidates=6
    )

    assert report.updated_carriers == (4837, 9808)
    assert report.pending_carriers == (4134,)
    ct_entries = [entry for entry in report.entries if entry.carrier_asn == 4134]
    assert ct_entries == [old[0]]


def test_cli_refresh_ips_rejects_no_subscription_missing_token_and_mid_probe_uninstall(
    tmp_path: Path,
) -> None:
    # 未部署订阅的模式 3 必须直接报错（退出码 4），不消耗 Globalping 额度。
    no_sub_host = _CliHost(tmp_path / "no_sub")
    no_sub_host.state_store.save_state(replace(_mode2_state(), deploy_subscription=False))
    no_sub_host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    out, err = StringIO(), StringIO()
    code = main(
        ["refresh-ips", "--json"],
        container=no_sub_host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out,
        stderr=err,
    )
    assert code == 4
    assert no_sub_host.globalping.calls == []
    assert "未部署订阅" in json.loads(out.getvalue())["error"]

    # 缺少 Globalping Token 时以 CloudApiError（退出码 6）失败。
    no_tok_host = _CliHost(tmp_path / "no_tok")
    no_tok_host.state_store.save_state(_mode2_state())
    out2, err2 = StringIO(), StringIO()
    code2 = main(
        ["refresh-ips", "--json"],
        container=no_tok_host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out2,
        stderr=err2,
    )
    assert code2 == 6
    assert "Globalping Token" in json.loads(out2.getvalue())["error"]

    # 探测期间执行了 uninstall 删除 state.json：必须收掉本轮写入的缓存并拒绝发布订阅。
    race_host = _CliHost(tmp_path / "race")
    race_host.state_store.save_state(_mode2_state())
    race_host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    _seed_camouflage(race_host)
    original_measure = race_host.globalping.measure_tcp

    def _delete_state_mid_probe(
        request: TcpProbeRequest, *, token: SecretStr, timeout_seconds: float = 30.0
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        if race_host.paths.state_file.exists():
            race_host.state_store.remove_state()
        return original_measure(request, token=token, timeout_seconds=timeout_seconds)

    race_host.globalping.measure_tcp = _delete_state_mid_probe  # type: ignore[method-assign]
    out3, err3 = StringIO(), StringIO()
    code3 = main(
        ["refresh-ips", "--candidates", "6", "--json"],
        container=race_host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out3,
        stderr=err3,
    )
    assert code3 == 4
    assert not race_host.paths.cloudflare_cdn_ips_file.exists()
    assert "uninstall" in json.loads(out3.getvalue())["error"]

    # 零运营商更新（例如首次探测即 429）：必须以 CloudApiError（退出码 6）失败。
    fail_host = _CliHost(tmp_path / "fail")
    fail_host.state_store.save_state(_mode2_state())
    fail_host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    _seed_camouflage(fail_host)
    fail_host.globalping.fail_on_call = 1
    fail_host.globalping.error = CloudApiError("http 429", retry_after_seconds=600)
    out4, err4 = StringIO(), StringIO()
    code4 = main(
        ["refresh-ips", "--candidates", "6", "--json"],
        container=fail_host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out4,
        stderr=err4,
    )
    assert code4 == 6
    # 必须真的是“零运营商 → CloudApiError”，而不是发布环节的其它失败凑出来的退出码。
    assert "429" in json.loads(out4.getvalue())["error"]


def test_cli_refresh_ips_rejects_a_mode_switch_during_probe(tmp_path: Path) -> None:
    host = _CliHost(tmp_path / "switch")
    host.state_store.save_state(_mode2_state())
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    _seed_camouflage(host)
    original_measure = host.globalping.measure_tcp
    switched = False

    def _switch_to_mode2_mid_probe(
        request: TcpProbeRequest, *, token: SecretStr, timeout_seconds: float = 30.0
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        nonlocal switched
        if not switched:
            switched = True
            # 探测期间重装成模式 2（不使用优选）：本轮缓存已无人消费。
            host.state_store.save_state(_mode1_state())
        return original_measure(request, token=token, timeout_seconds=timeout_seconds)

    host.globalping.measure_tcp = _switch_to_mode2_mid_probe  # type: ignore[method-assign]
    out, err = StringIO(), StringIO()
    code = main(
        ["refresh-ips", "--candidates", "6", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=False),
        stdout=out,
        stderr=err,
    )

    assert code == 4, err.getvalue() or out.getvalue()
    assert not host.paths.cloudflare_cdn_ips_file.exists()
    assert "reality-cloudfront" in json.loads(out.getvalue())["error"]


def test_cold_start_refresh_announces_progress_after_state_is_saved(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _init(host)
    host.runner.listen_ports = set(required_listen_ports(ProtocolId.REALITY_CLOUDFLARE))
    steps: list[str] = []

    install.run_install(
        host.container,
        _request(ProtocolId.REALITY_CLOUDFLARE, globalping_token=SecretStr(_GLOBALPING_TOKEN)),
        on_step=steps.append,
    )

    start = steps.index("开始：Cloudflare 优选 IP 刷新")
    # 冷启动探测要花 1-4 分钟：必须在 state.json 落盘后立刻告知用户，并透传逐 IP 进度。
    assert steps.index("已完成：安装状态保存") < start
    assert any(line.startswith("已合并探测") for line in steps[start:])
    assert steps[-1] == "已完成：Cloudflare 优选 IP 刷新"


def test_refresh_does_not_retry_with_a_stale_reset_after_a_hard_error(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    # 第 1 个 IP 成功（2 次调用）但窗口 15s 后重置；第 3 次（第 2 个 IP 的 TCP）是 500 而非限流，
    # 不能拿上一次成功探测留下的窗口再等一轮。
    host.globalping.reset_seconds = 15
    host.globalping.fail_on_call = 3
    host.globalping.error = CloudApiError("globalping returned http 500")

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=6
    )

    assert host.clock.sleeps == []
    assert report.updated_carriers == ()
    assert any("500" in warning for warning in report.warnings)


def test_refresh_reads_legacy_v1_cache_and_excludes_failed_https_candidates(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    host.paths.cloudflare_cdn_ips_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.cloudflare_cdn_ips_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "updated_at_utc": "2026-04-30T10:00:00Z",
                "ttl_seconds": 86400,
                "pending_carriers": [],
                "entries": [
                    {
                        "ip": "104.16.1.10",
                        "pop": "T2",
                        "carrier_asn": 4134,
                        "carrier_tag": "CT",
                        "slot": 1,
                        "p50_ms": 50.0,
                        "p90_ms": 60.0,
                        "loss_ratio": 0.0,
                        "score_ms": 54.0,
                    },
                    {
                        "ip": "104.16.2.10",
                        "pop": "T2",
                        "carrier_asn": 4134,
                        "carrier_tag": "CT",
                        "slot": 2,
                        "p50_ms": 150.0,
                        "p90_ms": 160.0,
                        "loss_ratio": 0.0,
                        "score_ms": 154.0,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    legacy = cdn_ip_refresh.read_preferred_ip_cache(host.container)
    assert legacy is not None
    # 旧 v1 score_ms（越小越好）必须重算为 0-100 综合分（越大越好），不能反转顺序。
    assert 0.0 <= legacy.entries[1].score < legacy.entries[0].score <= 100.0
    assert legacy.entries[0].ttfb_ms is None

    # 本轮直接 429 走旧缓存兜底时，slot 1 仍是 50ms 节点，不能被旧 score_ms 反转成 150ms 在前。
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    host.globalping.fail_on_call = 1
    fallback = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=6
    )
    assert [(e.slot, e.ip) for e in fallback.entries] == [
        (1, "104.16.1.10"),
        (2, "104.16.2.10"),
    ]

    host.globalping.fail_on_call = None
    host.globalping.http_failed_ips.add("104.16.1.10")
    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=6
    )
    assert "104.16.1.10" not in {entry.ip for entry in report.entries}
    assert all(entry.ttfb_ms is not None for entry in report.entries)


def test_refresh_refuses_to_start_while_the_last_rounds_quota_is_not_back(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    old = _seed_old_cache(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    ledger = cdn_ip_refresh.QuotaLedger(
        started_with=300,
        credits_spent=288,
        remaining=3,
        limit=500,
        reset_at_utc="2026-05-01T12:15:00Z",
    )
    cdn_ip_refresh.write_preferred_ip_cache(
        host.container, old, (), updated_at_utc="2026-04-30T10:00:00Z", quota=ledger
    )

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=6
    )

    # 额度未恢复时不启动：一个额度都不花，直接告诉运维什么时候再来。
    assert host.globalping.calls == []
    assert host.globalping.http_calls == []
    assert report.entries == old
    assert report.quota == ledger
    assert any(
        "未启动" in warning and "2026-05-01T12:15:00Z" in warning for warning in report.warnings
    )


def test_refresh_records_the_credit_ledger_and_warns_without_an_empty_carrier_list(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _seed_old_cache(host)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    # 合并段探完 2 个候选后余额跌到 100，切片为三家各补 10/10/5 个候选后正好用完：
    # 三家都算探完（pending 为空），但仍有候选没测，属于“未完整完成”而不是“有运营商缺失”。
    host.globalping.remaining_plan = [300, 300, 300, 100]

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        host.container, sni="node.example.com", max_candidates=12
    )

    per_probe = CDN_OPTIMIZER_PROBES_PER_CARRIER
    merged = len(CDN_OPTIMIZER_CARRIER_ASNS) * per_probe * 2
    sliced = per_probe * 2
    assert report.updated_carriers == CDN_OPTIMIZER_CARRIER_ASNS
    assert report.pending_carriers == ()
    assert report.quota is not None
    assert report.quota.credits_spent == 2 * merged + 25 * sliced
    assert report.quota.remaining == 0
    # started_with = 最新的额度上报 + 到此为止的花费（假网关的额度跳变是人为的，与实花不对账）。
    assert report.quota.started_with == 300 + merged
    assert report.quota.limit == 500
    # pending 为空时不能再拼“未完成运营商：”空列表。
    assert report.warnings
    assert "未完成运营商" not in report.warnings[0]
    assert "均已探完" in report.warnings[0]
    cache = cdn_ip_refresh.read_preferred_ip_cache(host.container)
    assert cache is not None and cache.quota == report.quota


def test_refresh_ignores_a_negative_retry_after_header(tmp_path: Path) -> None:
    class _NegativeHeaderHttp:
        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            return HttpResponse(status=429, headers={"Retry-After": "-5"}, body=b"rate limited")

    host = _Host(tmp_path)
    host.state_store.save_globalping_token(SecretStr(_GLOBALPING_TOKEN))
    adapter = GlobalpingAdapter(_NegativeHeaderHttp(), host.clock)
    container = replace(host.container, globalping=adapter)

    report = cdn_ip_refresh.refresh_preferred_cdn_ips(
        container, sni="node.example.com", max_candidates=6
    )

    # 负窗口既不能触发负数 sleep（真时钟会抛 ValueError），也不能当冷却时点写进告警。
    assert host.clock.sleeps == []
    assert report.updated_carriers == ()
    assert not any("额度预计" in warning for warning in report.warnings)
