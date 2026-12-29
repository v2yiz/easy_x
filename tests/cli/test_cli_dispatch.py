"""Tests split from orig_cli.py."""

import argparse
import json
import re
from dataclasses import replace
from io import StringIO
from pathlib import Path

import pytest

from easy_x.cli import app as cli_app
from easy_x.cli.app import main
from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CLOUDFLARE_ORIGIN_IPV4_CIDRS,
    INSTALL_PROGRESS_SCHEMA_VERSION,
    PORT_LOCAL_CDN_BACKEND,
)
from easy_x.domain.errors import ExternalCommandError
from easy_x.domain.models import (
    InstallProgress,
    SecretStr,
)
from easy_x.domain.topology import ProtocolId
from easy_x.ports.cloud import (
    AcmCertificateSummary,
    CloudFrontDistribution,
    DnsRecord,
)
from tests.cli.support import (
    _ALICE_TOKEN,
    _AWS_KEY,
    _AWS_SECRET,
    _CF_TOKEN,
    _ORIGIN_SECRET,
    _OWNER_TOKEN,
    _REALITY_PRIVATE_KEY,
    _TEMPLATES,
    _UUID_ALICE,
    _UUID_OWNER,
    _VLESS_UUID,
    _checkpoint,
    _cloudfront_state,
    _FakeIO,
    _Host,
    _init_host,
    _progress,
    _reality_cloudflare_state,
    _run,
    _run_capturing_prompts,
    _seed_camouflage,
    _state_for_protocol,
    _subscription_document,
    _xray_tags,
)


def test_status_ignores_a_stray_traffic_checkpoint_on_reality_cloudflare(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.paths.traffic_state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.traffic_state_file.write_text("{not json", encoding="utf-8")
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["traffic_usage"] is None


def test_status_json_masks_every_persisted_secret(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    host.state_store.save_cf_token(SecretStr(_CF_TOKEN))
    code, out, err = _run(["status", "--json"], host=host)
    assert code == 0, err
    for secret in (
        _CF_TOKEN,
        _OWNER_TOKEN,
        _ALICE_TOKEN,
        _REALITY_PRIVATE_KEY,
        _ORIGIN_SECRET,
        _VLESS_UUID,
    ):
        assert secret not in out
    payload = json.loads(out)
    masked = payload["state"]
    assert masked["owner_token"] == "***"
    assert masked["reality_private_key"] == "***"
    assert masked["origin_header_secret"] == "***"
    assert masked["vless_uuid"] == "***"
    assert masked["vless_path"] == "***"
    assert masked["subscription_config"]["allowedTokens"] == {
        "alice": "***",
        "owner": "***",
    }
    assert masked["subscription_config"]["nodes"][0]["name"] == "extra"
    assert {node["uuid"] for node in masked["subscription_config"]["nodes"]} == {"***"}
    # 每用户 UUID 映射同样整体脱敏：个人 UUID 绝不进 `status --json`。
    assert masked["user_vless_uuids"] == {"alice": "***", "owner": "***"}
    assert _UUID_ALICE not in out
    assert _UUID_OWNER not in out


def test_show_outputs_usable_subscription_urls_directly(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, out, err = _run(["show", "--json"], host=host)
    assert code == 0, err
    urls = json.loads(out)["subscription_urls"]
    assert set(urls) == {"alice", "owner"}
    assert _ALICE_TOKEN in urls["alice"]
    assert not any(url.endswith("?token=***") for url in urls.values())


def test_show_alias_subscription_dispatches(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, out, err = _run(["subscription", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["protocol"] == "reality-cloudfront"


def test_apply_cloud_asks_before_taking_over_a_foreign_dns_record(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.cloudflare.foreign = {"node.example.com"}
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, lines=["y"])
    out = StringIO()
    err = StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert any(
        "node.example.com" in message and "接管并覆盖为 203.0.113.10" in message
        for message in io.written
    )


def test_apply_cloud_refuses_a_zone_that_is_not_strict(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.cloudflare.ssl_mode = "flexible"
    code, out, err = _run(["apply-cloud", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    assert code == 4, err or out
    assert "SSL 模式必须是 strict" in json.loads(out)["error"]
    # 非 strict 时一个云端写入都不能发生。
    assert not any(entry.startswith("cloudflare.upsert") for entry in host.calls.entries)


def test_apply_cloud_retries_the_zone_ssl_check_after_the_operator_fixes_it(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.cloudflare.ssl_mode_sequence = ["flexible", "strict"]
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, lines=[""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "改好后按回车重试" in "".join(io.written)
    assert host.calls.entries.count("cloudflare.zone_settings") == 2


def test_apply_cloud_refuses_a_takeover_without_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.cloudflare.foreign = {"node.example.com"}
    code, out, err = _run(["apply-cloud", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    assert code == 2, err or out
    assert "需要在终端中确认" in json.loads(out)["error"]


def test_apply_publishes_local_products(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    code, out, err = _run(["apply", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["written_files"] == sorted(
        f"users/{username}/{name}"
        for username in ("alice", "owner")
        for name in ("base64-all.txt", "base64.txt", "mihomo-all.yaml", "mihomo.yaml")
    )


def test_apply_reloads_caddy_in_place_instead_of_restarting_the_unit(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    host.calls.entries.clear()

    code, out, err = _run(["apply", "--json"], host=host)

    assert code == 0, err or out
    # 重启 Caddy 会等长连接排空（eternal grace period），重建一度就卡在那次 systemctl 上。
    assert "systemd.reload:easy_x-caddy.service" not in host.calls.entries
    assert any(
        entry.startswith("runner:")
        and "caddy reload --address unix//run/easy_x-caddy/admin.sock" in entry
        for entry in host.calls.entries
    )


def test_apply_reports_one_progress_line_per_step(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    io = _FakeIO()
    out, err = StringIO(), StringIO()
    code = main(
        ["apply"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue() or out.getvalue()
    assert io.written == [
        "警告：Mihomo 规则集镜像刷新失败 7 个，已保留旧文件，将由定时任务重试\n",
        "已完成：读取流量检查点\n",
        "已完成：流量计数规则\n",
        "已完成：防火墙 443 放行\n",
        "已完成：GFW 探针日志规则\n",
        "已完成：重建代理配置\n",
        "已完成：重启 easy_x-xray.service\n",
        "已完成：发布订阅并验收\n",
    ]
    # 进度走 io（生产环境为 stderr），stdout 只留最终结果，--json 输出不被污染。
    assert "已完成" not in out.getvalue()


def test_apply_cloud_converges_the_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, out, err = _run(
        ["apply-cloud", "--json"],
        host=host,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 0, err
    assert json.loads(out)["cloudflare_zone_id"] == "zone-1"


def test_apply_cloud_waits_for_the_deployment_and_repairs_the_certificate(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(
        replace(
            _cloudfront_state(),
            aws_acm_certificate_arn="arn:aws:acm:us-east-1:1:certificate/gone",
            aws_cloudfront_distribution_id="dist-stale",
        )
    )
    host.cloudfront.acm_arn = "arn:aws:acm:us-east-1:1:certificate/cert-new"
    host.calls.entries.clear()

    code, out, err = _run(
        ["apply-cloud", "--json"],
        host=host,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )

    assert code == 0, err or out
    entries = host.calls.entries
    # 证书以云上现状为准：先校验 AWS CLI v2，旧 ARN 不存在时重领、写回验证记录并等签发。
    assert entries.index("cloudfront.ensure_cli_version") < entries.index("cloudfront.acm")
    assert "cloudflare.upsert:_validate.sub.example.com" in entries
    assert entries.index("cloudfront.wait_acm") < entries.index("cloudfront.ensure_distribution")
    # 收敛后必须等 CloudFront 部署完成，再绑定 Flat-Rate Free 套餐。
    assert entries.index("cloudfront.ensure_distribution") < entries.index(
        "cloudfront.wait_deployed:dist-1"
    )
    assert entries.index("cloudfront.wait_deployed:dist-1") < entries.index(
        "cloudfront.free_plan:arn:aws:cloudfront::123456789012:distribution/dist-1"
    )
    state = host.state_store.load_state()
    assert state.aws_acm_certificate_arn == "arn:aws:acm:us-east-1:1:certificate/cert-new"
    assert state.aws_cloudfront_distribution_id == "dist-1"
    assert state.cdn_traffic_protection_gb == 100


def test_apply_cloud_keeps_the_converged_distribution_when_a_later_step_fails(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(
        replace(_cloudfront_state(), aws_cloudfront_distribution_id="dist-stale")
    )
    # 直连域名的接管被拒：失败发生在分发收敛之后。
    host.cloudflare.foreign = {"direct.example.com"}

    io = _FakeIO(
        tty=True,
        lines=["n"],  # 拒绝接管直连云记录
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )
    out_stream, err_stream = StringIO(), StringIO()
    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out_stream,
        stderr=err_stream,
    )
    out, err = out_stream.getvalue(), err_stream.getvalue()

    assert code == 6, err or out
    assert host.state_store.load_state().aws_cloudfront_distribution_id == "dist-1"


def test_apply_cloud_fails_when_the_edge_does_not_answer_the_token_guard(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    host.http.public_probe_status = 200

    code, out, err = _run(
        ["apply-cloud", "--json"],
        host=host,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )

    assert code == 7, err or out
    message = json.loads(out)["error"]
    assert "公网验收失败" in message
    assert "sudo easy_x apply" in message


def test_edit_sub_publishes_an_external_node(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    config = tmp_path / "subscription.json"
    config.write_text(_subscription_document("external-node"), encoding="utf-8")
    code, out, err = _run(["edit-sub", "--config-file", str(config), "--json"], host=host)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["external_nodes"] == ["external-node"]
    assert payload["allowed_tokens"] == ["alice"]


def test_edit_sub_rejects_a_local_node_name_collision(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    config = tmp_path / "subscription.json"
    config.write_text(_subscription_document("edge"), encoding="utf-8")
    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)
    assert code == 2
    assert "local node" in err


def test_edit_sub_accepts_the_shipped_aggregation_template(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    code, out, err = _run(
        ["edit-sub", "--config-file", str(_TEMPLATES / "aggregation.example.json"), "--json"],
        host=host,
    )
    assert code == 0, err
    assert json.loads(out)["external_nodes"] == ["另一台 Reality 节点", "另一台 XHTTP 节点"]


def test_renew_cert_renews_the_single_cloudfront_lineage(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, out, err = _run(["renew-cert", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    assert code == 0, err
    assert json.loads(out)["lineages"] == ["easy_x"]
    assert "certbot.issue:easy_x" in host.calls.entries


def test_renew_cert_renews_both_reality_cloudflare_lineages_in_order(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.calls.entries.clear()

    code, out, err = _run(["renew-cert", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})

    assert code == 0, err
    assert json.loads(out)["lineages"] == ["easy_x", "easy_x-cdn"]
    issued = [entry for entry in host.calls.entries if entry.startswith("certbot.issue:")]
    assert issued == ["certbot.issue:easy_x", "certbot.issue:easy_x-cdn"]
    assert host.certbot.domains == {
        "easy_x": ("direct.example.com",),
        "easy_x-cdn": ("node.example.com",),
    }
    issue_positions = [
        index
        for index, entry in enumerate(host.calls.entries)
        if entry.startswith("certbot.issue:")
    ]
    reload_positions = [
        index
        for index, entry in enumerate(host.calls.entries)
        if entry.startswith("runner:")
        and "caddy reload --address unix//run/easy_x-caddy/admin.sock" in entry
    ]
    assert len(reload_positions) == 1
    assert reload_positions[0] > max(issue_positions)


def test_apply_blocked_and_unblock_round_trip(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    _seed_camouflage(host)
    host.calls.entries.clear()

    blocked_code, blocked_out, blocked_err = _run(["apply", "--blocked", "--json"], host=host)

    assert blocked_code == 0, blocked_err
    assert json.loads(blocked_out)["written_files"]
    assert _checkpoint(host) == (True, True)
    assert _xray_tags(host) == ["vless-reality-in"]
    assert "respond 503" in host.paths.caddy_config.read_text(encoding="utf-8")

    unblocked_code, unblocked_out, unblocked_err = _run(["apply", "--unblock", "--json"], host=host)

    assert unblocked_code == 0, unblocked_err
    assert json.loads(unblocked_out)["written_files"]
    assert _checkpoint(host) == (False, True)
    assert _xray_tags(host) == ["vless-reality-in", "vless-cdn-in"]
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "respond 503" not in caddyfile
    assert f"reverse_proxy 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}" in caddyfile
    assert not any(
        entry.startswith(("cloudflare.", "cloudfront.", "certbot.issue:"))
        for entry in host.calls.entries
    )


def test_apply_blocked_refuses_reality_cloudflare_without_side_effects(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.calls.entries.clear()

    code, out, err = _run(["apply", "--blocked"], host=host)

    assert code == 4
    assert out == ""
    assert "不使用 CDN 流量保护" in err

    unblock_code, unblock_out, unblock_err = _run(["apply", "--unblock"], host=host)

    assert unblock_code == 4
    assert unblock_out == ""
    assert "不使用 CDN 流量保护" in unblock_err
    assert not host.paths.traffic_state_file.exists()
    assert not host.paths.xray_config.exists()
    assert not any(
        entry.startswith(("cloudflare.", "cloudfront.", "certbot.issue:"))
        for entry in host.calls.entries
    )


def test_purge_cloud_prints_each_cloud_step_as_it_starts_and_finishes(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.cloudfront.distributions["EOWNED"] = CloudFrontDistribution(
        distribution_id="EOWNED",
        domain_name="downed.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("sub.example.com",),
        origin_domain="origin.example.com",
        acm_certificate_arn="arn:aws:acm:us-east-1:1:certificate/shared",
        comment=CF_MANAGED_COMMENT,
    )
    io = _FakeIO(
        tty=False,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    steps = [message for message in io.written if message.startswith(("开始：", "已完成："))]
    zone_start = steps.index("开始：清理 Zone example.com 的 DNS 记录与 Transform Rule\n")
    assert steps[zone_start + 1] == "已完成：Zone example.com\n"
    # 删除分发要禁用 + 等部署，必须先说明等待时间再阻塞。
    wait_index = next(
        index
        for index, message in enumerate(steps)
        if message.startswith("开始：禁用并删除 CloudFront 分发 EOWNED")
    )
    assert "5-15 分钟" in steps[wait_index]
    assert steps[wait_index + 1] == "已完成：CloudFront 分发 EOWNED 删除\n"
    assert "已完成：CloudFront 分发列举（1 个）\n" in steps


def test_purge_cloud_reports_that_aws_resources_were_skipped(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=False, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "已跳过：缺少 AWS 凭据，未清理 CloudFront、ACM 与 WAF\n" in io.written


def test_purge_cloud_passes_aws_credentials_to_both_listings(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    orphan_arn = "arn:aws:acm:us-east-1:1:certificate/orphan"
    host.cloudfront.acm_certificates = (
        AcmCertificateSummary(
            arn=orphan_arn,
            domain_name="sub.example.com",
            in_use_by=(),
            tags={"easy_x-managed": "true"},
        ),
    )

    io = _FakeIO(
        tty=True,
        lines=[""],
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )
    out_stream, err_stream = StringIO(), StringIO()
    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out_stream,
        stderr=err_stream,
    )
    out, err = out_stream.getvalue(), err_stream.getvalue()

    assert code == 0, err
    assert f"aws:acm:{orphan_arn}" in json.loads(out)["deleted"]
    assert "cloudfront.list" in host.calls.entries
    assert "cloudfront.list_acm" in host.calls.entries
    assert f"cloudfront.delete_acm:{orphan_arn}" in host.calls.entries
    assert host.cloudfront.credentials == [(_AWS_KEY, _AWS_SECRET), (_AWS_KEY, _AWS_SECRET)]
    assert _AWS_KEY not in out
    assert _AWS_SECRET not in out
    assert _AWS_SECRET not in err


def test_purge_cloud_refuses_aws_cleanup_when_the_cli_is_too_old(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudfront.cli_version_error = True
    io = _FakeIO(
        tty=False,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )
    out_stream, err_stream = StringIO(), StringIO()

    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out_stream,
        stderr=err_stream,
    )

    assert code == 6, err_stream.getvalue()
    payload = json.loads(out_stream.getvalue())
    assert any("aws:cli 准备失败" in entry for entry in payload["errors"])
    assert "cloudfront.list" not in host.calls.entries
    assert "cloudfront.delete_orphan_web_acls" not in host.calls.entries


def test_cdn_traffic_sync_records_a_checkpoint(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, out, err = _run(["cdn-traffic-sync", "--json"], host=host)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["transition"] == "none"
    assert payload["blocked"] is False
    assert host.paths.traffic_state_file.exists()

    settled_code, settled_out, settled_err = _run(["status", "--json"], host=host)
    assert settled_code == 0, settled_err
    settled = json.loads(settled_out)["traffic_usage"]
    assert settled["blocked"] is False
    assert settled["enforced"] is True

    host.paths.traffic_state_file.write_text(
        '{"schema_version":1,"period":"2026-05","used_bytes":10,'
        '"last_uplink":0,"last_downlink":0,"blocked":true,"enforced":false}\n',
        encoding="utf-8",
    )
    pending_code, pending_out, pending_err = _run(["status", "--json"], host=host)
    assert pending_code == 0, pending_err
    pending = json.loads(pending_out)["traffic_usage"]
    assert pending["blocked"] is True
    assert pending["enforced"] is False


def test_status_and_cdn_traffic_sync_render_gb_with_the_whole_limit(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(replace(_cloudfront_state(), cdn_traffic_protection_gb=100))
    gib = 1024**3
    host.mangle.downlink_bytes = gib  # 首次采样只建立基线
    assert _run(["cdn-traffic-sync"], host=host)[0] == 0
    host.mangle.downlink_bytes = gib + 3 * gib // 2  # 第二次采样累计 1.50 GB
    code, out, err = _run(["cdn-traffic-sync"], host=host)
    assert code == 0, err
    assert "已用流量：1.50 GB / 100 GB" in out

    status_code, status_out, status_err = _run(["status"], host=host)
    assert status_code == 0, status_err
    assert "本月 CDN 流量：1.50 GB / 100 GB" in status_out


def test_update_core_installs_the_latest_xray_and_pinned_caddy(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, out, err = _run(["update-core", "--arch", "amd64", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["versions"] == ["2.11.9", "26.11.9"]


@pytest.mark.parametrize("protocol", list(ProtocolId))
def test_update_core_accepts_xray_version_on_every_topology(
    tmp_path: Path, protocol: ProtocolId
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_state_for_protocol(protocol))
    # 用非默认稳定版：默认值是 v26.11.9，与假核心的默认返回值撞车就测不出透传。
    code, out, err = _run(
        ["update-core", "--arch", "amd64", "--xray-version", "v25.12.8", "--json"],
        host=host,
    )
    assert code == 0, err
    assert json.loads(out)["versions"] == ["2.11.9", "25.12.8"]
    assert "cores.xray:amd64:v25.12.8" in host.calls.entries


def test_update_core_rejects_a_non_stable_xray_version_before_any_download(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    code, _, err = _run(
        ["update-core", "--arch", "amd64", "--xray-version", "v1.15.0-alpha.17", "--json"],
        host=host,
    )
    assert code == 2, err
    # 版本校验先于两个核心的下载安装：预发布版不得先付一次 Caddy 下载。
    # 替身把带版本的 Xray 安装记成 `cores.xray:<arch>:<version>`，只能按前缀断言。
    assert "cores.caddy:amd64" not in host.calls.entries
    assert all(not entry.startswith("cores.xray:") for entry in host.calls.entries)


def test_upgrade_runs_the_installed_bootstrap_and_points_at_apply(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    script = host.paths.install_dir / "bootstrap.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    code, out, err = _run(["upgrade", "--ref", "v0.5.1", "--json"], host=host)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["ref"] == "v0.5.1"
    assert payload["next"] == ["apply", "apply-cloud"]
    assert f"runner:bash {script} --ref v0.5.1" in host.calls.entries


def test_upgrade_without_a_ref_defers_to_the_bootstrap_default(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    script = host.paths.install_dir / "bootstrap.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    host.runner.bootstrap_stdout = "已安装 easy_x 到 /usr/local/lib/easy_x\n"
    code, out, err = _run(["upgrade"], host=host)
    assert code == 0, err
    assert f"runner:bash {script}" in host.calls.entries
    assert "后续 easy_x 命令已使用新版本" in out
    assert "sudo easy_x apply" in out


def test_upgrade_reports_a_failed_bootstrap(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    script = host.paths.install_dir / "bootstrap.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    host.runner.bootstrap_returncode = 1
    host.runner.bootstrap_stderr = "错误：/usr/local/lib/easy_x 有未提交改动，拒绝覆盖\n"
    code, _, err = _run(["upgrade"], host=host)
    assert code == 5
    assert "拒绝覆盖" in err


def test_upgrade_failure_keeps_the_tail_of_both_streams(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    script = host.paths.install_dir / "bootstrap.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    host.runner.bootstrap_returncode = 1
    host.runner.bootstrap_stderr = "".join(f"progress {index}\n" for index in range(1, 8))
    host.runner.bootstrap_stdout = (
        "mv: cannot move '/usr/local/lib/easy_x': Device or resource busy\n"
    )
    code, _, err = _run(["upgrade"], host=host)
    assert code == 5
    assert "bootstrap.sh 退出码 1" in err
    assert "progress 3" in err and "progress 7" in err
    assert "progress 1" not in err and "progress 2" not in err
    assert "Device or resource busy" in err


def test_upgrade_refuses_when_the_install_dir_lacks_bootstrap(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, _, err = _run(["upgrade"], host=host)
    assert code == 4
    assert "bootstrap.sh" in err
    assert host.calls.entries == []


def test_cleanup_partial_reverts_a_half_install(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(_progress(("ufw_rules",)))
    code, out, err = _run(["cleanup-partial", "--yes", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out)["reverted_steps"] == ["ufw_rules"]


def test_purge_cloud_deletes_scoped_records(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.records = (
        DnsRecord(
            id="rec-1",
            record_type="A",
            name="node.example.com",
            content="203.0.113.10",
            proxied=False,
            ttl=1,
            comment="easy_x-managed",
        ),
    )
    io = _FakeIO(tty=True, lines=[""], env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out_stream, err_stream = StringIO(), StringIO()
    code = main(
        ["purge-cloud", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out_stream,
        stderr=err_stream,
    )
    out, err = out_stream.getvalue(), err_stream.getvalue()
    assert code == 0, err
    assert json.loads(out)["deleted"] == ["cloudflare:dns:node.example.com"]


def test_uninstall_cleans_cloud_then_local_state(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, out, err = _run(
        ["uninstall", "--yes", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert code == 0, err
    payload = json.loads(out)
    assert "cloudflare:ruleset:rs-1" in payload["cloud_deleted"]
    assert payload["reverted_steps"]
    assert not host.paths.state_file.exists()


def test_uninstall_prints_each_cloud_step_as_it_starts_and_finishes(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    io = _FakeIO(
        tty=False,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": _AWS_KEY,
            "EASY_X_AWS_SECRET_ACCESS_KEY": _AWS_SECRET,
        },
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["uninstall", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    steps = [
        message for message in io.written if message.startswith(("开始：", "已完成：", "已跳过："))
    ]
    dns_start = next(
        index
        for index, message in enumerate(steps)
        if message.startswith("开始：清理 Cloudflare DNS 记录")
    )
    assert steps[dns_start + 1] == "已完成：Cloudflare DNS 清理\n"
    # 删除 CloudFront 要禁用 + 等部署，必须先把等待说明打出来再阻塞。
    wait_index = next(
        index
        for index, message in enumerate(steps)
        if message.startswith("开始：禁用并删除 CloudFront 分发 dist-1")
    )
    assert "5-15 分钟" in steps[wait_index]
    assert steps[wait_index + 1].startswith("已完成：CloudFront 分发 dist-1 删除")
    acm_index = next(
        index for index, message in enumerate(steps) if message.startswith("开始：删除 ACM 证书")
    )
    assert "arn:aws:acm:us-east-1:1:certificate/cert-1" in steps[acm_index]
    assert steps[acm_index + 1] == "已完成：ACM 证书删除\n"
    assert steps[acm_index + 2] == "开始：回滚本机配置、单元与证书\n"
    assert steps[-1].startswith("已完成：本机回滚（")


def test_apply_rejects_blocked_and_unblock_together_before_root_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["apply", "--blocked", "--unblock"], host=host, is_root=False)
    assert code == 2
    assert out == ""
    assert "--unblock" in capsys.readouterr().err


def test_uninstall_returns_6_when_cloud_cleanup_errors(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, out, _ = _run(["uninstall", "--yes", "--json"], host=host, env={})
    assert code == 6
    assert json.loads(out)["cloud_errors"]


def test_uninstall_cloudfront_asks_for_aws_and_deletes_the_distribution(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    io = _FakeIO(
        tty=True,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
        lines=[_AWS_KEY],
        secrets=[_AWS_SECRET],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["uninstall", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue()
    payload = json.loads(out.getvalue())
    assert "aws:cloudfront:dist-1" in payload["cloud_deleted"]
    assert "cloudfront.delete:dist-1" in host.calls.entries
    assert not host.paths.state_file.exists()
    assert any("AWS Access Key ID" in label for label in io.written)


def test_uninstall_skips_cloudfront_when_the_key_id_is_left_blank(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    io = _FakeIO(tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}, lines=[""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["uninstall", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 6
    payload = json.loads(out.getvalue())
    assert any("AWS Access Key ID" in label for label in io.written)
    assert not any("AWS Secret" in label for label in io.written)
    assert "cloudfront.delete:dist-1" not in host.calls.entries
    assert any("EASY_X_AWS_ACCESS_KEY_ID" in entry for entry in payload["cloud_errors"])
    assert host.paths.state_file.exists()


def test_uninstall_reality_cloudflare_never_prompts_for_aws_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, prompts = _run_capturing_prompts(
        ["uninstall", "--yes", "--json"],
        host=host,
        tty=True,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    assert code == 0
    assert not any("AWS" in label for label in prompts)


def test_uninstall_returns_8_and_keeps_state_when_a_rollback_step_fails(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, out, err = _run(["uninstall", "--yes"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    assert code == 8, err
    assert "回滚失败（ufw_rules）：ufw 不可用" in out
    assert "已保留 state.json" in out
    assert host.paths.state_file.exists()


def test_apply_cloud_reality_cloudflare_never_prompts_for_aws_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, prompts = _run_capturing_prompts(
        ["apply-cloud", "--json"], host=host, tty=True, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert code == 0
    assert not any("AWS" in label for label in prompts)


def test_apply_cloud_cloudfront_prompts_for_aws_and_converges(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    io = _FakeIO(
        tty=True,
        env={
            "EASY_X_CF_TOKEN": _CF_TOKEN,
            "EASY_X_AWS_ACCESS_KEY_ID": "test-access-key-id",
        },
        secrets=["aws-secret-value"],
    )
    out = StringIO()
    err = StringIO()
    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue()
    assert any("AWS Secret Access Key" in label for label in io.written)


def test_apply_cloud_cloudfront_prompts_for_the_key_id_before_the_secret(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_cloudfront_state())
    io = _FakeIO(
        tty=True,
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
        lines=["prompted-access-key-id"],
        secrets=["aws-secret-value"],
    )
    out = StringIO()
    err = StringIO()
    code = main(
        ["apply-cloud", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue()
    aws_prompts = [entry for entry in io.written if entry.startswith("AWS ")]
    assert aws_prompts[0].startswith("AWS Access Key ID")
    assert aws_prompts[1].startswith("AWS Secret Access Key")
    io.assert_all_lines_consumed()


def test_cleanup_partial_reports_failed_steps_and_keeps_the_cloud_inventory(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="local",
            completed_local_steps=("ufw_rules",),
            retained_cloud_inventory=("aws:cloudfront:E1",),
        )
    )
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 8, err
    assert "回滚失败（ufw_rules）：ufw 不可用" in out
    assert "云端残留（需另行清理）：aws:cloudfront:E1" in out
    assert "sudo easy_x purge-cloud" in out


def test_cleanup_partial_reports_retained_cloud_inventory(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="cloud",
            completed_local_steps=(),
            retained_cloud_inventory=("cloudflare:dns:origin.example.com", "aws:cloudfront:E1"),
        )
    )
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 0, err
    assert "aws:cloudfront:E1" in out
    assert "sudo easy_x purge-cloud" in out
    assert "uninstall" not in out


def test_cleanup_partial_without_local_failures_skips_the_manual_step_hint(
    tmp_path: Path,
) -> None:
    """本机全部回滚成功时只剩云端清单：不得再让用户去看并不存在的“失败步骤”。"""
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="cloud",
            completed_local_steps=(),
            retained_cloud_inventory=("aws:cloudfront:E1",),
        )
    )
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 0, err
    assert "sudo easy_x purge-cloud" in out
    assert "失败步骤" not in out


def test_cleanup_partial_without_cloud_leftovers_skips_the_purge_hint(tmp_path: Path) -> None:
    """只剩本机回滚失败时不该提 purge-cloud：没有云端残留可清。"""
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="local",
            completed_local_steps=("ufw_rules",),
            retained_cloud_inventory=(),
        )
    )
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")
    code, out, err = _run(["cleanup-partial", "--yes"], host=host)
    assert code == 8, err
    assert "失败步骤" in out
    assert "purge-cloud" not in out


def test_install_json_keeps_the_result_when_the_reboot_fails(tmp_path: Path) -> None:
    """重启失败只能在 io 流里报错：stdout 那份安装结果必须已送达且只有一份。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    host.runner.reboot_returncode = 1
    io = _FakeIO(
        tty=True,
        lines=[
            "4",
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "1",  # 收尾菜单：立即重启（该命令会失败）
        ],
        secrets=[_CF_TOKEN, ""],
    )
    out = StringIO()
    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=StringIO(),
    )
    assert code == 5
    payload, end = json.JSONDecoder().raw_decode(out.getvalue())
    # 后面还有剩余字符就说明 stdout 里粘了第二份文档。
    assert out.getvalue()[end:].strip() == ""
    # 安装已经成功：结果不能因为重启失败而消失在 {"error": ...} 后面。
    assert payload["subscription_urls"], payload
    # `install --json` 的 node_uris 与 `show --json` 同形：按用户名映射到节点链接列表。
    assert set(payload["node_uris"]) == {"owner"}
    assert all(uri.startswith("vless://") for uri in payload["node_uris"]["owner"])
    assert [line for line in io.written if line.startswith("错误：") and "重启" in line]


def test_install_json_still_completes_the_reboot_offer(tmp_path: Path) -> None:
    """选「立即重启」且命令成功时：仍是一份完整 JSON，重启与作业确认照旧执行。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    io = _FakeIO(
        tty=True,
        lines=[
            "4",
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "1",  # 收尾菜单：立即重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
    out = StringIO()
    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=StringIO(),
    )
    assert code == 0
    payload, end = json.JSONDecoder().raw_decode(out.getvalue())
    assert out.getvalue()[end:].strip() == ""
    assert payload["subscription_urls"], payload
    # 重启请求与其后的作业队列确认照旧执行，JSON 并没有被挪到它们之后。
    assert "runner:systemctl reboot -i" in host.calls.entries
    assert "runner:systemctl list-jobs --no-legend" in host.calls.entries
    assert not [line for line in io.written if line.startswith("错误：")]


def test_install_json_is_flushed_before_the_reboot_replaces_the_process(tmp_path: Path) -> None:
    """重启成功会带走整个进程：安装结果必须已经落在 reboot 之前的 stdout 里。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    host.runner.reboot_kills_process = True
    io = _FakeIO(
        tty=True,
        lines=[
            "4",
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "1",  # 收尾菜单：立即重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
    out = StringIO()
    with pytest.raises(SystemExit):
        main(
            ["install", "--json"],
            container=host.container,
            is_root=lambda: True,
            io=io,
            stdout=out,
            stderr=StringIO(),
        )
    payload, end = json.JSONDecoder().raw_decode(out.getvalue())
    assert out.getvalue()[end:].strip() == ""
    assert payload["subscription_urls"], payload


def test_probe_log_apply_restores_the_rule(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(["probe-log-apply", "--json"], host=host)
    assert code == 0, err
    assert json.loads(out) == {"restored": True}
    assert "probe_log.ensure_rule" in host.calls.entries


def test_cleanup_partial_json_reports_failed_steps(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_progress(
        InstallProgress(
            schema_version=INSTALL_PROGRESS_SCHEMA_VERSION,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="local",
            completed_local_steps=("ufw_rules",),
            retained_cloud_inventory=("aws:cloudfront:E1",),
        )
    )
    host.firewall.fail_delete = ExternalCommandError("ufw 不可用")

    code, out, err = _run(["cleanup-partial", "--yes", "--json"], host=host)

    assert code == 8, err
    payload = json.loads(out)
    assert payload["retained_cloud_inventory"] == ["aws:cloudfront:E1"]
    assert payload["non_critical_errors"] == [["ufw_rules", "ufw 不可用"]]


def test_edit_sub_rejects_an_invalid_document_without_touching_state(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    install_io = _FakeIO(
        tty=True,
        lines=[
            "4",
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=install_io,
        stdout=StringIO(),
        stderr=StringIO(),
    )
    assert code == 0
    before = host.paths.state_file.read_bytes()
    config = tmp_path / "subscription.json"
    config.write_text(
        json.dumps({"allowedTokens": {"bob": "bob-token-12345"}, "nodes": [{"type": "vless"}]}),
        encoding="utf-8",
    )

    code, _, err = _run(["edit-sub", "--config-file", str(config)], host=host)

    assert code in {2, 4}
    assert err
    assert host.paths.state_file.read_bytes() == before


def test_pure_cloudflare_status_apply_cloud_renew_and_uninstall(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    state = replace(
        _reality_cloudflare_state(),
        protocol=ProtocolId.CLOUDFLARE,
        direct_domain=None,
        direct_node_name=None,
        reality_private_key=None,
        reality_public_key=None,
        reality_short_id=None,
    )
    host.state_store.save_state(state)
    _seed_camouflage(host)

    status_code, status_out, status_err = _run(["status", "--json"], host=host)
    assert status_code == 0, status_err
    status_payload = json.loads(status_out)
    assert status_payload["protocol"] == "cloudflare"
    assert status_payload["traffic_usage"] is None

    apply_code, _, apply_err = _run(["apply", "--json"], host=host)
    assert apply_code == 0, apply_err
    entries = host.calls.entries
    assert entries.index("firewall.assert_unmanaged:443") < entries.index("firewall.delete:443")
    assert entries.index("firewall.delete:443") < entries.index("firewall.verify_allowlist:443")
    assert entries.index("firewall.verify_allowlist:443") < entries.index("probe_log.install")
    assert host.firewall.allow_sources(443) == set(CLOUDFLARE_ORIGIN_IPV4_CIDRS)
    # 目标地址限定规则要靠本机公网 IPv4 判作用域：工作流必须把它透传到底。
    assert set(host.firewall.public_ipv4_calls) == {state.vps_public_ipv4}

    blocked_code, _, blocked_err = _run(["apply", "--blocked"], host=host)
    assert blocked_code == 4
    assert "不使用 CDN 流量保护" in blocked_err

    cloud_code, cloud_out, cloud_err = _run(
        ["apply-cloud", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert cloud_code == 0, cloud_err
    assert json.loads(cloud_out)["cloudflare_zone_id"] == "zone-1"
    assert "cloudflare.upsert:node.example.com" in host.calls.entries
    assert "cloudflare.transform_rule" in host.calls.entries

    renew_code, renew_out, renew_err = _run(
        ["renew-cert", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert renew_code == 0, renew_err
    assert json.loads(renew_out)["lineages"] == ["easy_x"]
    assert host.certbot.domains["easy_x"] == ("node.example.com",)

    uninstall_code, uninstall_out, uninstall_err = _run(
        ["uninstall", "--yes", "--json"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert uninstall_code == 0, uninstall_err
    assert "cloudflare:ruleset:rs-1" in json.loads(uninstall_out)["cloud_deleted"]
    assert not host.paths.state_file.exists()


def test_unexpected_failure_still_honours_json(tmp_path: Path) -> None:
    """兜底分支同样只能暴露异常类型名，但 --json 下必须仍是可解析的 JSON。"""
    host = _Host(tmp_path / "root")
    host.fs.read_error = RuntimeError(f"boom {_OWNER_TOKEN}")

    code, out, err = _run(["status", "--json"], host=host)

    assert code == 1
    assert json.loads(out) == {"error": "内部错误：RuntimeError"}
    assert err == ""
    # 异常文本可能带密钥：兜底分支只回类型名。
    assert _OWNER_TOKEN not in out


def test_json_document_is_marked_before_a_failing_flush(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`flush()` 抛 OSError 时 stdout 上已经有半份文档：失败上报只能走 stderr。

    标记置位晚于 `flush()` 的话，这次失败会再写一份 JSON 文档，解析方按第一份读到成功
    就再也看不到失败。
    """

    class _BrokenFlush(StringIO):
        def flush(self) -> None:
            raise OSError("disk full")

    monkeypatch.setattr(cli_app, "_JSON_DOCUMENT_WRITTEN", False)
    out = _BrokenFlush()
    with pytest.raises(OSError):
        cli_app._write_json(out, {"initialized": True})
    err = StringIO()
    cli_app._report_error(argparse.Namespace(json=True), out, err, "boom")
    assert err.getvalue() == "错误：boom\n"
    assert out.getvalue().count("{") == 1


def _pending_state_host(tmp_path: Path) -> _Host:
    """一台装着 v2 `state.json`（缺 `user_vless_uuids`）的存量主机：pending 迁移态。"""
    host = _Host(tmp_path / "root")
    document = _reality_cloudflare_state().to_json_dict()
    document["schema_version"] = 2
    document.pop("user_vless_uuids")
    host.paths.state_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.state_file.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    return host


def test_show_json_maps_node_uris_per_user_with_their_own_uuid(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())

    code, out, err = _run(["show", "--json"], host=host)

    assert code == 0, err
    payload = json.loads(out)
    assert payload["pending_migration"] is False
    uris = payload["node_uris"]
    assert set(uris) == {"alice", "owner"}
    assert any(_UUID_ALICE in uri for uri in uris["alice"])
    assert all(_UUID_ALICE not in uri for uri in uris["owner"])
    assert any(_UUID_OWNER in uri for uri in uris["owner"])
    assert all(_UUID_OWNER not in uri for uri in uris["alice"])
    assert all(_VLESS_UUID not in uri for uri in [*uris["alice"], *uris["owner"]])

    text_code, text_out, text_err = _run(["show"], host=host)
    assert text_code == 0, text_err
    assert text_out.count("节点（alice）：vless://") == len(uris["alice"])
    assert "尚未执行 sudo easy_x apply" not in text_out


def test_show_flags_a_pending_v2_state_and_keeps_the_shared_legacy_uuid(tmp_path: Path) -> None:
    host = _pending_state_host(tmp_path)

    code, out, err = _run(["show", "--json"], host=host)

    assert code == 0, err
    payload = json.loads(out)
    assert payload["pending_migration"] is True
    uris = payload["node_uris"]
    assert set(uris) == {"alice", "owner"}
    # pending 态本机 Xray 仍用旧的共享 UUID：show 必须与它自洽，不能谎报新 UUID。
    assert len(uris["alice"]) == len(uris["owner"]) > 0
    assert all(_VLESS_UUID in uri for uri in [*uris["alice"], *uris["owner"]])
    assert _UUID_ALICE not in out
    assert _UUID_OWNER not in out

    text_code, text_out, text_err = _run(["show"], host=host)
    assert text_code == 0, text_err
    assert text_out.count("节点（alice）：vless://") == len(uris["alice"])
    assert text_out.count("节点（owner）：vless://") == len(uris["owner"])
    assert "提示：尚未执行 sudo easy_x apply，以下节点仍是旧的共享 UUID" in text_out


@pytest.mark.parametrize("corrupt", [False, True])
def test_status_json_reports_the_user_traffic_ledger_health(tmp_path: Path, corrupt: bool) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    if corrupt:
        host.paths.user_traffic_file.parent.mkdir(parents=True, exist_ok=True)
        host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")

    code, out, err = _run(["status", "--json"], host=host)

    assert code == 0, err
    assert json.loads(out)["user_traffic_corrupt"] is corrupt
    text_code, text_out, text_err = _run(["status"], host=host)
    assert text_code == 0, text_err
    ledger_line = "用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）"
    assert (ledger_line in text_out) is corrupt
    if corrupt:
        # 只读路径不隔离不写盘：损坏的原件留给 user-traffic-sync 或 apply 处理。
        assert host.paths.user_traffic_file.read_text(encoding="utf-8") == "{not json"


def test_users_traffic_json_lists_every_allowed_user_as_zero_without_a_ledger(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())

    code, out, err = _run(["users-traffic", "--json"], host=host)

    assert code == 0, err
    assert json.loads(out) == {
        "period": None,
        "updated_at": None,
        "corrupt": False,
        "users": [
            {
                "username": username,
                "uplink_bytes": 0,
                "downlink_bytes": 0,
                "total_bytes": 0,
                "active": True,
            }
            for username in ("alice", "owner")
        ],
    }
    assert not host.paths.user_traffic_file.exists()
    text_code, text_out, text_err = _run(["users-traffic"], host=host)
    assert text_code == 0, text_err
    assert "周期：尚无数据" in text_out
    assert "更新：-" in text_out
    assert "尚无用户流量记录，等待 user-traffic-sync 或 60 秒定时器采样" in text_out
    assert "alice：上行 0.00 GB / 下行 0.00 GB / 合计 0.00 GB（在用）" in text_out


def test_users_traffic_reports_a_corrupt_ledger_without_touching_it(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.paths.user_traffic_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")

    code, out, err = _run(["users-traffic", "--json"], host=host)

    assert code == 0, err
    payload = json.loads(out)
    assert payload["corrupt"] is True
    assert payload["period"] is None
    assert [row["username"] for row in payload["users"]] == ["alice", "owner"]
    assert host.paths.user_traffic_file.read_text(encoding="utf-8") == "{not json"
    assert not host.paths.user_traffic_file.with_name("user-traffic.json.invalid").exists()
    text_code, text_out, text_err = _run(["users-traffic"], host=host)
    assert text_code == 0, text_err
    assert "周期：尚无数据" in text_out
    assert "用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）" in text_out


def test_user_traffic_sync_json_samples_and_persists_the_ledger(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.runner.user_counters = {"alice": (1000, 2000)}

    code, out, err = _run(["user-traffic-sync", "--json"], host=host)

    assert code == 0, err
    payload = json.loads(out)
    assert re.fullmatch(r"\d{4}-\d{2}", str(payload["period"]))
    assert payload["updated_at"] is not None
    assert payload["corrupt"] is False
    assert payload["users"] == [
        {
            "username": "alice",
            "uplink_bytes": 1000,
            "downlink_bytes": 2000,
            "total_bytes": 3000,
            "active": True,
        },
        {
            "username": "owner",
            "uplink_bytes": 0,
            "downlink_bytes": 0,
            "total_bytes": 0,
            "active": True,
        },
    ]
    # JSON 输出绝不暴露任何个人 UUID；UUID 只落在 0600 的账本里。
    assert _UUID_ALICE not in out
    assert _UUID_OWNER not in out
    ledger = json.loads(host.paths.user_traffic_file.read_text(encoding="utf-8"))
    assert ledger["schema_version"] == 1
    assert ledger["period"] == payload["period"]
    assert ledger["xray_invocation_id"] == host.runner.invocation_id
    assert ledger["users"]["alice"]["uuid"] == _UUID_ALICE
    assert ledger["users"]["alice"]["last_uplink"] == 1000
    assert ledger["users"]["owner"]["uuid"] == _UUID_OWNER

    host.runner.user_counters = {"alice": (1500, 2600)}
    second_code, second_out, second_err = _run(["user-traffic-sync", "--json"], host=host)
    assert second_code == 0, second_err
    rows = {row["username"]: row for row in json.loads(second_out)["users"]}
    assert rows["alice"]["uplink_bytes"] == 1500
    assert rows["alice"]["downlink_bytes"] == 2600
    assert rows["alice"]["total_bytes"] == 4100
    text_code, text_out, text_err = _run(["users-traffic"], host=host)
    assert text_code == 0, text_err
    assert f"周期：{payload['period']}" in text_out
    assert f"更新：{payload['updated_at']}" in text_out
    assert "alice：上行 0.00 GB / 下行 0.00 GB / 合计 0.00 GB（在用）" in text_out


def test_users_traffic_text_renders_gb_with_two_decimals(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    gib = 1024**3
    host.runner.user_counters = {
        "alice": (3 * gib // 2, 2 * gib),  # 1.50 GB / 2.00 GB
        "owner": (161061274, 0),  # 0.15 GB：不足 1 GB 也用两位小数
    }

    code, out, err = _run(["user-traffic-sync"], host=host)

    assert code == 0, err
    assert "alice：上行 1.50 GB / 下行 2.00 GB / 合计 3.50 GB（在用）" in out
    assert "owner：上行 0.15 GB / 下行 0.00 GB / 合计 0.15 GB（在用）" in out
    # --json 与账本仍是原始字节，不做浮点换算。
    json_code, json_out, json_err = _run(["users-traffic", "--json"], host=host)
    assert json_code == 0, json_err
    rows = {row["username"]: row for row in json.loads(json_out)["users"]}
    assert rows["alice"]["total_bytes"] == 3 * gib + gib // 2
    assert rows["owner"]["uplink_bytes"] == 161061274


def test_user_traffic_sync_json_quarantines_a_corrupt_ledger_fail_open(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    host.paths.user_traffic_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.user_traffic_file.write_text("{not json", encoding="utf-8")
    host.runner.user_counters = {"alice": (7, 9)}

    code, out, err = _run(["user-traffic-sync", "--json"], host=host)

    assert code == 0, err
    payload = json.loads(out)
    assert payload["corrupt"] is True
    # fail-open：损坏账本被隔离，按当前读数重新锚定，已丢字节不追认。
    assert [row["total_bytes"] for row in payload["users"]] == [0, 0]
    invalid = host.paths.user_traffic_file.with_name("user-traffic.json.invalid")
    assert invalid.read_text(encoding="utf-8") == "{not json"
    rebuilt = json.loads(host.paths.user_traffic_file.read_text(encoding="utf-8"))
    assert rebuilt["users"]["alice"]["last_uplink"] == 7
    assert rebuilt["users"]["alice"]["uplink_bytes"] == 0
