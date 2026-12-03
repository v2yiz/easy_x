"""Lifecycle tests for mode 4: apply, show and apply-cloud. """

import base64
from pathlib import Path

import pytest

from easy_x.domain.constants import GCORE_ACME_NS_RECORDS
from easy_x.domain.errors import CloudApiError, ValidationError, VerificationError
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import lifecycle
from tests.workflows.support import (
    _ACCOUNT_CNAME,
    _GCORE_TOKEN,
    _external_node_document,
    _Host,
    _install,
)

_GEOFEED = "\n".join(f"198.51.{100 + index}.0/24,HK,,," for index in range(8))


def _install_with_pool(tmp_path: Path) -> _Host:
    host = _Host(tmp_path)
    host.gcore.geofeed_csv = _GEOFEED
    host.gcore.origin_ipv4_cidrs = ("198.51.0.0/16",)
    _install(host, ProtocolId.REALITY_GCORE)
    return host


def test_apply_local_keeps_every_preferred_node(tmp_path: Path) -> None:
    host = _install_with_pool(tmp_path)

    lifecycle.apply_local(host.container)

    products = base64.b64decode(
        (host.paths.subscription_dir / "base64.txt").read_text(encoding="utf-8")
    ).decode("utf-8")
    assert len(products.splitlines()) == 7
    mihomo = (host.paths.subscription_dir / "mihomo.yaml").read_text(encoding="utf-8")
    assert "CDN-AUTO" in mihomo
    for carrier in ("电信", "联通", "移动"):
        for slot in (1, 2):
            assert f"edge{carrier}{slot}" in mihomo


def test_show_lists_all_preferred_endpoints(tmp_path: Path) -> None:
    host = _install_with_pool(tmp_path)

    summary = lifecycle.get_show_info(host.container)

    assert len(summary.node_uris) == 7
    assert sum("node.example.com" in uri for uri in summary.node_uris) == 6


def test_edit_subscription_keeps_the_preferred_nodes(tmp_path: Path) -> None:
    host = _install_with_pool(tmp_path)

    lifecycle.edit_subscription(host.container, _external_node_document())

    mihomo = (host.paths.subscription_dir / "mihomo.yaml").read_text(encoding="utf-8")
    for carrier in ("电信", "联通", "移动"):
        for slot in (1, 2):
            assert f"edge{carrier}{slot}" in mihomo


def test_edit_subscription_rejects_an_external_node_named_like_a_preferred_node(
    tmp_path: Path,
) -> None:
    host = _install_with_pool(tmp_path)
    document = _external_node_document()
    nodes = document["nodes"]
    assert isinstance(nodes, list)
    nodes[0]["name"] = "edge电信1"

    with pytest.raises(ValidationError) as raised:
        lifecycle.edit_subscription(host.container, document)

    # 模式 4 动态渲染的 CDN<运营商><槽位> 节点名也必须参与重名校验，
    # 否则 Mihomo 会直接报重复 proxy。
    assert "edge电信1" in str(raised.value)


def test_show_falls_back_to_one_node_without_cache(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)

    summary = lifecycle.get_show_info(host.container)

    assert len(summary.node_uris) == 2


def test_apply_cloud_gcore_converges_the_cname_and_verifies_public(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.cloudflare.calls.clear()
    host.http.calls.clear()

    state = lifecycle.apply_cloud(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    assert state.gcore_cdn_cname == _ACCOUNT_CNAME
    assert state.gcore_edge_cert_id == 9001
    record = host.cloudflare.records["node.example.com"]
    assert record.record_type == "CNAME"
    assert record.content == _ACCOUNT_CNAME
    assert host.cloudflare.records["origin.example.com"].record_type == "A"
    public_probes = [
        headers
        for url, headers in host.http.calls
        if url.startswith("https://node.example.com/subscribe")
    ]
    assert public_probes and all(headers is None for headers in public_probes)


def test_apply_cloud_falls_back_to_the_default_ns_when_the_dns_read_is_forbidden(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.cloudflare.ns_delegations.clear()
    # 只有 CDN 权限的 Token 读 /dns/v2/platform/info 会直接 403。
    host.gcore.dns_nameservers_error = CloudApiError(
        "gcore GET /dns/v2/platform/info returned http 403"
    )

    lifecycle.apply_cloud(host.container, gcore_api_token=SecretStr(_GCORE_TOKEN))

    # install 早就有这个兜底：apply-cloud 不能因为一次 NS 读取失败就整体中止。
    assert host.cloudflare.ns_delegations == [
        ("_acme-challenge.node.example.com", GCORE_ACME_NS_RECORDS)
    ]


def test_apply_cloud_waits_for_a_pending_edge_certificate(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.gcore.cert_status_plan = ["PENDING"]
    host.gcore.calls.clear()
    host.gcore.waits.clear()

    state = lifecycle.apply_cloud(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    # 证书还在 PENDING 时必须等到 ACTIVE 再做公网验收，而不是直接探活。
    assert host.gcore.waits == [9001]
    assert host.gcore.retries == []
    assert state.gcore_edge_cert_id == 9001


def test_apply_cloud_remediates_a_failed_edge_certificate(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.gcore.cert_status_plan = ["FAILED"]
    host.gcore.calls.clear()
    host.gcore.waits.clear()

    state = lifecycle.apply_cloud(
        host.container, gcore_api_token=SecretStr(_GCORE_TOKEN)
    )

    # FAILED 先补救签发（force-retry/reissue），再等就绪，最后才验收公网。
    assert host.gcore.retries == [9001]
    assert host.gcore.waits == [9001]
    assert state.gcore_edge_cert_id == 9001


def test_apply_cloud_refuses_to_force_retry_a_cancelled_certificate(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.gcore.cert_status_plan = ["CANCELLED"]
    host.gcore.calls.clear()
    host.gcore.waits.clear()

    with pytest.raises(CloudApiError) as raised:
        lifecycle.apply_cloud(host.container, gcore_api_token=SecretStr(_GCORE_TOKEN))

    # CANCELLED/FORBIDDEN 不再 force-retry（Gcore 会直接 400）。
    assert "CANCELLED" in str(raised.value)
    assert host.gcore.retries == []


def test_apply_cloud_fails_when_the_edge_never_becomes_ready(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.gcore.cert_status_plan = ["PENDING"]
    host.gcore.ready = False

    with pytest.raises(VerificationError) as raised:
        lifecycle.apply_cloud(host.container, gcore_api_token=SecretStr(_GCORE_TOKEN))

    message = str(raised.value)
    assert "cert=PENDING" in message
    assert "apply-cloud" in message
