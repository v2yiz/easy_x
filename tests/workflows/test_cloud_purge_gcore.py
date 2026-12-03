"""Stateless ``purge-cloud`` tests for Gcore resources and DNS traces."""

from pathlib import Path

from easy_x.domain.constants import CF_MANAGED_COMMENT
from easy_x.domain.models import SecretStr
from easy_x.domain.topology import ProtocolId
from easy_x.ports.cloud import DnsRecord, GcoreCdnResource, GcoreOriginGroup
from easy_x.workflows import cloud_purge
from tests.workflows.support import _CF_TOKEN, _GCORE_TOKEN, _Host, _install


def test_detect_gcore_dns_traces_matches_ns_and_cname() -> None:
    records = (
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
            content="cl-test.gcdn.co",
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
        DnsRecord(
            id="rec-unrelated",
            record_type="A",
            name="other.example.com",
            content="203.0.113.9",
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
    )

    traces = cloud_purge.detect_gcore_dns_traces(records, ("example.com",))

    assert traces == ("_acme-challenge.node.example.com", "node.example.com")


def test_detect_gcore_dns_traces_accepts_any_gcore_nameserver_suffix() -> None:
    records = (
        DnsRecord(
            id="rec-ns",
            record_type="NS",
            name="_acme-challenge.node.example.com",
            content="ns3.acme.gcore.com.",
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
        DnsRecord(
            id="rec-other-ns",
            record_type="NS",
            name="_acme-challenge.other.example.com",
            content="ns1.example.net",
            proxied=False,
            ttl=1,
            comment=CF_MANAGED_COMMENT,
        ),
    )

    traces = cloud_purge.detect_gcore_dns_traces(records, ("example.com",))

    # 账号实际用的 Gcore NS 不必是默认那两条：按名字后缀识别才不会漏掉清理。
    assert traces == ("_acme-challenge.node.example.com",)


def test_purge_gcore_resources_only_deletes_in_scope(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    outsider = GcoreCdnResource(
        resource_id=7777,
        user_cname="outside.example.net",
        account_cname="cl-other.gcdn.co",
        origin_group_id=888,
        status="active",
        ssl_enabled=True,
        ssl_data=5555,
        origin_header_present=True,
    )
    host.gcore.resources[outsider.resource_id] = outsider
    host.gcore.origin_groups[888] = GcoreOriginGroup(
        group_id=888, name="other", origin_domain="outside.example.net"
    )
    host.gcore.issued_certs.add(5555)
    deleted: list[str] = []
    errors: list[str] = []

    cloud_purge.purge_gcore_resources(
        host.container,
        SecretStr(_GCORE_TOKEN),
        ("node.example.com",),
        deleted=deleted,
        errors=errors,
    )

    assert errors == []
    assert "gcore:cdn_resource:4242" in deleted
    assert "gcore:cdn_resource:7777" not in deleted
    assert outsider.resource_id in host.gcore.resources


def test_purge_gcore_resources_continues_after_a_404_cdn_resource(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    # CDN 资源已在控制台被提前删掉（DELETE 返 404），证书与源站组仍在。
    host.gcore.already_deleted_resources.add(4242)
    deleted: list[str] = []
    errors: list[str] = []

    cloud_purge.purge_gcore_resources(
        host.container,
        SecretStr(_GCORE_TOKEN),
        ("node.example.com",),
        deleted=deleted,
        errors=errors,
    )

    assert errors == []
    assert "gcore:cdn_resource:4242" in deleted
    assert "gcore:edge_cert:9001" in deleted
    assert "gcore:origin_group:101" in deleted
    assert 9001 not in host.gcore.issued_certs
    assert 101 not in host.gcore.origin_groups


def test_purge_cloud_without_token_reports_gcore_traces(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.cloudflare.records["_acme-challenge.node.example.com"] = DnsRecord(
        id="rec-ns",
        record_type="NS",
        name="_acme-challenge.node.example.com",
        content="ns1.gcorelabs.net",
        proxied=False,
        ttl=1,
        comment=CF_MANAGED_COMMENT,
    )
    host.state_store.remove_state()

    report = cloud_purge.run_purge_cloud(
        host.container,
        cf_token=SecretStr(_CF_TOKEN),
        zone_name="example.com",
        target_domains=("node.example.com",),
    )

    assert any("EASY_X_GCORE_API_TOKEN" in error for error in report.errors)
    assert any("_acme-challenge.node.example.com" in error for error in report.errors)


def test_purge_cloud_without_gcore_traces_skips_cleanly(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY)
    host.state_store.remove_state()

    report = cloud_purge.run_purge_cloud(
        host.container, cf_token=SecretStr(_CF_TOKEN), zone_name="example.com"
    )

    assert report.errors == ()
    assert any("gcore" in entry for entry in report.skipped)


def test_purge_cloud_with_a_token_deletes_scoped_gcore_resources(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_GCORE)
    host.state_store.remove_state()

    report = cloud_purge.run_purge_cloud(
        host.container,
        cf_token=SecretStr(_CF_TOKEN),
        zone_name="example.com",
        target_domains=("node.example.com",),
        gcore_api_token=SecretStr(_GCORE_TOKEN),
    )

    assert report.errors == ()
    assert "gcore:cdn_resource:4242" in report.deleted
    assert 4242 not in host.gcore.resources
