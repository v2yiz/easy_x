"""Tests split from test_workflows_e2e.py."""

from pathlib import Path

import pytest

from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
)
from easy_x.domain.errors import (
    StateError,
    ValidationError,
)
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
from easy_x.workflows import (
    cloud_purge,
)
from tests.workflows.support import (
    _AWS_KEY,
    _AWS_SECRET,
    _CF_TOKEN,
    _Host,
    _install,
    _progress,
)


def test_purge_cloud_only_deletes_owned_records(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudflare.records["manual.example.com"] = DnsRecord(
        id="rec-manual",
        record_type="A",
        name="manual.example.com",
        content="203.0.113.99",
        proxied=False,
        ttl=1,
        comment="user owned",
    )
    host.state_store.remove_state()
    host.cloudfront.calls.clear()
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com", "origin.example.com"),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.errors == ()
    assert "cloudflare:dns:origin.example.com" in report.deleted
    assert "cloudflare:dns:sub.example.com" in report.deleted
    assert "cloudflare:dns:manual.example.com" not in report.deleted
    assert any(entry.startswith("aws:cloudfront:") for entry in report.deleted)
    assert host.cloudflare.calls[0] == "verify:example.com"
    # purge-cloud 同样只保下限，CLI 准备先于任何 AWS 业务调用。
    assert host.cloudfront.calls[0] == "ensure_cli_version:False"


def test_purge_cloud_ignores_other_distributions_in_the_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    unrelated = CloudFrontDistribution(
        distribution_id="EOTHER123",
        domain_name="dother.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("other.example.com",),
        origin_domain="other-origin.example.com",
        acm_certificate_arn="arn:acm:other.example.com",
    )
    host.cloudfront.distributions[unrelated.distribution_id] = unrelated
    host.state_store.remove_state()

    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert report.errors == ()
    assert "aws:cloudfront:EOTHER123" not in report.deleted
    assert "arn:acm:other.example.com" not in host.cloudfront.deleted
    assert unrelated.distribution_id in host.cloudfront.distributions
    assert "cloudflare:dns:origin.example.com" not in report.deleted
    assert "cloudflare:dns:sub.example.com" in report.deleted


def test_purge_cloud_skips_unowned_cloudfront_distributions(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudfront.distributions["EUSER123"] = CloudFrontDistribution(
        distribution_id="EUSER123",
        domain_name="duser.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("sub.example.com",),
        origin_domain="origin.example.com",
        acm_certificate_arn="arn:acm:sub.example.com",
        comment="user-created-distribution",
    )
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert report.deleted == ()
    assert "EUSER123" in host.cloudfront.distributions


def test_purge_cloud_enforces_state_progress_and_shared_acm_guards(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    with pytest.raises(StateError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )
    host.state_store.remove_state()
    host.state_store.save_progress(
        InstallProgress(
            schema_version=1,
            protocol=ProtocolId.REALITY_CLOUDFRONT,
            stage="cloud",
            completed_local_steps=(),
            retained_cloud_inventory=(),
        )
    )
    with pytest.raises(StateError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )
    host.state_store.remove_progress()
    with pytest.raises(ValidationError):
        cloud_purge.run_purge_cloud(
            host.container,
            zone_name="_bad.example.com",
            cf_token=SecretStr(_CF_TOKEN),
        )

    shared_arn = "arn:aws:acm:us-east-1:1:certificate/shared"
    host.cloudfront.distributions["EOWNED"] = CloudFrontDistribution(
        distribution_id="EOWNED",
        domain_name="downed.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("sub.example.com",),
        origin_domain="origin.example.com",
        acm_certificate_arn=shared_arn,
        comment=CF_MANAGED_COMMENT,
    )
    host.cloudfront.distributions["EOTHER"] = CloudFrontDistribution(
        distribution_id="EOTHER",
        domain_name="dother.cloudfront.net",
        status="Deployed",
        enabled=True,
        aliases=("other.example.com",),
        origin_domain="other-origin.example.com",
        acm_certificate_arn=shared_arn,
        comment="other-app",
    )
    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        target_domains=("sub.example.com",),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert "aws:cloudfront:EOWNED" in report.deleted
    assert f"aws:acm:{shared_arn}" not in report.deleted


def test_purge_cloud_reports_missing_aws_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    report = cloud_purge.run_purge_cloud(
        host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
    )
    assert any("缺 AWS 凭据" in entry for entry in report.skipped)


def test_purge_cloud_refuses_while_install_progress_exists(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.state_store.save_progress(_progress(ProtocolId.REALITY_CLOUDFRONT, ()))
    with pytest.raises(StateError, match="install-progress.json"):
        cloud_purge.run_purge_cloud(
            host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
        )


def test_purge_cloud_removes_tagged_orphan_certificates(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    host.state_store.remove_cf_token()
    orphan = AcmCertificateSummary(
        arn="arn:acm:orphan",
        domain_name="sub.example.com",
        in_use_by=(),
        tags={"easy_x-managed": "true"},
    )
    host.cloudfront.distributions.clear()
    host.cloudfront.list_acm_certificates = lambda *args: (orphan,)  # type: ignore[method-assign]

    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        cf_token=SecretStr(_CF_TOKEN),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert "aws:acm:arn:acm:orphan" in report.deleted
    assert report.errors == ()


def test_purge_cloud_skips_transform_rules_when_the_token_lacks_permission(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    host.cloudflare.failures.add("transform_rules")

    report = cloud_purge.run_purge_cloud(
        host.container, zone_name="example.com", cf_token=SecretStr(_CF_TOKEN)
    )

    assert report.errors == ()
    assert any("Transform Rules" in entry for entry in report.skipped)


def test_purge_cloud_all_zones_lists_zones_instead_of_looking_one_up(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.state_store.remove_state()
    host.cloudflare.calls.clear()

    report = cloud_purge.run_purge_cloud(
        host.container,
        cf_token=SecretStr(_CF_TOKEN),
        all_zones=True,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert report.errors == ()
    assert host.cloudflare.calls[0] == "list_zones"
    assert "cloudflare:dns:sub.example.com" in report.deleted
    assert any(entry.startswith("aws:cloudfront:") for entry in report.deleted)


def test_purge_cloud_requires_exactly_one_scope(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with pytest.raises(ValidationError):
        cloud_purge.run_purge_cloud(host.container, cf_token=SecretStr(_CF_TOKEN))
    with pytest.raises(ValidationError):
        cloud_purge.run_purge_cloud(
            host.container,
            cf_token=SecretStr(_CF_TOKEN),
            zone_name="example.com",
            all_zones=True,
        )
    with pytest.raises(ValidationError):
        cloud_purge.run_purge_cloud(
            host.container,
            cf_token=SecretStr(_CF_TOKEN),
            all_zones=True,
            target_domains=("sub.example.com",),
        )


def test_purge_cloud_skips_aws_cleanup_when_the_cli_is_too_old(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudfront.failures.add("cli_version")

    report = cloud_purge.run_purge_cloud(
        host.container,
        cf_token=SecretStr(_CF_TOKEN),
        zone_name="example.com",
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert any(entry.startswith("aws:cli 准备失败") for entry in report.errors)
    assert report.deleted == ()
    assert "list_distributions" not in host.cloudfront.calls
    assert "delete_orphan_web_acls" not in host.cloudfront.calls


def test_purge_cloud_treats_a_denied_waf_listing_as_skipped(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.cloudfront.failures.add("waf_denied")
    steps: list[str] = []

    report = cloud_purge.run_purge_cloud(
        host.container,
        cf_token=SecretStr(_CF_TOKEN),
        zone_name="example.com",
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
        on_step=steps.append,
    )

    assert report.errors == ()
    assert any("wafv2" in entry for entry in report.skipped)
    assert "已跳过：缺少 wafv2 权限，未清理受管 WAF Web ACL" in steps


def test_purge_cloud_records_orphan_web_acls_and_partial_errors(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    acl_ok = "arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-sub-example-com/id-1"
    acl_err = "aws:wafv2:arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-sub/id-2 清理失败：denied"
    host.cloudfront.orphan_web_acls = (acl_ok,)
    host.cloudfront.orphan_web_acl_errors = (acl_err,)
    steps: list[str] = []

    report = cloud_purge.run_purge_cloud(
        host.container,
        zone_name="example.com",
        target_domains=("sub.example.com",),
        cf_token=SecretStr(_CF_TOKEN),
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
        on_step=steps.append,
    )

    assert host.cloudfront.orphan_waf_scopes == [("sub.example.com",)]
    assert f"aws:wafv2:{acl_ok}" in report.deleted
    assert report.errors == (acl_err,)
    assert "已完成：受管 WAF Web ACL 清理" not in steps


def test_uninstall_keeps_state_when_orphan_waf_cleanup_fails(tmp_path: Path) -> None:
    from easy_x.workflows import uninstall

    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    acl_err = "aws:wafv2:arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-sub/id-1 清理失败：denied"
    host.cloudfront.orphan_web_acl_errors = (acl_err,)

    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    assert host.cloudfront.orphan_waf_scopes == [("sub.example.com",)]
    assert acl_err in report.cloud_errors
    assert host.paths.state_file.exists()

    # 顶层 delete_orphan_web_acls 抛错同样会记录 aws:wafv2 失败并保留 state.json。
    host.cloudfront.orphan_web_acl_errors = ()
    host.cloudfront.failures.add("waf")
    failed = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert any(entry.startswith("aws:wafv2 清理失败") for entry in failed.cloud_errors)
    assert host.paths.state_file.exists()

    # AWS CLI 版本不足时跳过 AWS 资源清理并保留 state.json 供补齐后重试。
    host.cloudfront.failures.clear()
    host.cloudfront.failures.add("cli_version")
    stale = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )
    assert any(entry.startswith("aws:cli 准备失败") for entry in stale.cloud_errors)
    assert host.paths.state_file.exists()


def test_uninstall_treats_a_denied_waf_listing_as_skipped(tmp_path: Path) -> None:
    from easy_x.workflows import uninstall

    host = _Host(tmp_path)
    _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.cloudfront.failures.add("waf_denied")

    report = uninstall.run_uninstall(
        host.container,
        aws_access_key_id=_AWS_KEY,
        aws_secret_access_key=SecretStr(_AWS_SECRET),
    )

    # 缺 wafv2 权限不得阻塞卸载：不记 error、state.json 正常删除，事后用 purge-cloud 清。
    assert report.cloud_errors == ()
    assert not host.paths.state_file.exists()
    assert "delete_orphan_web_acls" in host.cloudfront.calls
    assert any(entry.startswith("aws:cloudfront:") for entry in report.cloud_deleted)
