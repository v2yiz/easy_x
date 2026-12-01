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
