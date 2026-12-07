"""Tests split from test_workflows_e2e.py."""

from pathlib import Path

from easy_x.domain.models import (
    SecretStr,
)
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import (
    lifecycle,
)
from tests.workflows.support import (
    _AWS_KEY,
    _AWS_SECRET,
    _Host,
    _install,
)


def test_reality_topologies_upsert_the_direct_domain_record(tmp_path: Path) -> None:
    for name, protocol in (
        ("reality-cloudfront", ProtocolId.REALITY_CLOUDFRONT),
        ("reality-cloudflare", ProtocolId.REALITY_CLOUDFLARE),
    ):
        host = _Host(tmp_path / name)
        _install(host, protocol)
        record = host.cloudflare.records["direct.example.com"]
        assert record.record_type == "A"
        assert record.proxied is False
        assert record.content == "203.0.113.10"

        host.cloudflare.calls.clear()
        if protocol is ProtocolId.REALITY_CLOUDFRONT:
            lifecycle.apply_cloud(
                host.container,
                aws_access_key_id=_AWS_KEY,
                aws_secret_access_key=SecretStr(_AWS_SECRET),
            )
        else:
            lifecycle.apply_cloud(host.container)
        assert "upsert:direct.example.com" in host.cloudflare.calls


def test_direct_domain_record_is_not_upserted_twice_when_it_matches_the_origin(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    _install(
        host,
        ProtocolId.REALITY_CLOUDFRONT,
        cf_origin_domain="direct.example.com",
    )
    assert host.cloudflare.calls.count("upsert:direct.example.com") == 1
