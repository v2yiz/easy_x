"""Tests split from test_phase1_contracts.py."""

import dataclasses
import json

import pytest

from easy_x.domain.errors import StateError
from easy_x.domain.models import (
    InstallIdentity,
    InstallProgress,
)
from easy_x.domain.topology import ProtocolId
from tests.domain.support import (
    _UUID_REALITY,
    _identity_payload,
    _progress_payload,
)


def test_install_identity_json_round_trip() -> None:
    payload = _identity_payload()
    identity = InstallIdentity.from_json_dict(payload)
    dumped = identity.to_json_dict()
    assert dumped == payload
    assert json.loads(json.dumps(dumped)) == dumped
    assert InstallIdentity.from_json_dict(dumped) == identity


def test_install_identity_rejects_unknown_key() -> None:
    payload = _identity_payload()
    payload["bogus"] = "x"
    with pytest.raises(StateError):
        InstallIdentity.from_json_dict(payload)


@pytest.mark.parametrize("protocol", ["wireguard", ""])
def test_install_identity_rejects_bad_protocol(protocol: str) -> None:
    payload = _identity_payload()
    payload["protocol"] = protocol
    with pytest.raises(StateError):
        InstallIdentity.from_json_dict(payload)


def test_install_identity_declares_no_secret_fields() -> None:
    for field in dataclasses.fields(InstallIdentity):
        assert "SecretStr" not in str(field.type)
        assert not any(
            word in field.name for word in ("secret", "private", "password", "token")
        )


def test_install_progress_json_round_trip() -> None:
    payload = _progress_payload()
    progress = InstallProgress.from_json_dict(payload)
    dumped = progress.to_json_dict()
    assert dumped["schema_version"] == 1
    assert dumped["completed_local_steps"] == ["ssh", "ufw"]
    assert json.loads(json.dumps(dumped))["completed_local_steps"] == ["ssh", "ufw"]
    assert InstallProgress.from_json_dict(dumped) == progress


@pytest.mark.parametrize("schema_version", [2, True])
def test_install_progress_rejects_bad_schema_version(schema_version: object) -> None:
    payload = _progress_payload()
    payload["schema_version"] = schema_version
    with pytest.raises(StateError):
        InstallProgress.from_json_dict(payload)


def test_install_progress_rejects_unknown_key() -> None:
    payload = _progress_payload()
    payload["bogus"] = 1
    with pytest.raises(StateError):
        InstallProgress.from_json_dict(payload)


def test_install_progress_rejects_bad_protocol() -> None:
    payload = _progress_payload()
    payload["protocol"] = "wireguard"
    with pytest.raises(StateError, match="wireguard"):
        InstallProgress.from_json_dict(payload)


def test_install_identity_round_trips_cloudfront_domains() -> None:
    identity = InstallIdentity(
        protocol=ProtocolId.REALITY_CLOUDFRONT,
        cf_zone="example.com",
        cf_node_domain="node.example.com",
        vless_uuid=_UUID_REALITY,
        vless_path="/edge",
        direct_domain="direct.example.com",
        reality_short_id="abcd1234",
        subscription_domain="sub.example.com",
        cf_origin_domain="origin.example.com",
    )
    assert InstallIdentity.from_json_dict(identity.to_json_dict()) == identity


def test_install_identity_reads_a_legacy_document_without_cloudfront_fields() -> None:
    legacy = {
        "protocol": "reality-cloudfront",
        "cf_zone": "example.com",
        "cf_node_domain": "node.example.com",
        "vless_uuid": _UUID_REALITY,
        "vless_path": "/edge",
        "direct_domain": "direct.example.com",
        "reality_short_id": "abcd1234",
    }
    identity = InstallIdentity.from_json_dict(legacy)
    assert identity.subscription_domain is None
    assert identity.cf_origin_domain is None


def test_install_identity_rejects_cloudfront_fields_for_reality_cloudflare() -> None:
    with pytest.raises(StateError):
        InstallIdentity(
            protocol=ProtocolId.REALITY_CLOUDFLARE,
            cf_zone="example.com",
            cf_node_domain="node.example.com",
            vless_uuid=_UUID_REALITY,
            vless_path="/edge",
            direct_domain="direct.example.com",
            subscription_domain="sub.example.com",
        )
