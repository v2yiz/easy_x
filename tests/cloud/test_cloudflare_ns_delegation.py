"""Contract tests for the Cloudflare NS delegation path used by the Gcore edge certificate."""

import json
from collections.abc import Mapping

import pytest

from easy_x.adapters.cloudflare import CloudflareAdapter
from easy_x.domain.constants import CF_MANAGED_COMMENT, GCORE_ACME_NS_RECORDS
from easy_x.domain.errors import ValidationError
from easy_x.ports.cloud import CloudflareGateway, DnsRecord
from easy_x.ports.system import HttpResponse
from tests.cloud.support import (
    _CF_TOKEN,
    _cf_success,
    _cf_url,
    _dns_payload,
    _dns_records_url,
    _FakeHttpClient,
)

_ZONE_ID = "zone-1"

_ACME_NAME = "_acme-challenge.sub.example.com"

_USER_NAMESERVER = "ns1.user-dns.example"

_MANAGED_NAMESERVER, _MISSING_NAMESERVER = GCORE_ACME_NS_RECORDS


def _ns_record(
    record_id: str, content: str, *, comment: str = CF_MANAGED_COMMENT
) -> dict[str, object]:
    return _dns_payload(
        record_id,
        name=_ACME_NAME,
        record_type="NS",
        content=content,
        proxied=False,
        comment=comment,
    )


def _adapter(
    responses: Mapping[tuple[str, str], HttpResponse],
) -> tuple[CloudflareAdapter, _FakeHttpClient]:
    http = _FakeHttpClient(responses)
    return CloudflareAdapter(http), http


def test_cloudflare_adapter_satisfies_the_gateway_contract() -> None:
    adapter, _ = _adapter({})
    gateway: CloudflareGateway = adapter
    assert gateway is adapter


def test_ensure_ns_delegation_creates_only_the_missing_managed_records() -> None:
    adapter, http = _adapter(
        {
            (
                "GET",
                _dns_records_url(_ZONE_ID, name=_ACME_NAME, record_type="NS"),
            ): _cf_success(
                [
                    _ns_record("rec-user", _USER_NAMESERVER, comment=""),
                    _ns_record("rec-managed", _MANAGED_NAMESERVER),
                ]
            ),
            ("POST", _cf_url(f"/zones/{_ZONE_ID}/dns_records")): _cf_success(
                _ns_record("rec-created", _MISSING_NAMESERVER)
            ),
        }
    )
    ensured = adapter.ensure_ns_delegation(
        _CF_TOKEN, _ZONE_ID, name=_ACME_NAME, nameservers=GCORE_ACME_NS_RECORDS
    )
    assert [record.content for record in ensured] == list(GCORE_ACME_NS_RECORDS)
    assert [method for method, _, _, _ in http.calls] == ["GET", "POST"]
    payload = json.loads(http.calls[-1][3] or b"{}")
    assert payload == {
        "type": "NS",
        "name": _ACME_NAME,
        "content": _MISSING_NAMESERVER,
        "proxied": False,
        "ttl": 1,
        "comment": CF_MANAGED_COMMENT,
    }


def test_ensure_ns_delegation_is_idempotent_when_every_target_exists() -> None:
    adapter, http = _adapter(
        {
            (
                "GET",
                _dns_records_url(_ZONE_ID, name=_ACME_NAME, record_type="NS"),
            ): _cf_success(
                [
                    _ns_record("rec-1", _MANAGED_NAMESERVER),
                    _ns_record("rec-2", _MISSING_NAMESERVER),
                ]
            )
        }
    )
    ensured = adapter.ensure_ns_delegation(
        _CF_TOKEN, _ZONE_ID, name=_ACME_NAME, nameservers=GCORE_ACME_NS_RECORDS
    )
    assert isinstance(ensured[0], DnsRecord)
    assert [method for method, _, _, _ in http.calls] == ["GET"]


def test_ensure_ns_delegation_never_rewrites_a_user_record_that_already_points_at_gcore() -> None:
    adapter, http = _adapter(
        {
            (
                "GET",
                _dns_records_url(_ZONE_ID, name=_ACME_NAME, record_type="NS"),
            ): _cf_success(
                [
                    _ns_record("rec-user-1", _MANAGED_NAMESERVER, comment="my own delegation"),
                    _ns_record("rec-user-2", _MISSING_NAMESERVER, comment=""),
                ]
            )
        }
    )
    ensured = adapter.ensure_ns_delegation(
        _CF_TOKEN, _ZONE_ID, name=_ACME_NAME, nameservers=GCORE_ACME_NS_RECORDS
    )
    assert [record.id for record in ensured] == ["rec-user-1", "rec-user-2"]
    assert [method for method, _, _, _ in http.calls] == ["GET"]


def test_ensure_ns_delegation_rejects_an_invalid_nameserver() -> None:
    adapter, http = _adapter({})
    with pytest.raises(ValidationError):
        adapter.ensure_ns_delegation(
            _CF_TOKEN, _ZONE_ID, name=_ACME_NAME, nameservers=("not a host",)
        )
    assert http.calls == []
