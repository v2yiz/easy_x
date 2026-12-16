"""Tests split from orig_cloud.py."""

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import pytest

from easy_x.adapters.cloudflare import (
    CF_TRANSFORM_RULESET_PHASE,
    CloudflareAdapter,
    cloudflare_rule_ref,
)
from easy_x.domain.constants import CF_MANAGED_COMMENT, ORIGIN_KEY_HEADER
from easy_x.domain.errors import CloudApiError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.cloud import DnsRecord
from easy_x.ports.system import HttpResponse
from tests.cloud.support import (
    _CF_TOKEN,
    _ORIGIN_SECRET,
    _cf_failure,
    _cf_success,
    _cf_url,
    _dns_payload,
    _dns_records_url,
    _FakeHttpClient,
    _owned_record,
    _rulesets_url,
    _ScriptedHttpClient,
)


def test_cloudflare_rejects_malformed_token_without_echoing_it() -> None:
    adapter = CloudflareAdapter(_FakeHttpClient({}))
    with pytest.raises(ValidationError) as excinfo:
        adapter.verify_token_and_zone(SecretStr("too-short-token"), "example.com")
    assert "too-short-token" not in str(excinfo.value)


def test_cloudflare_verify_token_and_zone_returns_the_single_zone_id() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _cf_url("/zones?name=example.com&status=active")): _cf_success(
                [{"id": "zone-1", "name": "example.com"}]
            )
        }
    )
    zone_id = CloudflareAdapter(http).verify_token_and_zone(_CF_TOKEN, "Example.COM")
    assert zone_id == "zone-1"
    method, url, headers, body = http.calls[0]
    assert method == "GET"
    assert url.endswith("/zones?name=example.com&status=active")
    assert headers["Authorization"] == f"Bearer {_CF_TOKEN.reveal()}"
    assert body is None


@pytest.mark.parametrize("zones", [[], [{"id": "zone-1"}, {"id": "zone-2"}]])
def test_cloudflare_verify_token_and_zone_requires_exactly_one_zone(
    zones: list[dict[str, str]],
) -> None:
    http = _FakeHttpClient(
        {("GET", _cf_url("/zones?name=example.com&status=active")): _cf_success(zones)}
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).verify_token_and_zone(_CF_TOKEN, "example.com")


def test_cloudflare_get_zone_settings_reads_only_the_ssl_mode() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _cf_url("/zones/zone-1/settings/ssl")): _cf_success(
                {"id": "ssl", "value": "strict"}
            )
        }
    )
    snapshot = CloudflareAdapter(http).get_zone_settings(_CF_TOKEN, "zone-1")
    assert snapshot.ssl_mode == "strict"
    assert http.methods() == ["GET"]


def test_cloudflare_get_zone_settings_requires_the_ssl_setting() -> None:
    http = _FakeHttpClient({("GET", _cf_url("/zones/zone-1/settings/ssl")): _cf_failure(403)})
    with pytest.raises(CloudApiError) as excinfo:
        CloudflareAdapter(http).get_zone_settings(_CF_TOKEN, "zone-1")
    assert _CF_TOKEN.reveal() not in str(excinfo.value)
    assert "1000" in str(excinfo.value)


def test_cloudflare_list_dns_records_paginates_and_normalises_null_comment() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
                _cf_success([_dns_payload("record-1", comment=None)], {"total_pages": 2})
            ),
            (
                "GET",
                _dns_records_url("zone-1", page=2, name="cdn.example.com", record_type="A"),
            ): _cf_success([_dns_payload("record-2", comment="user-note")], {"total_pages": 2}),
        }
    )
    records = CloudflareAdapter(http).list_dns_records(
        _CF_TOKEN, "zone-1", name="CDN.example.com", record_type="A"
    )
    assert [record.id for record in records] == ["record-1", "record-2"]
    assert records[0].comment == ""
    assert records[1].comment == "user-note"


def test_cloudflare_list_dns_records_rejects_a_malformed_result() -> None:
    http = _FakeHttpClient({("GET", _dns_records_url("zone-1")): _cf_success({"not": "a list"})})
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).list_dns_records(_CF_TOKEN, "zone-1")


def test_cloudflare_upsert_dns_record_creates_a_managed_record() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (_cf_success([])),
            ("POST", _cf_url("/zones/zone-1/dns_records")): _cf_success(_dns_payload("new-record")),
        }
    )
    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="203.0.113.5",
        proxied=True,
    )
    assert record.id == "new-record"
    posted = json.loads(http.calls[-1][3] or b"{}")
    assert posted["comment"] == CF_MANAGED_COMMENT
    assert posted["name"] == "cdn.example.com"


def test_cloudflare_upsert_accepts_acm_underscore_validation_cname() -> None:
    http = _FakeHttpClient(
        {
            (
                "GET",
                _dns_records_url("zone-1", name="_abc123.sub.example.com"),
            ): _cf_success([]),
            ("POST", _cf_url("/zones/zone-1/dns_records")): _cf_success(
                _dns_payload(
                    "cname-1",
                    record_type="CNAME",
                    name="_abc123.sub.example.com",
                    content="_xyz.acm-validations.aws",
                    proxied=False,
                )
            ),
        }
    )
    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="CNAME",
        name="_abc123.sub.example.com.",
        content="_xyz.acm-validations.aws.",
        proxied=False,
    )
    assert record.id == "cname-1"
    posted = json.loads(http.calls[-1][3] or b"{}")
    assert posted["name"] == "_abc123.sub.example.com"
    assert posted["content"] == "_xyz.acm-validations.aws"


def test_cloudflare_upsert_dns_record_patches_a_managed_record() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1")])
            ),
            ("PATCH", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(
                _dns_payload("record-1", content="198.51.100.7")
            ),
        }
    )
    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="198.51.100.7",
        proxied=True,
    )
    assert record.content == "198.51.100.7"
    assert http.methods() == ["GET", "PATCH"]


def test_cloudflare_upsert_dns_record_refuses_to_overwrite_a_foreign_record() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1", comment="user-note")])
            )
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="cdn.example.com",
            content="203.0.113.5",
            proxied=True,
        )
    assert http.methods() == ["GET"]


def test_cloudflare_upsert_dns_record_takes_over_a_foreign_record_when_confirmed() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1", comment="user-note")])
            ),
            ("PATCH", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(
                _dns_payload("record-1", content="198.51.100.7")
            ),
        }
    )
    asked: list[tuple[DnsRecord, str]] = []

    def _record_takeover(existing: DnsRecord, new_content: str) -> bool:
        asked.append((existing, new_content))
        return True

    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="198.51.100.7",
        proxied=True,
        confirm_takeover=_record_takeover,
    )
    assert record.content == "198.51.100.7"
    assert http.methods() == ["GET", "PATCH"]
    assert [
        (entry.name, entry.content, entry.comment, new_content) for entry, new_content in asked
    ] == [("cdn.example.com", "203.0.113.5", "user-note", "198.51.100.7")]
    taken_over = json.loads(http.calls[-1][3] or b"{}")
    assert taken_over["comment"] == CF_MANAGED_COMMENT


def test_cloudflare_upsert_dns_record_keeps_the_foreign_record_when_takeover_is_declined() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1", comment="user-note")])
            )
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="cdn.example.com",
            content="198.51.100.7",
            proxied=True,
            confirm_takeover=lambda existing, new_content: False,
        )
    assert http.methods() == ["GET"]


def test_cloudflare_takeover_stamps_ownership_so_the_next_run_needs_no_takeover() -> None:
    first = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1", comment="user-note")])
            ),
            ("PATCH", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(
                _dns_payload("record-1")
            ),
        }
    )
    adopted_comment = (
        CloudflareAdapter(first)
        .upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="cdn.example.com",
            content="203.0.113.5",
            proxied=True,
            confirm_takeover=lambda existing, new_content: True,
        )
        .comment
    )
    assert adopted_comment.startswith("easy_x")
    # 接管后注释即归属凭证：下一次运行不再需要确认，直接按自有记录收敛。
    second = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1", comment=adopted_comment)])
            ),
            ("PATCH", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(
                _dns_payload("record-1", content="198.51.100.7")
            ),
        }
    )
    record = CloudflareAdapter(second).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="198.51.100.7",
        proxied=True,
    )
    assert record.content == "198.51.100.7"
    assert second.methods() == ["GET", "PATCH"]


def test_cloudflare_upsert_dns_record_rejects_duplicate_records() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): (
                _cf_success([_dns_payload("record-1"), _dns_payload("record-2")])
            )
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="cdn.example.com",
            content="203.0.113.5",
            proxied=True,
        )


def test_cloudflare_upsert_reports_a_cross_type_conflict_without_overwriting() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): _cf_success(
                [
                    _dns_payload(
                        "cname-1",
                        record_type="CNAME",
                        content="target.example.net",
                        comment="user-note",
                    )
                ]
            )
        }
    )
    with pytest.raises(CloudApiError, match="冲突类型"):
        CloudflareAdapter(http).upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="cdn.example.com",
            content="203.0.113.5",
            proxied=True,
        )
    assert http.methods() == ["GET"]


def test_cloudflare_upsert_replaces_a_conflicting_cname_after_takeover() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com")): _cf_success(
                [
                    _dns_payload(
                        "cname-1",
                        record_type="CNAME",
                        content="target.example.net",
                        comment="user-note",
                    )
                ]
            ),
            ("DELETE", _cf_url("/zones/zone-1/dns_records/cname-1")): _cf_success(None),
            ("POST", _cf_url("/zones/zone-1/dns_records")): _cf_success(_dns_payload("new-record")),
        }
    )
    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="203.0.113.5",
        proxied=True,
        confirm_takeover=lambda existing, new_content: existing.record_type == "CNAME",
    )
    assert record.id == "new-record"
    assert http.methods() == ["GET", "DELETE", "POST"]


def test_cloudflare_delete_owned_dns_record_deletes_a_fully_owned_record() -> None:
    http = _FakeHttpClient(
        {("DELETE", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(None)}
    )
    deleted = CloudflareAdapter(http).delete_owned_dns_record(
        _CF_TOKEN,
        "zone-1",
        record=_owned_record(),
    )
    assert deleted is True
    assert http.methods() == ["DELETE"]


def test_cloudflare_delete_owned_dns_record_only_trusts_the_comment_prefix() -> None:
    http = _FakeHttpClient(
        {("DELETE", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(None)}
    )
    adapter = CloudflareAdapter(http)
    assert (
        adapter.delete_owned_dns_record(
            _CF_TOKEN,
            "zone-1",
            record=replace(_owned_record(), content="198.51.100.9"),
        )
        is True
    )
    assert (
        adapter.delete_owned_dns_record(
            _CF_TOKEN, "zone-1", record=replace(_owned_record(), comment="user-note")
        )
        is False
    )


def test_cloudflare_ensure_transform_rule_header_creates_ruleset_when_absent() -> None:
    ref = cloudflare_rule_ref("node.example.com")
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success([]),
            ("POST", _cf_url("/zones/zone-1/rulesets")): _cf_success(
                {"id": "rs-1", "rules": [{"id": "rule-1", "ref": ref}]}
            ),
        }
    )
    identifiers = CloudflareAdapter(http).ensure_transform_rule_header(
        _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
    )
    assert identifiers == ("rs-1", "rule-1")
    posted = json.loads(http.calls[-1][3] or b"{}")
    assert posted["name"] == "easy_x-transform-rules"
    assert posted["kind"] == "zone"
    assert posted["phase"] == CF_TRANSFORM_RULESET_PHASE
    rule = posted["rules"][0]
    assert rule["ref"] == ref
    assert rule["expression"] == 'http.host eq "node.example.com"'
    assert rule["action"] == "rewrite"
    assert rule["action_parameters"] == {
        "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": _ORIGIN_SECRET.reveal()}}
    }
    assert "PUT" not in http.methods()


def test_cloudflare_ensure_transform_rule_header_posts_one_rule_into_an_existing_ruleset() -> None:
    ref = cloudflare_rule_ref("node.example.com")
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [{"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}]
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets/rs-1")): _cf_success(
                {"id": "rs-1", "rules": [{"id": "other", "ref": "someone-else"}]}
            ),
            ("POST", _cf_url("/zones/zone-1/rulesets/rs-1/rules")): _cf_success(
                {"id": "rule-2", "ref": ref}
            ),
        }
    )
    identifiers = CloudflareAdapter(http).ensure_transform_rule_header(
        _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
    )
    assert identifiers == ("rs-1", "rule-2")
    assert http.methods() == ["GET", "GET", "POST"]


def test_cloudflare_ensure_transform_rule_header_refuses_a_foreign_rule_with_the_same_ref() -> None:
    ref = cloudflare_rule_ref("node.example.com")
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [{"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}]
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets/rs-1")): _cf_success(
                {
                    "id": "rs-1",
                    "rules": [
                        {
                            "id": "rule-1",
                            "ref": ref,
                            "expression": 'http.host eq "other.example.com"',
                            "action": "rewrite",
                            "action_parameters": {
                                "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": "x"}}
                            },
                        }
                    ],
                }
            ),
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).ensure_transform_rule_header(
            _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
        )
    assert http.methods() == ["GET", "GET"]


def test_cloudflare_ensure_transform_rule_header_refuses_multiple_rulesets_in_one_phase() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [
                    {"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE},
                    {"id": "rs-2", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE},
                ]
            )
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).ensure_transform_rule_header(
            _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
        )
    assert http.methods() == ["GET"]


def test_cloudflare_reports_api_failures_without_echoing_the_token() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [{"id": "rs-2", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}]
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets/rs-2")): _cf_success(
                {"id": "rs-2", "rules": []}
            ),
            ("POST", _cf_url("/zones/zone-1/rulesets/rs-2/rules")): _cf_failure(
                500, code=4242, message="boom"
            ),
        }
    )
    with pytest.raises(CloudApiError) as excinfo:
        CloudflareAdapter(http).ensure_transform_rule_header(
            _CF_TOKEN, "zone-1", "cdn.example.com", _ORIGIN_SECRET
        )
    message = str(excinfo.value)
    assert _CF_TOKEN.reveal() not in message
    assert "4242" in message


def test_cloudflare_delete_ruleset_rule_deletes_the_rule() -> None:
    http = _FakeHttpClient(
        {("DELETE", _cf_url("/zones/zone-1/rulesets/rs-1/rules/rule-1")): _cf_success(None)}
    )
    CloudflareAdapter(http).delete_ruleset_rule(
        _CF_TOKEN, "zone-1", CF_TRANSFORM_RULESET_PHASE, "rs-1", "rule-1"
    )
    assert http.methods() == ["DELETE"]


def test_cloudflare_delete_ruleset_rule_rejects_unmanaged_phases() -> None:
    adapter = CloudflareAdapter(_FakeHttpClient({}))
    with pytest.raises(ValidationError):
        adapter.delete_ruleset_rule(
            _CF_TOKEN, "zone-1", "http_request_firewall_custom", "rs-1", "rule-1"
        )


def test_cloudflare_delete_own_transform_rules_only_touches_scope_and_ownership() -> None:
    zone_id = "zone-1"
    rulesets = [
        {"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE},
        {"id": "rs-2", "kind": "zone", "phase": "http_request_firewall_custom"},
    ]

    def managed(rule_id: str, host: str) -> dict[str, object]:
        return {
            "id": rule_id,
            "ref": cloudflare_rule_ref(host),
            "expression": f'http.host eq "{host}"',
            "action": "rewrite",
            "action_parameters": {
                "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": "x"}}
            },
        }

    rules: list[dict[str, object]] = [
        managed("rule-owned", "sub.example.com"),
        managed("rule-owned-outside", "other.example.net"),
        {
            "id": "rule-foreign",
            "ref": "user-owned-ref",
            "expression": 'http.host eq "app.example.com"',
            "action": "rewrite",
            "action_parameters": {
                "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": "x"}}
            },
        },
        {
            "id": "rule-without-parameters",
            "ref": cloudflare_rule_ref("sub.example.com"),
            "expression": 'http.host eq "sub.example.com"',
            "action": "rewrite",
        },
    ]
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url(zone_id)): _cf_success(rulesets),
            ("GET", _cf_url(f"/zones/{zone_id}/rulesets/rs-1")): _cf_success(
                {"id": "rs-1", "rules": rules}
            ),
            (
                "DELETE",
                _cf_url(f"/zones/{zone_id}/rulesets/rs-1/rules/rule-owned"),
            ): _cf_success(None),
        }
    )
    deleted = CloudflareAdapter(http).delete_own_transform_rules(
        _CF_TOKEN, zone_id, ("example.com",)
    )
    assert deleted == ("cloudflare:ruleset:rs-1/rule-owned",)
    assert http.methods() == ["GET", "GET", "DELETE"]


def test_cloudflare_delete_ruleset_rule_treats_404_as_already_deleted() -> None:
    http = _FakeHttpClient(
        {
            ("DELETE", _cf_url("/zones/zone-1/rulesets/rs-1/rules/rule-1")): _cf_failure(
                404, code=10000, message="rule not found"
            )
        }
    )
    CloudflareAdapter(http).delete_ruleset_rule(
        _CF_TOKEN, "zone-1", CF_TRANSFORM_RULESET_PHASE, "rs-1", "rule-1"
    )


def test_cloudflare_delete_own_transform_rules_tolerates_a_vanished_rule() -> None:
    zone_id = "zone-1"
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url(zone_id)): _cf_success(
                [{"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}]
            ),
            ("GET", _cf_url(f"/zones/{zone_id}/rulesets/rs-1")): _cf_success(
                {
                    "id": "rs-1",
                    "rules": [
                        {
                            "id": "rule-owned",
                            "ref": cloudflare_rule_ref("sub.example.com"),
                            "expression": 'http.host eq "sub.example.com"',
                            "action": "rewrite",
                            "action_parameters": {
                                "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": "x"}}
                            },
                        }
                    ],
                }
            ),
            (
                "DELETE",
                _cf_url(f"/zones/{zone_id}/rulesets/rs-1/rules/rule-owned"),
            ): _cf_failure(404, code=10000, message="rule not found"),
        }
    )
    deleted = CloudflareAdapter(http).delete_own_transform_rules(
        _CF_TOKEN, zone_id, ("example.com",)
    )
    assert deleted == ("cloudflare:ruleset:rs-1/rule-owned",)


@pytest.mark.parametrize("bad_id", ["../zone", "zone id", "zone/1", "", "z" * 129])
def test_cloudflare_rejects_an_identifier_that_could_break_the_url(bad_id: str) -> None:
    adapter = CloudflareAdapter(_FakeHttpClient({}))
    with pytest.raises(ValidationError):
        adapter.list_dns_records(_CF_TOKEN, bad_id)
    with pytest.raises(ValidationError):
        adapter.delete_ruleset_rule(
            _CF_TOKEN, "zone-1", CF_TRANSFORM_RULESET_PHASE, bad_id, "rule-1"
        )


def test_cloudflare_follows_result_info_cursors() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [{"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}],
                {"total_pages": 5, "cursors": {"after": "cursor-1"}},
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets?cursor=cursor-1&per_page=50")): (
                _cf_success([{"id": "rs-2", "kind": "zone", "phase": "other"}], {})
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets/rs-1")): _cf_success(
                {"id": "rs-1", "rules": []}
            ),
        }
    )
    deleted = CloudflareAdapter(http).delete_own_transform_rules(
        _CF_TOKEN, "zone-1", ("example.com",)
    )
    assert deleted == ()
    assert http.methods() == ["GET", "GET", "GET"]


def test_cloudflare_rulesets_pagination_respects_the_per_page_ceiling() -> None:
    """rulesets 列表的 per_page 上限是 50：超了直接 400，Transform Rule 就建不出来。"""

    class _PerPageLimitedHttp:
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
            per_page = url.split("per_page=", 1)[-1].split("&", 1)[0]
            if per_page.isdigit() and int(per_page) > 50:
                return _cf_failure(
                    400,
                    code=10500,
                    message="query parameter error: per_page cannot be greater than 50",
                )
            if method == "POST":
                ref = cloudflare_rule_ref("node.example.com")
                return _cf_success({"id": "rs-1", "rules": [{"id": "rule-1", "ref": ref}]})
            return _cf_success([])

    identifiers = CloudflareAdapter(_PerPageLimitedHttp()).ensure_transform_rule_header(
        _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
    )

    assert identifiers == ("rs-1", "rule-1")


def test_cloudflare_lists_acme_challenge_records_by_underscore_name() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="_acme-challenge.sub.example.com")): (
                _cf_success([_dns_payload("record-1", name="_acme-challenge.sub.example.com")])
            )
        }
    )
    records = CloudflareAdapter(http).list_dns_records(
        _CF_TOKEN, "zone-1", name="_acme-challenge.sub.example.com"
    )
    assert [record.id for record in records] == ["record-1"]


def test_cloudflare_delete_owned_dns_record_tolerates_a_vanished_record() -> None:
    http = _FakeHttpClient(
        {
            ("DELETE", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_failure(
                404, code=81044, message="record not found"
            )
        }
    )
    deleted = CloudflareAdapter(http).delete_owned_dns_record(
        _CF_TOKEN,
        "zone-1",
        record=_owned_record(),
    )
    assert deleted is True


def test_cloudflare_refuses_a_same_ref_rule_without_action_parameters() -> None:
    ref = cloudflare_rule_ref("node.example.com")
    http = _FakeHttpClient(
        {
            ("GET", _rulesets_url("zone-1")): _cf_success(
                [{"id": "rs-1", "kind": "zone", "phase": CF_TRANSFORM_RULESET_PHASE}]
            ),
            ("GET", _cf_url("/zones/zone-1/rulesets/rs-1")): _cf_success(
                {
                    "id": "rs-1",
                    "rules": [
                        {
                            "id": "rule-1",
                            "ref": ref,
                            "expression": 'http.host eq "node.example.com"',
                            "action": "rewrite",
                        }
                    ],
                }
            ),
        }
    )
    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).ensure_transform_rule_header(
            _CF_TOKEN, "zone-1", "node.example.com", _ORIGIN_SECRET
        )
    assert http.methods() == ["GET", "GET"]


def test_cloudflare_retries_a_rate_limited_read(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("easy_x.adapters.cloudflare.time.sleep", sleeps.append)
    http = _ScriptedHttpClient(
        [
            _cf_failure(429, message="rate limited"),
            _cf_success([{"id": "zone-1", "name": "example.com"}]),
        ]
    )

    zone_id = CloudflareAdapter(http).verify_token_and_zone(_CF_TOKEN, "example.com")

    assert zone_id == "zone-1"
    assert len(http.calls) == 2
    assert sleeps == [2.0]


def test_cloudflare_does_not_retry_a_rejected_create(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("easy_x.adapters.cloudflare.time.sleep", sleeps.append)
    http = _ScriptedHttpClient([_cf_success([]), _cf_failure(503, message="unavailable")])

    with pytest.raises(CloudApiError):
        CloudflareAdapter(http).upsert_dns_record(
            _CF_TOKEN,
            "zone-1",
            record_type="A",
            name="node.example.com",
            content="203.0.113.10",
            proxied=True,
        )

    assert [method for method, _ in http.calls] == ["GET", "POST"]
    assert sleeps == []


def test_cloudflare_list_active_zones_pages_through_every_zone() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _cf_url("/zones?page=1&per_page=50&status=active")): _cf_success(
                [{"id": "zone-1", "name": "example.com"}], {"total_pages": 2}
            ),
            ("GET", _cf_url("/zones?page=2&per_page=50&status=active")): _cf_success(
                [{"id": "zone-2", "name": "other.test"}], {"total_pages": 2}
            ),
        }
    )
    zones = CloudflareAdapter(http).list_active_zones(_CF_TOKEN)
    assert zones == (("zone-1", "example.com"), ("zone-2", "other.test"))
    assert http.methods() == ["GET", "GET"]
