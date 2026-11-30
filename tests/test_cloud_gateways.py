"""End-to-end tests for the cloud adapters (fake ports, isolated files)."""

import json
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from easy_x.adapters.aws_cloudfront import AwsCloudFrontAdapter
from easy_x.adapters.certbot import CertbotAdapter
from easy_x.adapters.cloudflare import (
    CF_TRANSFORM_RULESET_PHASE,
    CLOUDFLARE_API_BASE,
    CloudflareAdapter,
    cloudflare_rule_ref,
)
from easy_x.adapters.fs import AtomicFileStore
from easy_x.domain.constants import CF_MANAGED_COMMENT, CF_MANAGED_TAG_VALUE, ORIGIN_KEY_HEADER
from easy_x.domain.errors import CloudApiError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.cloud import DnsRecord
from easy_x.ports.system import CommandResult, HttpResponse

_CF_TOKEN = SecretStr("a" * 40)
_CERTBOT_CF_TOKEN = SecretStr("cf-" + "b" * 38)
_ORIGIN_SECRET = SecretStr("origin-secret-value")
_ACCESS_KEY = "test-access-key-id"
_SECRET_KEY = SecretStr("test-secret-access-key")
_ACM_ARN = "arn:aws:acm:us-east-1:123456789012:certificate/abc"
_OPENSSL_X509_OUTPUT = (
    "notAfter=Jun  1 00:00:00 2030 GMT\n"
    f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    "X509v3 Subject Alternative Name: \n"
    "    DNS:example.com, DNS:www.example.com\n"
)
_S_CLIENT_OUTPUT = (
    "CONNECTED(00000003)\n-----BEGIN CERTIFICATE-----\nMIIBFAKE\n-----END CERTIFICATE-----\n---\n"
)


class _FakeHttpClient:
    """HttpClient double replaying canned responses per (method, url)."""

    def __init__(self, responses: Mapping[tuple[str, str], HttpResponse]) -> None:
        self._responses = dict(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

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
        self.calls.append((method, url, dict(headers or {}), body))
        response = self._responses.get((method, url))
        if response is None:
            raise AssertionError(f"unexpected request: {method} {url}")
        return response

    def methods(self) -> list[str]:
        return [method for method, _, _, _ in self.calls]


class _ScriptedRunner:
    """CommandRunner double answering from an ordered script of results."""

    def __init__(self, results: Sequence[CommandResult]) -> None:
        self._results = list(results)
        self.calls: list[
            tuple[tuple[str, ...], Mapping[str, str] | None, bytes | None, float | None]
        ] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = (),
    ) -> CommandResult:
        command = tuple(str(argument) for argument in argv)
        self.calls.append((command, env, input_data, timeout))
        if not self._results:
            raise AssertionError(f"unexpected command: {command}")
        return self._results.pop(0)


class _RespondingRunner:
    """CommandRunner double that answers every call through one callback."""

    def __init__(self, responder: Callable[[tuple[str, ...], bytes | None], CommandResult]) -> None:
        self._responder = responder
        self.calls: list[
            tuple[tuple[str, ...], Mapping[str, str] | None, bytes | None, float | None]
        ] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        input_data: bytes | None = None,
        clear_env_prefixes: tuple[str, ...] = (),
    ) -> CommandResult:
        command = tuple(str(argument) for argument in argv)
        self.calls.append((command, env, input_data, timeout))
        return self._responder(command, input_data)


class _FakeClock:
    """Clock double whose sleep advances monotonic time."""

    def __init__(self, now: float = 0.0) -> None:
        self._now = now
        self._utc = datetime(2024, 1, 1, tzinfo=timezone.utc)
        self.sleeps: list[float] = []

    def now_utc(self) -> datetime:
        return self._utc

    def monotonic(self) -> float:
        return self._now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self._now += seconds


def _cf_url(path: str) -> str:
    return f"{CLOUDFLARE_API_BASE}{path}"


def _cf_success(result: object, info: Mapping[str, object] | None = None) -> HttpResponse:
    document: dict[str, object] = {"success": True, "result": result}
    if info is not None:
        document["result_info"] = dict(info)
    return HttpResponse(status=200, headers={}, body=json.dumps(document).encode("utf-8"))


def _cf_failure(status: int, code: int = 1000, message: str = "denied") -> HttpResponse:
    document: dict[str, object] = {
        "success": False,
        "errors": [{"code": code, "message": message}],
    }
    return HttpResponse(status=status, headers={}, body=json.dumps(document).encode("utf-8"))


def _dns_records_url(
    zone_id: str,
    *,
    page: int = 1,
    name: str | None = None,
    record_type: str | None = None,
) -> str:
    parameters = [f"page={page}", "per_page=100"]
    if name is not None:
        parameters.append(f"name={name}")
    if record_type is not None:
        parameters.append(f"type={record_type}")
    return _cf_url(f"/zones/{zone_id}/dns_records?{'&'.join(parameters)}")


def _rulesets_url(zone_id: str, *, page: int = 1) -> str:
    return _cf_url(f"/zones/{zone_id}/rulesets?page={page}&per_page=100")


def _dns_payload(
    record_id: str,
    *,
    name: str = "cdn.example.com",
    record_type: str = "A",
    content: str = "203.0.113.5",
    proxied: bool = True,
    comment: object = CF_MANAGED_COMMENT,
) -> dict[str, object]:
    return {
        "id": record_id,
        "type": record_type,
        "name": name,
        "content": content,
        "proxied": proxied,
        "ttl": 1,
        "comment": comment,
    }


def _owned_record() -> DnsRecord:
    return DnsRecord(
        id="record-1",
        record_type="A",
        name="cdn.example.com",
        content="203.0.113.5",
        proxied=True,
        ttl=1,
        comment=CF_MANAGED_COMMENT,
    )


def _aws_result(payload: object) -> CommandResult:
    return CommandResult(returncode=0, stdout=json.dumps(payload), stderr="")


def _distribution_summary(
    distribution_id: str,
    *,
    aliases: Sequence[str] = (),
    origin_domain: str = "origin.example.com",
    comment: str = CF_MANAGED_COMMENT,
) -> dict[str, object]:
    """One list-distributions item: a flat DistributionSummary without DistributionConfig."""
    return {
        "Id": distribution_id,
        "DomainName": f"{distribution_id}.cloudfront.net",
        "Status": "Deployed",
        "Comment": comment,
        "Enabled": True,
        "Aliases": {"Quantity": len(aliases), "Items": list(aliases)},
        "Origins": {
            "Quantity": 1,
            "Items": [{"Id": "easy-x-origin", "DomainName": origin_domain}],
        },
        "DefaultCacheBehavior": {"TargetOriginId": "easy-x-origin"},
        "ViewerCertificate": {"ACMCertificateArn": _ACM_ARN},
    }


def _distribution_description(
    distribution_id: str,
    *,
    aliases: Sequence[str] = (),
    origin_domain: str = "origin.example.com",
    comment: str = CF_MANAGED_COMMENT,
) -> dict[str, object]:
    """One get/create/update-distribution payload: the config nested under DistributionConfig."""
    return {
        "Id": distribution_id,
        "DomainName": f"{distribution_id}.cloudfront.net",
        "Status": "Deployed",
        "DistributionConfig": {
            "Comment": comment,
            "Enabled": True,
            "Aliases": {"Quantity": len(aliases), "Items": list(aliases)},
            "Origins": {"Quantity": 1, "Items": [{"DomainName": origin_domain}]},
            "ViewerCertificate": {"ACMCertificateArn": _ACM_ARN},
        },
    }


# --- Cloudflare -------------------------------------------------------------------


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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
                _cf_success([])
            ),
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
                _dns_records_url("zone-1", name="_abc123.sub.example.com", record_type="CNAME"),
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
                _cf_success([_dns_payload("record-1", comment="user-note")])
            ),
            ("PATCH", _cf_url("/zones/zone-1/dns_records/record-1")): _cf_success(
                _dns_payload("record-1", content="198.51.100.7")
            ),
        }
    )
    asked: list[tuple[DnsRecord, str]] = []
    record = CloudflareAdapter(http).upsert_dns_record(
        _CF_TOKEN,
        "zone-1",
        record_type="A",
        name="cdn.example.com",
        content="198.51.100.7",
        proxied=True,
        confirm_takeover=lambda existing, new_content: (
            asked.append((existing, new_content)) or True
        ),
    )
    assert record.content == "198.51.100.7"
    assert http.methods() == ["GET", "PATCH"]
    assert [
        (entry.name, entry.content, entry.comment, new_content)
        for entry, new_content in asked
    ] == [("cdn.example.com", "203.0.113.5", "user-note", "198.51.100.7")]
    taken_over = json.loads(http.calls[-1][3] or b"{}")
    assert taken_over["comment"] == CF_MANAGED_COMMENT


def test_cloudflare_upsert_dns_record_keeps_the_foreign_record_when_takeover_is_declined() -> (
    None
):
    http = _FakeHttpClient(
        {
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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
            ("GET", _dns_records_url("zone-1", name="cdn.example.com", record_type="A")): (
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


# --- AWS CloudFront ----------------------------------------------------------------


def _assert_credentials_only_in_env(
    runner: _ScriptedRunner | _RespondingRunner, secrets: Sequence[str]
) -> None:
    for command, env, _, _ in runner.calls:
        assert env is not None
        assert env["AWS_ACCESS_KEY_ID"] == _ACCESS_KEY
        assert env["AWS_SECRET_ACCESS_KEY"] == _SECRET_KEY.reveal()
        assert env["AWS_PAGER"] == ""
        for argument in command:
            for secret in secrets:
                assert secret not in argument


def test_aws_ensure_acm_certificate_reuses_an_existing_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "sub.example.com", "CertificateArn": _ACM_ARN}
                    ]
                }
            ),
            _managed_tags(),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "ISSUED",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_x.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_y.acm-validations.aws.",
                                }
                            },
                            {
                                "ResourceRecord": {
                                    "Name": "_x.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_y.acm-validations.aws.",
                                }
                            },
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert not any("request-certificate" in command for command in commands)
    _assert_credentials_only_in_env(runner, (_ACCESS_KEY, _SECRET_KEY.reveal()))


def test_aws_ensure_acm_certificate_requests_a_new_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": []}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}}),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "PENDING_VALIDATION",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_abc.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_xyz.acm-validations.aws.",
                                }
                            }
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_abc.sub.example.com.", "_xyz.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    request = next(command for command in commands if "request-certificate" in command)
    assert request[request.index("--domain-name") + 1] == "sub.example.com"
    assert request[request.index("--validation-method") + 1] == "DNS"


def test_aws_wait_acm_issued_polls_until_issued() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}}),
            _aws_result({"Certificate": {"Status": "ISSUED"}}),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=60.0
    )
    assert clock.sleeps == [10.0]
    assert len(runner.calls) == 2


def test_aws_wait_acm_issued_stops_on_a_terminal_failure() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner([_aws_result({"Certificate": {"Status": "FAILED"}})])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=60.0
        )
    assert clock.sleeps == []


def test_aws_wait_acm_issued_times_out() -> None:
    clock = _FakeClock()
    pending = _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}})
    runner = _ScriptedRunner([pending, pending, pending])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=15.0
        )


def test_aws_delete_acm_certificate_redacts_credentials_from_failures() -> None:
    runner = _ScriptedRunner(
        [CommandResult(1, "", f"denied for {_ACCESS_KEY} using {_SECRET_KEY.reveal()}")]
    )
    with pytest.raises(CloudApiError) as excinfo:
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
        )
    message = str(excinfo.value)
    assert _ACCESS_KEY not in message
    assert _SECRET_KEY.reveal() not in message
    assert "***" in message


def test_aws_delete_acm_certificate_succeeds() -> None:
    runner = _ScriptedRunner([_aws_result({})])
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    command = runner.calls[0][0]
    assert command[:2] == ("aws", "acm")
    assert command[command.index("--certificate-arn") + 1] == _ACM_ARN


def test_aws_list_distributions_pages_until_not_truncated() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["a.example.com"])],
                        "IsTruncated": True,
                        "NextMarker": "marker-2",
                    }
                }
            ),
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-2")],
                        "IsTruncated": False,
                    }
                }
            ),
        ]
    )
    distributions = AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert [distribution.distribution_id for distribution in distributions] == [
        "dist-1",
        "dist-2",
    ]
    assert distributions[0].aliases == ("a.example.com",)
    assert distributions[0].origin_domain == "origin.example.com"
    assert "--marker" in runner.calls[1][0]
    assert "marker-2" in runner.calls[1][0]


def test_aws_list_distributions_rejects_a_malformed_document() -> None:
    runner = _ScriptedRunner([_aws_result({"DistributionList": {"Items": "oops"}})])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(_ACCESS_KEY, _SECRET_KEY)


def test_aws_ensure_distribution_creates_with_a_stdin_config() -> None:
    header_secret = SecretStr("origin-header-secret")
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionList": {"Items": [], "IsTruncated": False}}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-9", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E1",
                }
            ),
            _aws_result({"DistributionConfig": _created_config(), "ETag": "E1"}),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=header_secret,
    )
    assert distribution.distribution_id == "dist-9"
    assert distribution.etag == "E1"
    command, _, stdin, _ = runner.calls[1]
    assert command[-2:] == ("--output", "json")
    assert "file:///dev/stdin" in command
    assert all(header_secret.reveal() not in argument for argument in command)
    config = json.loads(stdin or b"{}")
    origin = config["Origins"]["Items"][0]
    assert origin["CustomOriginConfig"]["HTTPSPort"] == 443
    assert origin["CustomOriginConfig"]["OriginProtocolPolicy"] == "https-only"
    assert origin["CustomHeaders"]["Items"][0]["HeaderValue"] == header_secret.reveal()
    assert config["ViewerCertificate"]["ACMCertificateArn"] == _ACM_ARN
    assert config["Aliases"] == {"Quantity": 1, "Items": ["cdn.example.com"]}
    assert config["CallerReference"].startswith("easy-x-cdn.example.com-")
    assert config["Comment"] == CF_MANAGED_COMMENT
    assert (
        config["DefaultCacheBehavior"]["OriginRequestPolicyId"]
        == "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    )
    assert config["DefaultCacheBehavior"]["TargetOriginId"] == "easy-x-origin"
    assert config["Enabled"] is True


def _created_config() -> dict[str, object]:
    """The config AWS echoes back right after create-distribution: already managed."""
    return _managed_distribution_config()


def _managed_distribution_config(**overrides: object) -> dict[str, object]:
    """A get-distribution-config payload whose managed fields already match."""
    config: dict[str, object] = {
        "Comment": CF_MANAGED_COMMENT,
        "Enabled": True,
        "ViewerCertificate": {
            "ACMCertificateArn": _ACM_ARN,
            "SSLSupportMethod": "sni-only",
            "MinimumProtocolVersion": "TLSv1.2_2021",
        },
        "Origins": {
            "Items": [
                {
                    "Id": "easy-x-origin",
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                        "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                        "OriginReadTimeout": 60,
                    },
                    "CustomHeaders": {
                        "Quantity": 1,
                        "Items": [
                            {
                                "HeaderName": "X-Easy-X-Origin-Key",
                                "HeaderValue": "origin-header-secret",
                            }
                        ],
                    },
                }
            ]
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "easy-x-origin",
            "ViewerProtocolPolicy": "https-only",
            "AllowedMethods": {
                "Quantity": 7,
                "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
            },
            "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
            "OriginRequestPolicyId": "b689b0a8-53d0-40ab-baf2-68738e2966ac",
        },
        "HttpVersion": "http2",
        "IsIPV6Enabled": False,
    }
    config.update(overrides)
    return config


def test_aws_ensure_distribution_reuses_a_matching_distribution() -> None:
    matching_config = _managed_distribution_config()
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": matching_config}),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    assert distribution.distribution_id == "dist-1"
    assert distribution.etag == "E1"
    assert len(runner.calls) == 2


def test_aws_ensure_distribution_converges_drifted_policy_and_secret() -> None:
    drifted_config = _managed_distribution_config()
    drifted_config["Comment"] = "old-comment"
    drifted_config["Enabled"] = False
    drifted_config["HttpVersion"] = "http1.1"
    drifted_config["ViewerCertificate"] = {
        "ACMCertificateArn": "arn:aws:acm:us-east-1:1:certificate/old"
    }
    origins = drifted_config["Origins"]
    assert isinstance(origins, dict)
    origin = origins["Items"][0]
    assert isinstance(origin, dict)
    origin["CustomHeaders"] = {"Quantity": 0, "Items": []}
    behavior = drifted_config["DefaultCacheBehavior"]
    assert isinstance(behavior, dict)
    behavior["CachePolicyId"] = "216adef6-5c7f-47e4-b989-5492eafa07d3"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted_config}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("new-secret"),
    )
    assert distribution.etag == "E2"
    command, _, stdin, _ = runner.calls[-1]
    assert "update-distribution" in command
    updated_config = json.loads(stdin or b"{}")
    assert updated_config["Enabled"] is True
    assert updated_config["ViewerCertificate"]["ACMCertificateArn"] == _ACM_ARN
    assert (
        updated_config["DefaultCacheBehavior"]["OriginRequestPolicyId"]
        == "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    )
    assert updated_config["Origins"]["Items"][0]["CustomHeaders"]["Items"][0]["HeaderValue"] == (
        "new-secret"
    )
    assert updated_config["HttpVersion"] == "http2"
    assert updated_config["IsIPV6Enabled"] is False
    assert updated_config["DefaultCacheBehavior"]["CachePolicyId"] == (
        "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
    )
    # A non-managed leaf the user tuned must survive the converge write-back.
    assert updated_config["Origins"]["Items"][0]["CustomOriginConfig"]["OriginReadTimeout"] == 60


def test_aws_delete_distribution_redacts_the_origin_header_in_failures() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionConfig": {
                        "Enabled": True,
                        "Origins": {
                            "Items": [
                                {
                                    "CustomHeaders": {
                                        "Quantity": 1,
                                        "Items": [
                                            {
                                                "HeaderName": "X-Easy-X-Origin-Key",
                                                "HeaderValue": "header-secret-value",
                                            }
                                        ],
                                    }
                                }
                            ]
                        },
                    },
                    "ETag": "E1",
                }
            ),
            CommandResult(1, "", "validation failed for header-secret-value"),
        ]
    )
    with pytest.raises(CloudApiError) as excinfo:
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )
    message = str(excinfo.value)
    assert "header-secret-value" not in message
    assert "***" in message


def test_aws_ensure_distribution_refuses_unmanaged_and_malformed_distribution() -> None:
    unmanaged_runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                comment="user-owned",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError, match="not managed by easy_x"):
        AwsCloudFrontAdapter(unmanaged_runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("secret"),
        )
    assert len(unmanaged_runner.calls) == 1

    malformed_runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": {"Origins": {"Items": []}}}),
        ]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(malformed_runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("secret"),
        )


def test_aws_ensure_distribution_refuses_an_alias_pointing_at_another_origin() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                origin_domain="other.example.com",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_aws_delete_distribution_disables_waits_and_deletes() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            _aws_result(
                {"Distribution": _distribution_description("dist-1"), "ETag": "E2"}
            ),
            _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E2"}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E2"}),
            _aws_result({}),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=60.0
    )
    commands = [call[0] for call in runner.calls]
    assert "update-distribution" in commands[1]
    disabled = json.loads(runner.calls[1][2] or b"{}")
    assert disabled == {"Enabled": False}
    assert "E1" in commands[1]
    assert "get-distribution" in commands[2]
    assert "get-distribution" in commands[3]
    assert "delete-distribution" in commands[4]
    assert "E2" in commands[4]
    assert clock.sleeps == [10.0]


def test_aws_delete_distribution_times_out_waiting_for_deployment() -> None:
    clock = _FakeClock()
    in_progress = _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E2"})
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            _aws_result(
                {"Distribution": _distribution_description("dist-1"), "ETag": "E2"}
            ),
            in_progress,
            in_progress,
            in_progress,
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=15.0
        )


def test_aws_delete_distribution_does_not_swallow_failures() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": False}, "ETag": "E1"}),
            CommandResult(1, "", "distribution in use"),
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )


# --- Certbot ----------------------------------------------------------------------


def _certbot_adapter(
    runner: _ScriptedRunner | _RespondingRunner, root: Path
) -> tuple[CertbotAdapter, Path]:
    letsencrypt = root / "letsencrypt"
    return CertbotAdapter(runner, AtomicFileStore(), letsencrypt_dir=letsencrypt), letsencrypt


def _write_lineage(letsencrypt: Path, lineage: str = "easy_x") -> None:
    store = AtomicFileStore()
    live = letsencrypt / "live" / lineage
    for name in ("cert.pem", "privkey.pem", "fullchain.pem"):
        store.write_atomic(live / name, b"placeholder")


def test_certbot_issue_writes_temporary_credentials_and_cleans_up(tmp_path: Path) -> None:
    observed_modes: list[int] = []

    def responder(command: tuple[str, ...], stdin: bytes | None) -> CommandResult:
        if command[1] == "certonly":
            credentials = Path(command[command.index("--dns-cloudflare-credentials") + 1])
            observed_modes.append(stat.S_IMODE(credentials.stat().st_mode))
            return CommandResult(0, "", "")
        return CommandResult(0, _OPENSSL_X509_OUTPUT, "")

    runner = _RespondingRunner(responder)
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    token = _CERTBOT_CF_TOKEN
    info = adapter.issue_or_renew_dns_cf(
        "easy_x", ["Example.com", "www.example.com"], cf_token=token, staging=True
    )
    assert info.lineage == "easy_x"
    assert info.domains == ("example.com", "www.example.com")
    assert info.not_after_utc == datetime(2030, 6, 1, tzinfo=timezone.utc)
    assert info.sha256_fingerprint == "ab" * 32
    assert observed_modes == [0o600]
    assert not (letsencrypt / ".easy_x-tmp" / "cf-easy_x.ini").exists()
    command = runner.calls[0][0]
    assert "--expand" in command
    assert "--staging" in command
    assert command[command.index("--config-dir") + 1] == str(letsencrypt)
    assert command[command.index("--work-dir") + 1] == str(letsencrypt / "work")
    assert command[command.index("--logs-dir") + 1] == str(letsencrypt / "logs")
    assert command[command.index("--cert-name") + 1] == "easy_x"
    assert command.count("-d") == 2
    assert all(token.reveal() not in argument for argument in command)


def test_certbot_issue_removes_credentials_when_certbot_fails(tmp_path: Path) -> None:
    runner = _ScriptedRunner([CommandResult(1, "", "challenge failed")])
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    token = _CERTBOT_CF_TOKEN
    with pytest.raises(CloudApiError) as excinfo:
        adapter.issue_or_renew_dns_cf("easy_x", ["example.com"], cf_token=token)
    assert token.reveal() not in str(excinfo.value)
    assert not (letsencrypt / ".easy_x-tmp" / "cf-easy_x.ini").exists()


def test_certbot_issue_reports_a_missing_lineage_after_success(tmp_path: Path) -> None:
    runner = _ScriptedRunner([CommandResult(0, "", "")])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.issue_or_renew_dns_cf("easy_x", ["example.com"], cf_token=_CERTBOT_CF_TOKEN)


@pytest.mark.parametrize("lineage", ["../evil", ".", "..", "a" * 65])
def test_certbot_rejects_unsafe_lineages(lineage: str, tmp_path: Path) -> None:
    adapter, _ = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    with pytest.raises(ValidationError):
        adapter.read_cert_info(lineage)


def test_certbot_read_cert_info_returns_none_without_certificate_files(tmp_path: Path) -> None:
    adapter, letsencrypt = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    assert adapter.read_cert_info("easy_x") is None
    AtomicFileStore().write_atomic(letsencrypt / "live" / "easy_x" / "cert.pem", b"placeholder")
    assert adapter.read_cert_info("easy_x") is None


def test_certbot_delete_lineage_passes_config_dir_and_reports_failures(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", "boom"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    with pytest.raises(CloudApiError):
        adapter.delete_lineage("easy_x")
    command = runner.calls[1][0]
    assert command[1] == "delete"
    assert command[command.index("--config-dir") + 1] == str(letsencrypt)


def test_certbot_delete_lineage_is_idempotent_for_a_missing_lineage(tmp_path: Path) -> None:
    runner = _ScriptedRunner([])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    adapter.delete_lineage("easy_x")
    assert runner.calls == []


def test_certbot_delete_lineage_accepts_a_vanished_certificate(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", "No certificate found with name easy_x"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    adapter.delete_lineage("easy_x")
    assert runner.calls[1][0][1] == "delete"


def test_certbot_verify_tls_handshake_fingerprint_matches(tmp_path: Path) -> None:
    fingerprint = "ab" * 32
    x509_output = f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    runner = _ScriptedRunner(
        [CommandResult(0, _S_CLIENT_OUTPUT, ""), CommandResult(0, x509_output, "")]
    )
    adapter, _ = _certbot_adapter(runner, tmp_path)
    actual = adapter.verify_tls_handshake_fingerprint(
        "cdn.example.com", 443, expected_sha256=fingerprint, resolve_ip="203.0.113.5"
    )
    assert actual == fingerprint
    command, _, stdin, timeout = runner.calls[0]
    assert command[1] == "s_client"
    assert command[command.index("-servername") + 1] == "cdn.example.com"
    assert command[command.index("-connect") + 1] == "203.0.113.5:443"
    assert stdin == b""
    assert timeout == 15.0
    assert runner.calls[1][2] == (
        b"-----BEGIN CERTIFICATE-----\nMIIBFAKE\n-----END CERTIFICATE-----\n"
    )


def test_certbot_verify_tls_handshake_fingerprint_detects_a_mismatch(tmp_path: Path) -> None:
    x509_output = f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    runner = _ScriptedRunner(
        [CommandResult(0, _S_CLIENT_OUTPUT, ""), CommandResult(0, x509_output, "")]
    )
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", 443, expected_sha256="cd" * 32)


def test_certbot_verify_tls_handshake_fingerprint_reports_command_failures(
    tmp_path: Path,
) -> None:
    runner = _ScriptedRunner([CommandResult(1, "", "connect: Connection refused")])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", 443, expected_sha256="ab" * 32)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_certbot_verify_tls_handshake_fingerprint_validates_the_port(
    port: int, tmp_path: Path
) -> None:
    adapter, _ = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    with pytest.raises(ValidationError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", port, expected_sha256="ab" * 32)


def test_aws_delete_distribution_waits_when_already_disabled() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": False}, "ETag": "E1"}),
            _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E1"}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E1"}),
            _aws_result({}),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=60.0
    )
    commands = [call[0] for call in runner.calls]
    assert not any("update-distribution" in command for command in commands)
    assert "get-distribution" in commands[1]
    assert "delete-distribution" in commands[3]
    assert clock.sleeps == [10.0]


def test_aws_delete_distribution_treats_a_missing_distribution_as_deleted() -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(
                1,
                "",
                "An error occurred (NoSuchDistribution) when calling the "
                "GetDistributionConfig operation",
            )
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "gone"
    )
    assert len(runner.calls) == 1


def test_aws_delete_acm_certificate_tolerates_a_missing_certificate() -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(
                1,
                "",
                "An error occurred (ResourceNotFoundException) when calling the "
                "DeleteCertificate operation",
            )
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    assert len(runner.calls) == 1


def test_aws_ensure_acm_certificate_follows_pagination_and_prefers_issued() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": "arn:aws:acm:us-east-1:1:certificate/pending",
                            "Status": "PENDING_VALIDATION",
                        }
                    ],
                    "NextToken": "page-2",
                }
            ),
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": _ACM_ARN,
                            "Status": "ISSUED",
                        }
                    ]
                }
            ),
            _managed_tags(),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "ISSUED",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_v.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_x.acm-validations.aws.",
                                }
                            }
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_v.sub.example.com.", "_x.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert any("--next-token" in command for command in commands)
    assert not any("request-certificate" in command for command in commands)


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
                                "headers": {
                                    ORIGIN_KEY_HEADER: {"operation": "set", "value": "x"}
                                }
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


_MANAGED_DRIFT_PATHS: tuple[tuple[str, object], ...] = (
    ("Comment", "old-comment"),
    ("Enabled", False),
    ("ViewerCertificate.ACMCertificateArn", "arn:aws:acm:us-east-1:1:certificate/old"),
    ("Origins.Items.0.CustomHeaders", {"Quantity": 0, "Items": []}),
    ("DefaultCacheBehavior.ViewerProtocolPolicy", "allow-all"),
    (
        "DefaultCacheBehavior.AllowedMethods",
        {"Quantity": 1, "Items": ["GET"], "CachedMethods": {"Quantity": 1, "Items": ["GET"]}},
    ),
    ("DefaultCacheBehavior.CachePolicyId", "216adef6-5c7f-47e4-b989-5492eafa07d3"),
    ("DefaultCacheBehavior.OriginRequestPolicyId", "216adef6-5c7f-47e4-b989-5492eafa07d3"),
    ("HttpVersion", "http1.1"),
    ("IsIPV6Enabled", True),
    ("Origins.Items.0.CustomOriginConfig.OriginProtocolPolicy", "http-only"),
    (
        "Origins.Items.0.CustomOriginConfig.OriginSslProtocols",
        {"Quantity": 1, "Items": ["TLSv1"]},
    ),
    ("Origins.Items.0.CustomOriginConfig.HTTPPort", 8080),
    ("Origins.Items.0.CustomOriginConfig.HTTPSPort", 8443),
    ("ViewerCertificate.SSLSupportMethod", "default"),
    ("ViewerCertificate.MinimumProtocolVersion", "TLSv1"),
)


def _set_path(node: object, path: str, value: object) -> None:
    keys = path.split(".")
    for key in keys[:-1]:
        node = node[int(key)] if isinstance(node, list) else node[key]  # type: ignore[index]
    last = keys[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value  # type: ignore[index]


def _get_path(node: object, path: str) -> object:
    for key in path.split("."):
        node = node[int(key)] if isinstance(node, list) else node[key]  # type: ignore[index]
    return node


@pytest.mark.parametrize(("path", "wrong_value"), _MANAGED_DRIFT_PATHS)
def test_aws_ensure_distribution_converges_every_managed_field(
    path: str, wrong_value: object
) -> None:
    drifted = _managed_distribution_config()
    _set_path(drifted, path, wrong_value)
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    assert distribution.etag == "E2"
    command, _, stdin, _ = runner.calls[-1]
    assert "update-distribution" in command
    written = json.loads(stdin or b"{}")
    assert _get_path(written, path) == _get_path(_managed_distribution_config(), path)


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
            ("GET", _cf_url("/zones/zone-1/rulesets?cursor=cursor-1&per_page=100")): (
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


def _acm_summary(**overrides: object) -> dict[str, object]:
    summary: dict[str, object] = {
        "DomainName": "sub.example.com",
        "CertificateArn": _ACM_ARN,
        "Status": "PENDING_VALIDATION",
    }
    summary.update(overrides)
    return summary


def _managed_tags() -> CommandResult:
    return _aws_result({"Tags": [{"Key": CF_MANAGED_COMMENT, "Value": CF_MANAGED_TAG_VALUE}]})


def _pending_describe(**certificate: object) -> CommandResult:
    document: dict[str, object] = {"Status": "PENDING_VALIDATION"}
    document.update(certificate)
    return _aws_result({"Certificate": document})


def test_aws_ensure_acm_certificate_skips_an_expired_pending_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        _acm_summary(CreatedAt="2023-12-30T00:00:00+00:00")
                    ]
                }
            ),
            _managed_tags(),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    commands = [call[0] for call in runner.calls]
    # The stale certificate is skipped without a describe call: the request comes next.
    assert any("request-certificate" in command for command in commands)


def test_aws_ensure_acm_certificate_accepts_a_naive_pending_timestamp() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        _acm_summary(CreatedAt="2024-01-01T00:00:00")
                    ]
                }
            ),
            _managed_tags(),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    assert not any("request-certificate" in call[0] for call in runner.calls)


def test_aws_ensure_acm_certificate_requires_validation_records_to_reuse() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _pending_describe(),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert any("request-certificate" in call[0] for call in runner.calls)


def test_aws_delete_acm_certificate_retries_while_the_distribution_releases_it() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            CommandResult(1, "", "An error occurred (ResourceInUseException)"),
            CommandResult(1, "", "An error occurred (ResourceInUseException)"),
            _aws_result({}),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    assert len(runner.calls) == 3
    assert clock.sleeps == [10.0, 10.0]


def test_aws_delete_acm_certificate_gives_up_after_three_in_use_failures() -> None:
    runner = _ScriptedRunner(
        [CommandResult(1, "", "An error occurred (ResourceInUseException)")] * 3
    )
    with pytest.raises(CloudApiError, match="ResourceInUseException"):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
        )
    assert len(runner.calls) == 3


def test_aws_ensure_distribution_removes_the_default_certificate() -> None:
    drifted = _managed_distribution_config()
    viewer = drifted["ViewerCertificate"]
    assert isinstance(viewer, dict)
    viewer["CloudFrontDefaultCertificate"] = True
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    written = json.loads(runner.calls[-1][2] or b"{}")
    assert "CloudFrontDefaultCertificate" not in written["ViewerCertificate"]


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


def test_certbot_delete_lineage_tolerates_a_marker_past_the_truncation_point(
    tmp_path: Path,
) -> None:
    padding = "x" * 400
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", padding + " No certificate found with name easy_x"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)

    adapter.delete_lineage("easy_x")

    assert runner.calls[1][0][1] == "delete"


def test_aws_ensure_acm_certificate_reuses_a_pending_certificate_without_created_at() -> None:
    records = {
        "DomainValidationOptions": [
            {
                "ResourceRecord": {
                    "Name": "_x.sub.example.com.",
                    "Type": "CNAME",
                    "Value": "_y.acm-validations.aws.",
                }
            }
        ]
    }
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _pending_describe(**records),
            _pending_describe(**records),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    assert not any("request-certificate" in call[0] for call in runner.calls)


def _cname_record() -> dict[str, object]:
    return {
        "Name": "_x.sub.example.com.",
        "Type": "CNAME",
        "Value": "_y.acm-validations.aws.",
    }


@pytest.mark.parametrize(
    "describe_payload",
    [
        {"Status": "FAILED", "DomainValidationOptions": [{"ResourceRecord": _cname_record()}]},
        {
            "Status": "PENDING_VALIDATION",
            "DomainValidationOptions": [
                {"ValidationStatus": "FAILED", "ResourceRecord": _cname_record()}
            ],
        },
        {
            "Status": "PENDING_VALIDATION",
            "DomainValidationOptions": [
                {"ValidationStatus": "EXPIRED", "ResourceRecord": _cname_record()}
            ],
        },
    ],
    ids=["certificate-failed", "option-failed", "option-expired"],
)
def test_aws_ensure_acm_certificate_never_reuses_a_dead_pending_certificate(
    describe_payload: dict[str, object],
) -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _aws_result({"Certificate": describe_payload}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "PENDING_VALIDATION",
                        "DomainValidationOptions": [{"ResourceRecord": _cname_record()}],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert any("request-certificate" in command for command in commands)


def test_aws_list_acm_certificates_follows_next_token_and_reads_tags() -> None:
    second_arn = "arn:aws:acm:us-east-1:123456789012:certificate/def"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": _ACM_ARN,
                            "InUseBy": ["E1DIST"],
                        }
                    ],
                    "NextToken": "page-2",
                }
            ),
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "cdn.example.com", "CertificateArn": second_arn}
                    ]
                }
            ),
            _aws_result({"Tags": [{"Key": CF_MANAGED_COMMENT, "Value": "true"}]}),
            _aws_result({"Tags": []}),
        ]
    )

    certificates = AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
        _ACCESS_KEY, _SECRET_KEY
    )

    assert [
        (item.arn, item.domain_name, item.in_use_by, item.tags) for item in certificates
    ] == [
        (_ACM_ARN, "sub.example.com", ("E1DIST",), {CF_MANAGED_COMMENT: "true"}),
        (second_arn, "cdn.example.com", (), {}),
    ]
    commands = [call[0] for call in runner.calls]
    assert commands[0] == (
        "aws",
        "acm",
        "list-certificates",
        "--region",
        "us-east-1",
        "--output",
        "json",
    )
    assert commands[1] == (
        "aws",
        "acm",
        "list-certificates",
        "--region",
        "us-east-1",
        "--next-token",
        "page-2",
        "--output",
        "json",
    )
    assert commands[2] == (
        "aws",
        "acm",
        "list-tags-for-certificate",
        "--region",
        "us-east-1",
        "--certificate-arn",
        _ACM_ARN,
        "--output",
        "json",
    )
    assert commands[3][:5] == ("aws", "acm", "list-tags-for-certificate", "--region", "us-east-1")
    assert commands[3][6] == second_arn
    _assert_credentials_only_in_env(runner, (_SECRET_KEY.reveal(),))


def test_aws_list_acm_certificates_returns_empty_for_an_empty_account() -> None:
    runner = _ScriptedRunner([_aws_result({"CertificateSummaryList": []})])
    certificates = AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert certificates == ()
    assert len(runner.calls) == 1


@pytest.mark.parametrize(
    "summary",
    [
        "not-a-mapping",
        {"DomainName": "sub.example.com"},
        {"CertificateArn": _ACM_ARN},
        {"DomainName": "sub.example.com", "CertificateArn": ""},
    ],
    ids=["not-a-mapping", "missing-arn", "missing-domain", "blank-arn"],
)
def test_aws_list_acm_certificates_rejects_malformed_summaries(summary: object) -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [summary]}),
            _aws_result({"Tags": []}),
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
            _ACCESS_KEY, _SECRET_KEY
        )


def test_aws_list_acm_certificates_propagates_a_failing_tag_lookup() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "sub.example.com", "CertificateArn": _ACM_ARN}
                    ]
                }
            ),
            CommandResult(1, "", "AccessDenied"),
        ]
    )
    with pytest.raises(CloudApiError, match="AccessDenied"):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
            _ACCESS_KEY, _SECRET_KEY
        )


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


def test_aws_ensure_distribution_rejects_empty_target_origin_id() -> None:
    config = _managed_distribution_config()
    assert isinstance(config["DefaultCacheBehavior"], dict)
    config["DefaultCacheBehavior"]["TargetOriginId"] = ""
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": config}),
        ]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_aws_list_distributions_parses_a_flat_distribution_summary() -> None:
    summary = _distribution_summary("dist-1", aliases=["a.example.com"])
    assert "DistributionConfig" not in summary
    runner = _ScriptedRunner(
        [_aws_result({"DistributionList": {"Items": [summary], "IsTruncated": False}})]
    )
    (distribution,) = AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert distribution.distribution_id == "dist-1"
    assert distribution.aliases == ("a.example.com",)
    assert distribution.origin_domain == "origin.example.com"
    assert distribution.acm_certificate_arn == _ACM_ARN
    assert distribution.comment == CF_MANAGED_COMMENT
    assert distribution.etag == ""


def test_aws_list_distributions_rejects_ambiguous_origins_without_target_origin_id() -> None:
    document = _distribution_summary("dist-1", aliases=["a.example.com"])
    document["Origins"] = {
        "Quantity": 2,
        "Items": [
            {"Id": "origin-a", "DomainName": "origin-a.example.com"},
            {"Id": "origin-b", "DomainName": "origin-b.example.com"},
        ],
    }
    runner = _ScriptedRunner(
        [_aws_result({"DistributionList": {"Items": [document], "IsTruncated": False}})]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(_ACCESS_KEY, _SECRET_KEY)


def test_aws_ensure_acm_certificate_never_reuses_an_untagged_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary(Status="ISSUED")]}),
            _aws_result({"Tags": [{"Key": "Owner", "Value": "user"}]}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[{"ResourceRecord": _cname_record()}]
            ),
        ]
    )
    arn, _ = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    commands = [call[0] for call in runner.calls]
    assert any("request-certificate" in command for command in commands)
    assert sum(1 for command in commands if command[2] == "describe-certificate") == 1


def test_aws_ensure_distribution_refuses_a_comment_that_only_starts_with_easy_x() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                comment="easy_x-user",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError, match="not managed by easy_x"):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_certbot_removes_a_stale_credentials_file_before_issuing(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [CommandResult(0, "", ""), CommandResult(0, _OPENSSL_X509_OUTPUT, "")]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    stale = letsencrypt / ".easy_x-tmp" / "cf-easy_x-cdn.ini"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("dns_cloudflare_api_token = old-token\n", encoding="utf-8")

    adapter.issue_or_renew_dns_cf("easy_x", ("direct.example.com",), cf_token=_CF_TOKEN)

    assert not stale.exists()
