"""Contract tests for the Gcore CDN adapter (fake HTTP port, fake clock)."""

import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from easy_x.adapters.gcore import GcoreAdapter
from easy_x.domain.constants import (
    GCORE_API_BASE_URL,
    GCORE_GEOFEED_URL,
    ORIGIN_KEY_HEADER,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.cloud import GcoreEdgeCertStatus, GcoreGateway, GcoreWaitResult
from easy_x.ports.system import HttpResponse
from tests.cloud.support import _FakeClock, _FakeHttpClient, _ScriptedHttpClient

_TOKEN = SecretStr("gc-" + "k" * 30)

_ORIGIN_SECRET = SecretStr("origin-secret-value")

_ACCOUNT_CNAME = "cl-1234.gcdn.co"

_USER_CNAME = "sub.example.com"

_ORIGIN_DOMAIN = "direct.example.com"

_RESOURCE_ID = 41

_CERT_ID = 42


class _FailingHttpClient:
    """HttpClient double that fails the way the urllib client fails: with the url in the text."""

    def __init__(self, message: str) -> None:
        self._message = message
        self.calls = 0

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
        self.calls += 1
        raise ExternalCommandError(self._message)


def _url(path: str) -> str:
    return f"{GCORE_API_BASE_URL}{path}"


def _json_response(document: object, *, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(document).encode("utf-8"))


def _empty_response(status: int = 201) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=b"")


def _resource_document(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "id": _RESOURCE_ID,
        "cname": _USER_CNAME,
        "status": "active",
        "sslEnabled": True,
        "sslData": _CERT_ID,
        "originGroup": 17,
        "options": {
            "use_dns01_le_challenge": {"enabled": True, "value": True},
            "staticRequestHeaders": {
                "enabled": True,
                "value": {ORIGIN_KEY_HEADER: _ORIGIN_SECRET.reveal()},
            },
        },
    }
    document.update(overrides)
    return document


def _origin_group_document(
    group_id: int = 17, name: str = "easy_x-origin", source: str = _ORIGIN_DOMAIN
) -> dict[str, object]:
    return {"id": group_id, "name": name, "sources": [{"source": source}]}


def _cert_status_document(
    status: str | None,
    *,
    detail: str = "",
    finished: str | None = None,
    next_attempt_time: str | None = None,
) -> dict[str, object]:
    if status is None:
        return {
            "id": 1,
            "statuses": [],
            "latest_status": None,
            "active": True,
            "finished": None,
        }
    return {
        "id": 1,
        "statuses": [{"id": 1, "status": status}],
        "latest_status": {"id": 1, "status": status, "error": detail, "details": ""},
        "active": status != "DONE",
        "finished": finished,
        "next_attempt_time": next_attempt_time,
    }


class _CertRecordingHttp:
    """HttpClient double recording every edge certificate name it is asked to create."""

    def __init__(self) -> None:
        self.names: list[str] = []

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
        if method == "POST" and url == _url("/cdn/sslData"):
            payload = json.loads((body or b"{}").decode("utf-8"))
            self.names.append(str(payload["name"]))
            return _json_response({"id": _CERT_ID + len(self.names)}, status=201)
        return _json_response(_resource_document())


def _adapter(http: object, clock: _FakeClock) -> GcoreAdapter:
    return GcoreAdapter(http, clock)  # type: ignore[arg-type]


def test_gcore_adapter_satisfies_the_gateway_contract() -> None:
    adapter = _adapter(_FakeHttpClient({}), _FakeClock())
    gateway: GcoreGateway = adapter
    assert gateway is adapter


def test_gcore_verify_token_reads_the_account_cname() -> None:
    http = _FakeHttpClient(
        {("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME})}
    )
    adapter = _adapter(http, _FakeClock())
    assert adapter.verify_token_and_get_account_cname(_TOKEN) == _ACCOUNT_CNAME
    method, _, headers, _ = http.calls[0]
    assert method == "GET"
    assert headers["Authorization"] == f"APIKey {_TOKEN.reveal()}"


def test_gcore_fetch_dns_nameservers_reads_the_account_info() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/dns/v2/platform/info")): _json_response(
                {
                    "Info": {
                        "name_server_1": "ns1.example.net",
                        "name_server_2": "ns2.example.net.",
                        "contact": "ops@example.net",
                    }
                }
            )
        }
    )
    assert _adapter(http, _FakeClock()).fetch_dns_nameservers(_TOKEN) == (
        "ns1.example.net",
        "ns2.example.net",
    )


@pytest.mark.parametrize(
    "document",
    [
        {"settings": {"name_server_1": "ns1.example.net", "name_server_2": "ns2.example.net"}},
        {"name_server_1": "ns1.example.net", "name_server_2": "ns2.example.net"},
    ],
)
def test_gcore_fetch_dns_nameservers_accepts_alternate_shapes(document: object) -> None:
    http = _FakeHttpClient(
        {("GET", _url("/dns/v2/platform/info")): _json_response(document)}
    )
    assert _adapter(http, _FakeClock()).fetch_dns_nameservers(_TOKEN) == (
        "ns1.example.net",
        "ns2.example.net",
    )


def test_gcore_fetch_dns_nameservers_returns_empty_for_a_malformed_document() -> None:
    http = _FakeHttpClient(
        {("GET", _url("/dns/v2/platform/info")): _json_response({"Info": {}})}
    )
    assert _adapter(http, _FakeClock()).fetch_dns_nameservers(_TOKEN) == ()


def test_gcore_fetch_dns_nameservers_requires_both_servers() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/dns/v2/platform/info")): _json_response(
                {"Info": {"name_server_1": "ns1.example.net"}}
            )
        }
    )
    assert _adapter(http, _FakeClock()).fetch_dns_nameservers(_TOKEN) == ()


def test_gcore_ensure_cdn_resource_create_payload_disables_cache_and_injects_origin_key() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response([]),
            ("POST", _url("/cdn/resources")): _json_response(_resource_document(), status=201),
        }
    )
    adapter = _adapter(http, _FakeClock())
    resource = adapter.ensure_cdn_resource(
        _TOKEN,
        user_cname=_USER_CNAME,
        origin_group_id=17,
        origin_domain=_ORIGIN_DOMAIN,
        origin_header_name=ORIGIN_KEY_HEADER,
        origin_header_secret=_ORIGIN_SECRET,
    )
    assert resource.resource_id == _RESOURCE_ID
    assert resource.user_cname == _USER_CNAME
    assert resource.account_cname == _ACCOUNT_CNAME
    assert resource.origin_header_present is True
    payload = json.loads(http.calls[-1][3] or b"{}")
    assert payload["cname"] == _USER_CNAME
    assert payload["originGroup"] == 17
    assert payload["originProtocol"] == "HTTPS"
    # 新建资源时尚未创建证书：不带 sslData 就传 sslEnabled=True 会触发 Gcore HTTP 400。
    assert "sslEnabled" not in payload
    options = payload["options"]
    assert options["staticRequestHeaders"] == {
        "enabled": True,
        "value": {ORIGIN_KEY_HEADER: _ORIGIN_SECRET.reveal()},
    }
    assert options["hostHeader"] == {"enabled": True, "value": _ORIGIN_DOMAIN}
    assert options["websockets"] == {"enabled": True, "value": True}
    assert options["edge_cache_settings"] == {"enabled": True, "value": "0s"}
    # CDN 默认 30s 无回源数据就 504；WS 长连接必须调满 120s。
    assert options["proxy_read_timeout"] == {"enabled": True, "value": "120s"}
    assert options["browser_cache_settings"] == {"enabled": True, "value": "0s"}
    assert options["ignoreQueryString"] == {"enabled": False, "value": False}
    assert options["allowedHttpMethods"] == {"enabled": True, "value": ["GET", "HEAD"]}
    assert options["tls_versions"] == {"enabled": True, "value": ["TLSv1.2", "TLSv1.3"]}
    assert options["use_dns01_le_challenge"] == {"enabled": True, "value": True}


def test_gcore_ensure_cdn_resource_converges_the_resource_that_already_carries_the_cname() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                [_resource_document()]
            ),
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document()
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.ensure_cdn_resource(
        _TOKEN,
        user_cname=_USER_CNAME,
        origin_group_id=17,
        origin_domain=_ORIGIN_DOMAIN,
        origin_header_name=ORIGIN_KEY_HEADER,
        origin_header_secret=_ORIGIN_SECRET,
    )
    assert [method for method, _, _, _ in http.calls] == ["GET", "GET", "PATCH"]
    patch_payload = json.loads(http.calls[-1][3] or b"{}")
    assert patch_payload["sslEnabled"] is True
    assert patch_payload["sslData"] == _CERT_ID


def test_gcore_ensure_cdn_resource_reenables_https_when_the_certificate_is_attached() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                [_resource_document(sslEnabled=False)]
            ),
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document()
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.ensure_cdn_resource(
        _TOKEN,
        user_cname=_USER_CNAME,
        origin_group_id=17,
        origin_domain=_ORIGIN_DOMAIN,
        origin_header_name=ORIGIN_KEY_HEADER,
        origin_header_secret=_ORIGIN_SECRET,
    )
    # 控制台把 HTTPS 关掉但证书还在：收敛必须把 sslEnabled 重新打开。
    patch_payload = json.loads(http.calls[-1][3] or b"{}")
    assert patch_payload["sslEnabled"] is True
    assert patch_payload["sslData"] == _CERT_ID


def test_gcore_ensure_cdn_resource_reads_the_detail_when_the_list_omits_ssl_data() -> None:
    listed = _resource_document()
    del listed["sslData"]
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response([listed]),
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document()
            ),
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document()
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.ensure_cdn_resource(
        _TOKEN,
        user_cname=_USER_CNAME,
        origin_group_id=17,
        origin_domain=_ORIGIN_DOMAIN,
        origin_header_name=ORIGIN_KEY_HEADER,
        origin_header_secret=_ORIGIN_SECRET,
    )
    assert http.methods() == ["GET", "GET", "GET", "PATCH"]
    patch_payload = json.loads(http.calls[-1][3] or b"{}")
    assert patch_payload["sslEnabled"] is True
    assert patch_payload["sslData"] == _CERT_ID


def test_gcore_ensure_cdn_resource_converge_omits_ssl_when_no_certificate_attached() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                [_resource_document(sslEnabled=False, sslData=None)]
            ),
            # 列表条目没有 sslData：收敛会补读一次详情再判定。
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document(sslEnabled=False, sslData=None)
            ),
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document(sslEnabled=False, sslData=None)
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.ensure_cdn_resource(
        _TOKEN,
        user_cname=_USER_CNAME,
        origin_group_id=17,
        origin_domain=_ORIGIN_DOMAIN,
        origin_header_name=ORIGIN_KEY_HEADER,
        origin_header_secret=_ORIGIN_SECRET,
    )
    patch_payload = json.loads(http.calls[-1][3] or b"{}")
    assert "sslEnabled" not in patch_payload
    assert "sslData" not in patch_payload


def test_gcore_post_is_never_retried_on_a_server_error() -> None:
    http = _ScriptedHttpClient([HttpResponse(502, {}, b"")])
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    with pytest.raises(CloudApiError) as excinfo:
        adapter.purge_resource_cache(_TOKEN, _RESOURCE_ID)
    assert "http 502" in str(excinfo.value)
    assert len(http.calls) == 1
    assert clock.sleeps == []


def test_gcore_get_retries_502_and_429_with_backoff() -> None:
    http = _ScriptedHttpClient(
        [
            HttpResponse(502, {}, b""),
            HttpResponse(429, {"Retry-After": "2"}, b""),
            _json_response({"addresses": ["198.51.100.0/24"]}),
        ]
    )
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    ip_list = adapter.fetch_origin_ip_list()
    assert ip_list.ipv4_cidrs == ("198.51.100.0/24",)
    assert clock.sleeps == [1.0, 2.0]
    assert [method for method, _ in http.calls] == ["GET", "GET", "GET"]


def test_gcore_get_retries_a_transport_timeout() -> None:
    http = _FailingHttpClient("https request to api.gcore.com failed: timed out")
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    with pytest.raises(CloudApiError):
        adapter.verify_token_and_get_account_cname(_TOKEN)
    assert http.calls == 3
    assert clock.sleeps == [1.0, 2.0]


def test_gcore_delete_routes_treat_404_as_already_deleted() -> None:
    http = _FakeHttpClient(
        {
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): HttpResponse(404, {}, b""),
            ("DELETE", _url("/cdn/origin_groups/17")): HttpResponse(404, {}, b""),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.delete_cdn_resource(_TOKEN, _RESOURCE_ID)
    adapter.delete_origin_group(_TOKEN, 17)


def test_gcore_delete_cdn_resource_deactivates_and_unlinks_ssl_before_deleting() -> None:
    http = _FakeHttpClient(
        {
            ("PATCH", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document(active=False, sslEnabled=False, sslData=None)
            ),
            ("DELETE", _url(f"/cdn/resources/{_RESOURCE_ID}")): _empty_response(204),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.delete_cdn_resource(_TOKEN, _RESOURCE_ID)
    assert http.methods() == ["PATCH", "DELETE"]
    patch_payload = json.loads(http.calls[0][3] or b"{}")
    assert patch_payload == {"active": False, "sslEnabled": False, "sslData": None}


def test_gcore_delete_edge_certificate_retries_the_409_busy_response() -> None:
    http = _ScriptedHttpClient(
        [HttpResponse(409, {}, b""), HttpResponse(409, {}, b""), _empty_response(200)]
    )
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    adapter.delete_edge_certificate(_TOKEN, _CERT_ID)
    assert len(http.calls) == 3
    assert clock.sleeps == [2.0, 2.0]


def test_gcore_issue_certificate_fails_fast_without_managed_dns() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document(
                    options={"use_dns01_le_challenge": {"enabled": True, "value": False}}
                )
            )
        }
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)
    assert "Managed DNS" in str(excinfo.value)
    assert [method for method, _, _, _ in http.calls] == ["GET"]


def test_gcore_issue_certificate_rejects_a_missing_positive_cert_id() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response({"id": 0}, status=201),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)
    assert "certificate id" in str(excinfo.value)
    assert len(http.calls) == 2


def test_gcore_issue_certificate_creates_and_attaches_the_edge_certificate() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response({"id": _CERT_ID}, status=201),
            _json_response(_resource_document()),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    status = adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)
    assert status == GcoreEdgeCertStatus(
        cert_id=_CERT_ID, status="PENDING", use_dns01_le_challenge=True
    )
    assert [call[0] for call in http.calls] == ["GET", "POST", "PATCH"]
    assert http.calls[2][1] == _url(f"/cdn/resources/{_RESOURCE_ID}")


def test_gcore_issue_certificate_uses_unique_names_across_calls() -> None:
    http = _CertRecordingHttp()
    adapter = _adapter(http, _FakeClock())
    adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)
    adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)
    assert len(http.names) == 2
    assert all(name.startswith(f"easy_x-{_USER_CNAME}-") for name in http.names)
    assert http.names[0] != http.names[1]


def test_gcore_issue_certificate_caps_the_name_length_of_a_long_cname() -> None:
    long_cname = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.com"
    http = _CertRecordingHttp()
    adapter = _adapter(http, _FakeClock())
    adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=long_cname)
    name = http.names[0]
    assert len(name) <= 128
    assert name.startswith("easy_x-")
    # 截断丢掉的是 CNAME 尾巴，前缀与 8 位随机后缀必须原样保留。
    assert len(name.rsplit("-", 1)[1]) == 8


def test_gcore_retry_certificate_reissues_when_force_retry_returns_400() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response({"errors": {"certificate": ["no scheduled retry"]}}, status=400),
            # 400 的文案不公开：先核一次状态，确认终态 FAILED 才重签。
            _json_response(
                _cert_status_document("FAILED", finished="2026-05-01T00:10:00Z")
            ),
            _json_response(_resource_document()),
            _json_response({"id": 99}, status=201),
            _json_response(_resource_document(sslData=99)),
            _empty_response(200),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    retried = adapter.retry_edge_le_certificate(
        _TOKEN, _RESOURCE_ID, cert_id=_CERT_ID, user_cname=_USER_CNAME
    )
    assert retried.cert_id == 99
    # 重签之前先向状态接口确认“已无下次排期”。
    assert http.calls[:2] == [
        ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry")),
        ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")),
    ]
    assert ("POST", _url("/cdn/sslData")) in http.calls
    assert ("DELETE", _url(f"/cdn/sslData/{_CERT_ID}")) in http.calls


def test_gcore_retry_certificate_keeps_the_certificate_when_400_still_has_a_retry() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response({"errors": {"certificate": ["busy"]}}, status=400),
            # 还能等到 Gcore 排的下一次尝试：这不是“已无下次排期”，绝不能重签。
            _json_response(
                _cert_status_document("FAILED", next_attempt_time="2026-05-01T00:15:00Z")
            ),
            # 后面这几条只在“跳过状态核验直接重签”的回归下才会被消费。
            _json_response(_resource_document()),
            _json_response({"id": 99}, status=201),
            _json_response(_resource_document(sslData=99)),
            _empty_response(200),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.retry_edge_le_certificate(
            _TOKEN, _RESOURCE_ID, cert_id=_CERT_ID, user_cname=_USER_CNAME
        )
    assert "http 400" in str(excinfo.value)
    # 只发了 force-retry 与状态核验：没有任何换绑新证书的动作。
    assert http.calls == [
        ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry")),
        ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")),
    ]


def test_gcore_retry_certificate_reports_the_original_400_when_the_reissue_fails() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response({"errors": {"certificate": ["no scheduled retry"]}}, status=400),
            _json_response(
                _cert_status_document("FAILED", finished="2026-05-01T00:10:00Z")
            ),
            # 确实已无下次排期，但资源没开 DNS-01：重签这一步直接失败。
            _json_response(_resource_document(options={})),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.retry_edge_le_certificate(
            _TOKEN, _RESOURCE_ID, cert_id=_CERT_ID, user_cname=_USER_CNAME
        )
    message = str(excinfo.value)
    # 触发重签的原因和重签失败的原因都要留下，否则排障只剩半条线索。
    assert "returned http 400" in message
    assert "Managed DNS" in message
    assert ("POST", _url("/cdn/sslData")) not in http.calls


def test_gcore_retry_certificate_reports_the_original_400_when_the_status_check_fails() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response({"errors": {"certificate": ["no scheduled retry"]}}, status=400),
            _json_response({"detail": "forbidden"}, status=403),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.retry_edge_le_certificate(
            _TOKEN, _RESOURCE_ID, cert_id=_CERT_ID, user_cname=_USER_CNAME
        )
    message = str(excinfo.value)
    assert "returned http 400" in message
    assert "鉴权失败" in message
    # 安全失败：核状态失败就收手，不能拿猜测去重签。
    assert http.calls == [
        ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry")),
        ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")),
    ]


def test_gcore_retry_certificate_raises_a_forbidden_error_without_reissuing() -> None:
    http = _ScriptedHttpClient([_json_response({"detail": "forbidden"}, status=403)])
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.retry_edge_le_certificate(
            _TOKEN, _RESOURCE_ID, cert_id=_CERT_ID, user_cname=_USER_CNAME
        )
    assert "鉴权失败" in str(excinfo.value)
    assert http.calls == [("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry"))]


def test_gcore_wait_edge_ready_polls_one_hundred_eighty_times_then_only_warns() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document(status="processed")
            ),
            ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")): _json_response(
                _cert_status_document(None)
            ),
        }
    )
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    progress: list[tuple[int, int, float, str]] = []
    result = adapter.wait_edge_ready(
        _TOKEN,
        _RESOURCE_ID,
        user_cname=_USER_CNAME,
        cert_id=_CERT_ID,
        on_progress=lambda attempt, total, elapsed, status: progress.append(
            (attempt, total, elapsed, status)
        ),
    )
    assert isinstance(result, GcoreWaitResult)
    assert result.ready is False
    assert result.attempts == 180
    assert result.cert_id == _CERT_ID
    assert result.resource_status == "processed"
    assert result.cert_status == "PENDING"
    assert result.warning is not None
    assert "apply-cloud" in result.warning
    assert result.elapsed_seconds == 1790.0
    # 30 秒节流：首次、每 3 次（=30s）一次，最后一次必打
    reported = [entry[0] for entry in progress]
    assert reported[:-1] == list(range(1, 179, 3))
    assert reported[-1] == 180
    assert len(progress) == 61
    assert progress[-1] == (180, 180, 1790.0, "processed")


def test_gcore_wait_edge_ready_force_retries_a_failed_certificate() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response(_cert_status_document("FAILED", detail="dns-01 not propagated")),
            _empty_response(),
            _json_response(_resource_document()),
            _json_response(_cert_status_document("DONE")),
        ]
    )
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    result = adapter.wait_edge_ready(
        _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID
    )
    assert result.ready is True
    assert result.attempts == 2
    assert result.cert_id == _CERT_ID
    assert result.warning is None
    # 传播期只做纯 force-retry（不经过可能重签的 retry_edge_le_certificate）。
    assert http.calls[2] == ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry"))
    assert ("POST", _url("/cdn/sslData")) not in http.calls


def test_gcore_wait_edge_ready_ignores_a_rate_limited_acceleration() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response(
                _cert_status_document(
                    "FAILED",
                    detail="acme challenge not propagated",
                    next_attempt_time="2026-05-01T00:15:00Z",
                )
            ),
            # 传播期加速遇到 429：三次退避后放弃，但绝不能转去重签证书。
            HttpResponse(429, {}, b""),
            HttpResponse(429, {}, b""),
            HttpResponse(429, {}, b""),
            _json_response(_resource_document()),
            _json_response(_cert_status_document("DONE")),
        ]
    )
    result = _adapter(http, _FakeClock()).wait_edge_ready(
        _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID
    )
    assert result.ready is True
    assert result.attempts == 2
    assert ("POST", _url("/cdn/sslData")) not in http.calls
    assert all(method != "DELETE" for method, _ in http.calls)


def test_gcore_wait_edge_ready_reissues_once_before_giving_up() -> None:
    failed = _json_response(
        _cert_status_document(
            "FAILED", detail="rate limited", finished="2026-05-01T00:10:00Z"
        )
    )
    http = _ScriptedHttpClient(
        [
            # 轮询 1：证书 FAILED，唯一的一次补救额度花在 force-retry 上。
            _json_response(_resource_document()),
            failed,
            # force-retry 配额耗尽（429 三次退避后仍被拒）→ 重签一张新证书。
            HttpResponse(429, {}, b""),
            HttpResponse(429, {}, b""),
            HttpResponse(429, {}, b""),
            _json_response(_resource_document()),
            _json_response({"id": 99}, status=201),
            _json_response(_resource_document()),
            # 资源已指向 99：旧证书 42 立刻回收，不留孤儿。
            _empty_response(200),
            # 轮询 2：新证书也 FAILED，补救额度已用尽 → 抛错。
            _json_response(_resource_document()),
            failed,
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.wait_edge_ready(
            _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID
        )
    assert "cert_id=99" in str(excinfo.value)
    assert "rate limited" in str(excinfo.value)
    reissues = [call for call in http.calls if call == ("POST", _url("/cdn/sslData"))]
    assert len(reissues) == 1
    # 重签只有 1 次，因此 force-retry 也只针对旧证书发过 1 批（不再有第二次补救）。
    forced = {call[1] for call in http.calls if call[1].endswith("/force-retry")}
    assert forced == {_url(f"/cdn/sslData/{_CERT_ID}/force-retry")}
    assert ("DELETE", _url(f"/cdn/sslData/{_CERT_ID}")) in http.calls


def test_gcore_wait_edge_ready_raises_when_the_last_poll_is_failed() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(
                _resource_document()
            ),
            ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")): _json_response(
                _cert_status_document(
                    "FAILED",
                    detail="dns-01 not propagated",
                    finished="2026-05-01T00:10:00Z",
                )
            ),
            ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry")): _empty_response(200),
        }
    )
    adapter = _adapter(http, _FakeClock())
    # max_attempts=1：补救跑完后轮询就结束了，末次状态是 FAILED 时绝不能降级成“超时告警”。
    with pytest.raises(CloudApiError) as excinfo:
        adapter.wait_edge_ready(
            _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID, max_attempts=1
        )
    assert "status=FAILED" in str(excinfo.value)
    assert "cert_id=42" in str(excinfo.value)
    assert "dns-01 not propagated" in str(excinfo.value)


def test_gcore_wait_edge_ready_keeps_polling_while_gcore_schedules_retries() -> None:
    http = _ScriptedHttpClient(
        [
            # 首次传播期：ACME 失败一次，Gcore 已安排 15 分钟后的自动重试。
            _json_response(_resource_document()),
            _json_response(
                _cert_status_document(
                    "FAILED",
                    detail="acme challenge not propagated",
                    next_attempt_time="2026-05-01T00:15:00Z",
                )
            ),
            _empty_response(),
            # 轮询 2：新尝试尚未完成，绝不能当成终态报错。
            _json_response(_resource_document()),
            _json_response(
                _cert_status_document(
                    "FAILED",
                    detail="acme challenge not propagated",
                    next_attempt_time="2026-05-01T00:30:00Z",
                )
            ),
            _json_response(_resource_document()),
            _json_response(
                _cert_status_document("DONE", finished="2026-05-01T00:16:00Z")
            ),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    result = adapter.wait_edge_ready(
        _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID
    )
    assert result.ready is True
    assert result.attempts == 3
    assert result.cert_status == "ACTIVE"
    assert result.warning is None


def test_gcore_issue_certificate_discards_the_certificate_when_attaching_fails() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response({"id": _CERT_ID}, status=201),
            _json_response({"errors": {"detail": "resource busy"}}, status=409),
            _empty_response(200),
        ]
    )
    adapter = _adapter(http, _FakeClock())

    with pytest.raises(CloudApiError) as excinfo:
        adapter.issue_edge_le_certificate(_TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME)

    assert str(_CERT_ID) in str(excinfo.value)
    # 没挂上资源的证书必须回收，否则就是控制台里永远看不见的孤儿。
    assert http.calls[-1] == ("DELETE", _url(f"/cdn/sslData/{_CERT_ID}"))


def test_gcore_wait_edge_ready_raises_on_a_cancelled_certificate() -> None:
    http = _ScriptedHttpClient(
        [
            _json_response(_resource_document()),
            _json_response(_cert_status_document("CANCELLED")),
        ]
    )
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.wait_edge_ready(
            _TOKEN, _RESOURCE_ID, user_cname=_USER_CNAME, cert_id=_CERT_ID
        )
    assert "CANCELLED" in str(excinfo.value)


def test_gcore_edge_cert_status_reads_the_resource_and_the_attempt() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(_resource_document()),
            ("GET", _url(f"/cdn/sslData/{_CERT_ID}/status")): _json_response(
                _cert_status_document("DONE")
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    status = adapter.get_edge_cert_status(_TOKEN, _RESOURCE_ID)
    assert status == GcoreEdgeCertStatus(
        cert_id=_CERT_ID, status="ACTIVE", use_dns01_le_challenge=True
    )


def test_gcore_auth_failure_never_echoes_the_token() -> None:
    http = _ScriptedHttpClient([HttpResponse(403, {}, b'{"errors": {"auth": "denied"}}')])
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.verify_token_and_get_account_cname(_TOKEN)
    assert "鉴权失败" in str(excinfo.value)
    assert _TOKEN.reveal() not in str(excinfo.value)


def test_gcore_transport_failure_redacts_the_token() -> None:
    http = _FailingHttpClient(f"https request failed with header APIKey {_TOKEN.reveal()}")
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(CloudApiError) as excinfo:
        adapter.delete_cdn_resource(_TOKEN, _RESOURCE_ID)
    assert _TOKEN.reveal() not in str(excinfo.value)
    assert http.calls == 1


def test_gcore_get_cdn_resource_returns_none_when_the_api_reports_404() -> None:
    http = _FakeHttpClient(
        {("GET", _url(f"/cdn/resources/{_RESOURCE_ID}")): HttpResponse(404, {}, b"")}
    )
    adapter = _adapter(http, _FakeClock())
    assert adapter.get_cdn_resource(_TOKEN, _RESOURCE_ID) is None


def test_gcore_list_cdn_resources_follows_the_next_cursor() -> None:
    first_page = [_resource_document(id=index) for index in range(1, 101)]
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                {"count": 101, "next": "page-2", "previous": None, "results": first_page}
            ),
            ("GET", _url("/cdn/resources?limit=100&offset=100")): _json_response(
                {
                    "count": 101,
                    "next": None,
                    "previous": "page-1",
                    "results": [_resource_document(id=101)],
                }
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    resources = adapter.list_cdn_resources(_TOKEN)
    assert len(resources) == 101
    assert resources[-1].resource_id == 101


def test_gcore_list_cdn_resources_pages_through_a_bare_array_body() -> None:
    first_page = [_resource_document(id=index) for index in range(1, 101)]
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(first_page),
            ("GET", _url("/cdn/resources?limit=100&offset=100")): _json_response(
                [_resource_document(id=101)]
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    resources = adapter.list_cdn_resources(_TOKEN)
    # 不带 results/next 的数组响应也得翻页，否则第 101 条起会被静默截掉。
    assert len(resources) == 101
    assert resources[-1].resource_id == 101


def test_gcore_list_cdn_resources_stops_when_the_endpoint_ignores_the_offset() -> None:
    page = [_resource_document(id=index) for index in range(1, 101)]
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(page),
            ("GET", _url("/cdn/resources?limit=100&offset=100")): _json_response(page),
        }
    )

    # 端点不认 offset 时重复页必须马上收手，不能一直拉到死循环。
    assert len(_adapter(http, _FakeClock()).list_cdn_resources(_TOKEN)) == 100


def test_gcore_ensure_origin_group_reuses_the_group_with_the_same_name() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/origin_groups?limit=100&offset=0")): _json_response(
                [_origin_group_document(source=_ORIGIN_DOMAIN)]
            )
        }
    )
    adapter = _adapter(http, _FakeClock())
    group = adapter.ensure_origin_group(
        _TOKEN, name="easy_x-origin", origin_domain=_ORIGIN_DOMAIN
    )
    assert group.group_id == 17
    assert group.origin_domain == _ORIGIN_DOMAIN
    assert group.origin_port == 443
    assert [method for method, _, _, _ in http.calls] == ["GET"]


def test_gcore_ensure_origin_group_converges_a_drifted_source() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/origin_groups?limit=100&offset=0")): _json_response(
                [_origin_group_document(source="old.example.com:8443")]
            ),
            ("PUT", _url("/cdn/origin_groups/17")): _json_response(
                _origin_group_document(source=_ORIGIN_DOMAIN)
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    group = adapter.ensure_origin_group(
        _TOKEN, name="easy_x-origin", origin_domain=_ORIGIN_DOMAIN
    )
    # 同名但回源漂移的组必须拉回本次安装的源站，否则 Gcore 会带着新的 Host 头回错源。
    assert group.origin_domain == _ORIGIN_DOMAIN
    assert group.origin_port == 443
    assert http.methods() == ["GET", "PUT"]
    assert json.loads(http.calls[-1][3] or b"{}") == {
        "name": "easy_x-origin",
        "use_next": False,
        "sources": [{"source": _ORIGIN_DOMAIN}],
    }


def test_gcore_ensure_origin_group_creates_a_custom_port_origin() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/origin_groups?limit=100&offset=0")): _json_response([]),
            ("POST", _url("/cdn/origin_groups")): _json_response(
                _origin_group_document(source="direct.example.com:8443"), status=201
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.ensure_origin_group(
        _TOKEN, name="easy_x-origin", origin_domain=_ORIGIN_DOMAIN, origin_port=8443
    )
    payload = json.loads(http.calls[-1][3] or b"{}")
    assert payload == {
        "name": "easy_x-origin",
        "sources": [{"source": "direct.example.com:8443"}],
    }


def test_gcore_fetch_origin_ip_list_splits_cidr_families() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/public-net-list")): _json_response(
                {"addresses": ["198.51.100.0/24", "2001:db8::/32", "not-a-cidr"]}
            )
        }
    )
    clock = _FakeClock()
    adapter = _adapter(http, clock)
    ip_list = adapter.fetch_origin_ip_list()
    assert ip_list.ipv4_cidrs == ("198.51.100.0/24",)
    assert ip_list.ipv6_cidrs == ("2001:db8::/32",)
    assert ip_list.fetched_at_utc.endswith("Z")


def test_gcore_fetch_public_edge_ips_strips_the_host_prefix() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/public-ip-list")): _json_response(
                {"addresses": ["198.51.100.7/32", "not-an-ip"]}
            )
        }
    )
    adapter = _adapter(http, _FakeClock())
    assert adapter.fetch_public_edge_ips() == ("198.51.100.7",)


def test_gcore_fetch_geofeed_csv_returns_the_raw_text() -> None:
    http = _FakeHttpClient(
        {("GET", GCORE_GEOFEED_URL): HttpResponse(200, {}, b"198.51.100.0/24,JP,,Tokyo,\n")}
    )
    adapter = _adapter(http, _FakeClock())
    assert "Tokyo" in adapter.fetch_geofeed_csv()


def test_gcore_public_endpoints_are_called_without_an_api_key() -> None:
    http = _FakeHttpClient(
        {("GET", _url("/cdn/public-net-list")): _json_response({"addresses": []})}
    )
    adapter = _adapter(http, _FakeClock())
    adapter.fetch_origin_ip_list()
    assert "Authorization" not in http.calls[0][2]


def test_gcore_purge_resource_cache_sends_an_empty_path_list_for_a_full_purge() -> None:
    http = _FakeHttpClient(
        {("POST", _url(f"/cdn/resources/{_RESOURCE_ID}/purge")): _empty_response()}
    )
    adapter = _adapter(http, _FakeClock())
    adapter.purge_resource_cache(_TOKEN, _RESOURCE_ID)
    adapter.purge_resource_cache(_TOKEN, _RESOURCE_ID, paths=("/subscribe",))
    assert json.loads(http.calls[0][3] or b"{}") == {"paths": []}
    assert json.loads(http.calls[1][3] or b"{}") == {"paths": ["/subscribe"]}


def test_gcore_rejects_a_malformed_origin_header_name() -> None:
    adapter = _adapter(_FakeHttpClient({}), _FakeClock())
    with pytest.raises(ValidationError):
        adapter.ensure_cdn_resource(
            _TOKEN,
            user_cname=_USER_CNAME,
            origin_group_id=17,
            origin_domain=_ORIGIN_DOMAIN,
            origin_header_name="  ",
            origin_header_secret=_ORIGIN_SECRET,
        )


def test_gcore_rejects_an_invalid_token_before_any_request() -> None:
    http = _FakeHttpClient({})
    adapter = _adapter(http, _FakeClock())
    with pytest.raises(ValidationError) as excinfo:
        adapter.verify_token_and_get_account_cname(SecretStr("short"))
    assert "short" not in str(excinfo.value)
    assert http.calls == []


def test_gcore_resource_document_with_disabled_static_headers_reports_no_origin_header() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                [
                    _resource_document(
                        options={
                            "staticRequestHeaders": {
                                "enabled": False,
                                "value": {ORIGIN_KEY_HEADER: _ORIGIN_SECRET.reveal()},
                            }
                        }
                    )
                ]
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    resources = adapter.list_cdn_resources(_TOKEN)
    # enabled=false 的 headers 不会真的发给源站，不能算“已收敛”。
    assert resources[0].origin_header_present is False


def test_gcore_resource_document_without_options_reports_no_origin_header() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/clients/me")): _json_response({"cname": _ACCOUNT_CNAME}),
            ("GET", _url("/cdn/resources?limit=100&offset=0")): _json_response(
                [_resource_document(options={}, originGroup=None)]
            ),
        }
    )
    adapter = _adapter(http, _FakeClock())
    resources = adapter.list_cdn_resources(_TOKEN)
    assert resources[0].origin_header_present is False
    assert resources[0].origin_group_id == 0

