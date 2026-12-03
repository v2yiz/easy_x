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


def _cert_status_document(status: str | None, *, detail: str = "") -> dict[str, object]:
    if status is None:
        return {"id": 1, "statuses": [], "latest_status": None, "active": True}
    return {
        "id": 1,
        "statuses": [{"id": 1, "status": status}],
        "latest_status": {"id": 1, "status": status, "error": detail, "details": ""},
        "active": status != "DONE",
    }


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
    assert payload["sslEnabled"] is True
    options = payload["options"]
    assert options["staticRequestHeaders"] == {
        "enabled": True,
        "value": {ORIGIN_KEY_HEADER: _ORIGIN_SECRET.reveal()},
    }
    assert options["hostHeader"] == {"enabled": True, "value": _ORIGIN_DOMAIN}
    assert options["websockets"] == {"enabled": True, "value": True}
    assert options["edge_cache_settings"] == {"enabled": True, "value": "0s"}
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
            ("PUT", _url(f"/cdn/resources/{_RESOURCE_ID}")): _json_response(_resource_document()),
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
    assert [method for method, _, _, _ in http.calls] == ["GET", "GET", "PUT"]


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
            ("DELETE", _url(f"/cdn/resources/{_RESOURCE_ID}")): HttpResponse(404, {}, b""),
            ("DELETE", _url("/cdn/origin_groups/17")): HttpResponse(404, {}, b""),
        }
    )
    adapter = _adapter(http, _FakeClock())
    adapter.delete_cdn_resource(_TOKEN, _RESOURCE_ID)
    adapter.delete_origin_group(_TOKEN, 17)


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
    assert http.calls[2] == ("POST", _url(f"/cdn/sslData/{_CERT_ID}/force-retry"))


def test_gcore_wait_edge_ready_reissues_once_before_giving_up() -> None:
    failed = _json_response(_cert_status_document("FAILED", detail="rate limited"))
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
                _cert_status_document("FAILED", detail="dns-01 not propagated")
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


def test_gcore_ensure_origin_group_reuses_the_group_with_the_same_name() -> None:
    http = _FakeHttpClient(
        {
            ("GET", _url("/cdn/origin_groups?limit=100&offset=0")): _json_response(
                [_origin_group_document(source="direct.example.com:8443")]
            )
        }
    )
    adapter = _adapter(http, _FakeClock())
    group = adapter.ensure_origin_group(
        _TOKEN, name="easy_x-origin", origin_domain=_ORIGIN_DOMAIN
    )
    assert group.group_id == 17
    assert group.origin_domain == _ORIGIN_DOMAIN
    assert group.origin_port == 8443
    assert [method for method, _, _, _ in http.calls] == ["GET"]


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

