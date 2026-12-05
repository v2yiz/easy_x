"""Contract tests for the Globalping adapter (fake HTTP port, fake clock)."""

import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path

import pytest

from easy_x.adapters.globalping import GlobalpingAdapter
from easy_x.domain.constants import CDN_OPTIMIZER_TCP_PACKETS, GLOBALPING_API_BASE_URL
from easy_x.domain.errors import CloudApiError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.probe import (
    GlobalpingGateway,
    GlobalpingQuota,
    HttpProbeRequest,
    TcpProbeRequest,
)
from easy_x.ports.system import HttpResponse

_TOKEN = SecretStr("gp-" + "t" * 30)

_TARGET_IP = "198.51.100.7"


class _ProbeClock:
    """Clock double whose sleep advances monotonic time as well."""

    def __init__(self, now: float = 0.0) -> None:
        self._now = now
        self.sleeps: list[float] = []

    def now_utc(self) -> datetime:
        return datetime(2024, 1, 1, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        return self._now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self._now += seconds


class _StepHttpClient:
    """HttpClient double answering from an ordered script of responses."""

    def __init__(self, responses: Sequence[HttpResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str, Mapping[str, str], bytes | None]] = []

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
        if not self._responses:
            raise AssertionError(f"unexpected request: {method} {url}")
        return self._responses.pop(0)


def _json_response(
    document: object, *, status: int = 200, headers: Mapping[str, str] | None = None
) -> HttpResponse:
    return HttpResponse(
        status=status,
        headers=dict(headers or {}),
        body=json.dumps(document).encode("utf-8"),
    )


def _probe_result(
    *,
    country: str = "CN",
    asn: int = 4134,
    city: str = "Shanghai",
    rtts: Sequence[float] = (40.0, 44.0, 50.0),
    loss: float = 0.0,
) -> dict[str, object]:
    return {
        # Globalping v1 的 probe 是扁平对象：country/city/asn 直接挂在 probe 上。
        "probe": {
            "continent": "AS",
            "region": "Shanghai",
            "country": country,
            "state": None,
            "city": city,
            "asn": asn,
            "network": "carrier",
            "latitude": 31.2,
            "longitude": 121.5,
            "tags": [],
            "resolvers": [],
        },
        "result": {
            "status": "finished",
            "rawOutput": "",
            "resolvedAddress": _TARGET_IP,
            "resolvedHostname": None,
            "stats": {
                "min": min(rtts) if rtts else None,
                "avg": sum(rtts) / len(rtts) if rtts else None,
                "max": max(rtts) if rtts else None,
                "total": 5,
                "rcv": len(rtts),
                "drop": 5 - len(rtts),
                "loss": loss,
            },
            "timings": [{"rtt": rtt} for rtt in rtts],
        },
    }


def _measurement(*results: object) -> dict[str, object]:
    return {
        "id": "measure-1",
        "type": "ping",
        "status": "finished",
        "createdAt": "2026-12-03T04:00:00Z",
        "updatedAt": "2026-12-03T04:00:05Z",
        "target": _TARGET_IP,
        "probesCount": len(results),
        "results": list(results),
    }


def _adapter(http: object, clock: _ProbeClock) -> GlobalpingAdapter:
    return GlobalpingAdapter(http, clock)  # type: ignore[arg-type]


def _created(*, headers: Mapping[str, str] | None = None) -> HttpResponse:
    return _json_response(
        {"id": "measure-1", "probesCount": 6}, status=202, headers=headers or {}
    )


def test_globalping_adapter_satisfies_the_gateway_contract() -> None:
    adapter = _adapter(_StepHttpClient([]), _ProbeClock())
    gateway: GlobalpingGateway = adapter
    assert gateway is adapter


def test_globalping_measurement_is_scoped_to_china_mainland_carriers() -> None:
    http = _StepHttpClient([_created(), _json_response(_measurement())])
    clock = _ProbeClock()
    adapter = _adapter(http, clock)
    adapter.measure_tcp(TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN)
    method, url, headers, body = http.calls[0]
    assert method == "POST"
    assert url == f"{GLOBALPING_API_BASE_URL}/measurements"
    assert headers["Authorization"] == f"Bearer {_TOKEN.reveal()}"
    payload = json.loads(body or b"{}")
    assert payload["type"] == "ping"
    assert payload["target"] == _TARGET_IP
    assert payload["measurementOptions"] == {
        "protocol": "TCP",
        "port": 443,
        "packets": CDN_OPTIMIZER_TCP_PACKETS,
    }
    assert payload["locations"] == [
        {"country": "CN", "asn": 4134, "limit": 2},
        {"country": "CN", "asn": 4837, "limit": 2},
        {"country": "CN", "asn": 9808, "limit": 2},
    ]
    assert http.calls[1][1] == f"{GLOBALPING_API_BASE_URL}/measurements/measure-1"


def test_globalping_ignores_probes_outside_mainland_china() -> None:
    http = _StepHttpClient(
        [
            _created(),
            _json_response(
                _measurement(
                    _probe_result(asn=4134, rtts=(40.0, 44.0), loss=20.0),
                    _probe_result(country="HK", asn=4134, city="Hong Kong"),
                    _probe_result(asn=4837, city="Beijing", rtts=(60.0,)),
                    _probe_result(asn=64500, city="Shanghai"),
                )
            ),
        ]
    )
    samples, _ = _adapter(http, _ProbeClock()).measure_tcp(
        TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN
    )
    assert [(sample.carrier_asn, sample.probe_country) for sample in samples] == [
        (4134, "CN"),
        (4837, "CN"),
    ]
    # 丢包只作为只读诊断值保留，20% 丢包的探针同样进入样本。
    assert samples[0].loss_ratio == 20.0
    assert samples[0].rtts_ms == (40.0, 44.0)
    assert samples[0].probe_city == "Shanghai"


def test_globalping_derives_loss_when_the_stats_block_is_missing() -> None:
    dead = _probe_result(asn=4134, rtts=())
    partial = _probe_result(asn=4837, city="Beijing", rtts=(60.0, 64.0))
    for entry in (dead, partial):
        result = entry["result"]
        assert isinstance(result, dict)
        # 探针超时时 Globalping 常常连 stats 都不给：当成 0% 丢包会把它伪装成完美节点。
        del result["stats"]
    http = _StepHttpClient([_created(), _json_response(_measurement(dead, partial))])

    samples, _ = _adapter(http, _ProbeClock()).measure_tcp(
        TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN
    )

    assert [(sample.carrier_asn, sample.loss_ratio) for sample in samples] == [
        (4134, 100.0),
        (4837, (CDN_OPTIMIZER_TCP_PACKETS - 2) / CDN_OPTIMIZER_TCP_PACKETS * 100.0),
    ]


def test_globalping_parses_the_rate_limit_headers() -> None:
    http = _StepHttpClient(
        [
            _created(
                headers={
                    "X-RateLimit-Remaining": "496",
                    "X-RateLimit-Limit": "500",
                    "X-RateLimit-Reset": "3599",
                }
            ),
            _json_response(_measurement()),
        ]
    )
    _, quota = _adapter(http, _ProbeClock()).measure_tcp(
        TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN
    )
    assert quota == GlobalpingQuota(remaining=496, limit=500, reset_seconds=3599)


def test_globalping_polls_until_the_measurement_finishes() -> None:
    http = _StepHttpClient(
        [
            _created(),
            _json_response({"id": "measure-1", "status": "in-progress", "results": []}),
            _json_response(_measurement(_probe_result())),
        ]
    )
    clock = _ProbeClock()
    samples, _ = _adapter(http, clock).measure_tcp(
        TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN
    )
    assert len(samples) == 1
    assert clock.sleeps == [0.5]
    assert [call[0] for call in http.calls] == ["POST", "GET", "GET"]


def test_globalping_gives_up_when_the_measurement_never_finishes() -> None:
    http = _StepHttpClient(
        [
            _created(),
            _json_response({"id": "measure-1", "status": "in-progress", "results": []}),
            _json_response({"id": "measure-1", "status": "in-progress", "results": []}),
            _json_response({"id": "measure-1", "status": "in-progress", "results": []}),
        ]
    )
    with pytest.raises(CloudApiError) as excinfo:
        _adapter(http, _ProbeClock()).measure_tcp(
            TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN, timeout_seconds=1.0
        )
    assert "did not finish" in str(excinfo.value)


def test_globalping_sliced_mode_sends_a_single_location() -> None:
    http = _StepHttpClient([_created(), _json_response(_measurement())])
    _adapter(http, _ProbeClock()).measure_tcp(
        TcpProbeRequest(target_ip=_TARGET_IP, carrier_asns=(9808,)), token=_TOKEN
    )
    payload = json.loads(http.calls[0][3] or b"{}")
    assert payload["locations"] == [{"country": "CN", "asn": 9808, "limit": 2}]


@pytest.mark.parametrize(
    "request_kwargs",
    [
        {"country": "HK"},
        {"carrier_asns": ()},
        {"carrier_asns": (0,)},
        {"carrier_asns": (4134, 4837, 9808), "probe_limit_per_carrier": 200},
        {"probe_limit_per_carrier": 0},
    ],
)
def test_globalping_refuses_a_request_outside_the_port_contract(
    request_kwargs: Mapping[str, object],
) -> None:
    http = _StepHttpClient([])
    with pytest.raises(ValidationError):
        _adapter(http, _ProbeClock()).measure_tcp(
            TcpProbeRequest(target_ip=_TARGET_IP, **request_kwargs), token=_TOKEN  # type: ignore[arg-type]
        )
    assert http.calls == []


def test_globalping_rejects_a_malformed_token_without_echoing_it() -> None:
    http = _StepHttpClient([])
    with pytest.raises(ValidationError) as excinfo:
        _adapter(http, _ProbeClock()).measure_tcp(
            TcpProbeRequest(target_ip=_TARGET_IP), token=SecretStr("short")
        )
    assert "short" not in str(excinfo.value)
    assert http.calls == []


def test_globalping_rate_limit_response_reports_the_status_without_the_token() -> None:
    http = _StepHttpClient([HttpResponse(429, {"X-RateLimit-Remaining": "0"}, b"")])
    with pytest.raises(CloudApiError) as excinfo:
        _adapter(http, _ProbeClock()).measure_tcp(
            TcpProbeRequest(target_ip=_TARGET_IP), token=_TOKEN
        )
    assert "http 429" in str(excinfo.value)
    assert _TOKEN.reveal() not in str(excinfo.value)


def test_globalping_measure_http_parses_ttfb_and_filters_failed_or_foreign() -> None:
    results = [
        {
            "probe": {"country": "CN", "asn": 4134, "city": "Shanghai"},
            "result": {
                "status": "finished",
                "statusCode": 404,
                "timings": {"tcp": 40, "tls": 80, "firstByte": 130, "total": 260},
            },
        },
        {
            "probe": {"country": "CN", "asn": 4837, "city": "Beijing"},
            "result": {
                "status": "finished",
                "statusCode": 522,
                "timings": {"tcp": 40, "tls": 80, "firstByte": 900, "total": 1020},
            },
        },
        {
            "probe": {"country": "HK", "asn": 4134, "city": "Hong Kong"},
            "result": {
                "status": "finished",
                "statusCode": 200,
                "timings": {"tcp": 10, "tls": 20, "firstByte": 30, "total": 60},
            },
        },
    ]
    http = _StepHttpClient([_created(), _json_response(_measurement(*results))])
    samples, _ = _adapter(http, _ProbeClock()).measure_http(
        HttpProbeRequest(target_ip=_TARGET_IP, host="node.example.com"),
        token=_TOKEN,
    )
    payload = json.loads(http.calls[0][3] or b"{}")
    assert payload["type"] == "http"
    assert payload["target"] == _TARGET_IP
    assert payload["measurementOptions"] == {
        "protocol": "HTTPS",
        "port": 443,
        "request": {"host": "node.example.com", "path": "/__easy_x_404_check__", "method": "GET"},
    }
    assert [(s.carrier_asn, s.http_ok, s.ttfb_ms) for s in samples] == [
        (4134, True, 250.0),
        (4837, False, None),
    ]
