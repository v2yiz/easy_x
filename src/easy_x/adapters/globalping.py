"""Globalping v1 adapter: authenticated China-mainland TCP and HTTPS measurements."""

import json
from collections.abc import Mapping

from easy_x.adapters._common import failure_message, json_string_field, validate_port
from easy_x.domain.cdn_ip_pool import HttpProbeSample, TcpProbeSample
from easy_x.domain.constants import (
    CDN_OPTIMIZER_PROBE_COUNTRY,
    GLOBALPING_API_BASE_URL,
    GLOBALPING_MAX_PROBES_PER_MEASUREMENT,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import validate_fqdn, validate_globalping_token, validate_ipv4
from easy_x.ports.probe import GlobalpingQuota, HttpProbeRequest, TcpProbeRequest
from easy_x.ports.system import Clock, HttpClient

_POLL_INTERVAL_SECONDS = 0.5


def _int_header(headers: Mapping[str, str], name: str) -> int | None:
    """Read one integer response header, ignoring a value Globalping did not send."""
    raw = headers.get(name)
    if raw is None:
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        return None
    # 负数不是有效额度或窗口：留着会让等待时长变负（sleep 报 ValueError）。
    return value if value >= 0 else None


def _non_negative_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    result = float(value)
    return result if result >= 0.0 else None


class GlobalpingAdapter:
    """GlobalpingGateway implementation that only speaks through the injected HttpClient."""

    def __init__(
        self,
        http: HttpClient,
        clock: Clock,
        *,
        api_base: str = GLOBALPING_API_BASE_URL,
    ) -> None:
        self._http = http
        self._clock = clock
        self._api_base = api_base.rstrip("/")

    def _api_json(
        self,
        method: str,
        path: str,
        *,
        token: SecretStr,
        payload: Mapping[str, object] | None = None,
    ) -> tuple[Mapping[str, object], Mapping[str, str]]:
        """One authenticated call that returns the json document and its response headers."""
        headers = {
            "Authorization": f"Bearer {validate_globalping_token(token)}",
            "Content-Type": "application/json",
        }
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        try:
            response = self._http.request(
                method, f"{self._api_base}{path}", headers=headers, body=body
            )
        except ExternalCommandError as exc:
            raise CloudApiError(
                failure_message(
                    f"globalping {method} {path}", str(exc), redact=(token.reveal(),)
                )
            ) from None
        document: object = None
        if response.body:
            try:
                document = json.loads(response.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                document = None
        if not 200 <= response.status < 300:
            normalized = {name.lower(): value for name, value in response.headers.items()}
            reset_seconds = _int_header(normalized, "x-ratelimit-reset")
            if reset_seconds is None:
                reset_seconds = _int_header(normalized, "retry-after")
            raise CloudApiError(
                f"globalping {method} {path} returned http {response.status}",
                retry_after_seconds=reset_seconds,
            )
        if not isinstance(document, Mapping):
            raise CloudApiError(f"globalping {method} {path} returned a malformed document")
        return document, response.headers

    def _validate_scope(
        self,
        *,
        target_ip: str,
        country: str,
        carrier_asns: tuple[int, ...],
        probe_limit_per_carrier: int,
        port: int,
    ) -> tuple[str, str, tuple[int, ...]]:
        target = validate_ipv4(target_ip)
        normalized_country = country.strip().upper()
        if normalized_country != CDN_OPTIMIZER_PROBE_COUNTRY:
            raise ValidationError("Globalping 探测必须限定中国大陆探针（country=CN）")
        carriers = tuple(carrier_asns)
        if not carriers or any(
            isinstance(asn, bool) or not isinstance(asn, int) or asn <= 0 for asn in carriers
        ):
            raise ValidationError("globalping carrier asn list must hold positive integers")
        if probe_limit_per_carrier <= 0:
            raise ValidationError("globalping probe limit must be positive")
        validate_port(port)
        if len(carriers) * probe_limit_per_carrier > GLOBALPING_MAX_PROBES_PER_MEASUREMENT:
            raise ValidationError(
                "globalping measurement exceeds "
                f"{GLOBALPING_MAX_PROBES_PER_MEASUREMENT} probes per request"
            )
        return target, normalized_country, carriers

    def _submit_and_poll(
        self,
        payload: Mapping[str, object],
        *,
        token: SecretStr,
        timeout_seconds: float,
    ) -> tuple[list[object], GlobalpingQuota]:
        created, created_headers = self._api_json(
            "POST", "/measurements", token=token, payload=payload
        )
        measurement_id = json_string_field(created, "id", "globalping measurement")
        deadline = self._clock.monotonic() + timeout_seconds
        while True:
            document, _ = self._api_json("GET", f"/measurements/{measurement_id}", token=token)
            if document.get("status") != "in-progress":
                break
            if self._clock.monotonic() >= deadline:
                raise CloudApiError(
                    f"globalping measurement {measurement_id} did not finish within "
                    f"{timeout_seconds:g} seconds"
                )
            self._clock.sleep(_POLL_INTERVAL_SECONDS)
        results = document.get("results")
        if not isinstance(results, list):
            raise CloudApiError("globalping measurement returned a malformed result list")
        # 额度按“探针执行次数”计，只有提交那一次响应头代表本次消耗。
        normalized = {name.lower(): value for name, value in created_headers.items()}
        quota = GlobalpingQuota(
            remaining=_int_header(normalized, "x-ratelimit-remaining"),
            limit=_int_header(normalized, "x-ratelimit-limit"),
            reset_seconds=_int_header(normalized, "x-ratelimit-reset"),
        )
        return results, quota

    def measure_tcp(
        self,
        request: TcpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[TcpProbeSample, ...], GlobalpingQuota]:
        """Run one TCP ping measurement and return the China-mainland samples plus the quota."""
        target, country, carriers = self._validate_scope(
            target_ip=request.target_ip,
            country=request.country,
            carrier_asns=request.carrier_asns,
            probe_limit_per_carrier=request.probe_limit_per_carrier,
            port=request.port,
        )
        if request.packets <= 0:
            raise ValidationError("globalping probe limit and packet count must be positive")
        payload: dict[str, object] = {
            "type": "ping",
            "target": target,
            "locations": [
                {"country": country, "asn": asn, "limit": request.probe_limit_per_carrier}
                for asn in carriers
            ],
            "measurementOptions": {
                "protocol": "TCP",
                "port": request.port,
                "packets": request.packets,
            },
        }
        results, quota = self._submit_and_poll(
            payload, token=token, timeout_seconds=timeout_seconds
        )
        samples: list[TcpProbeSample] = []
        for item in results:
            probe = item.get("probe") if isinstance(item, Mapping) else None
            outcome = item.get("result") if isinstance(item, Mapping) else None
            if not isinstance(probe, Mapping) or not isinstance(outcome, Mapping):
                continue
            # Globalping v1 的 probe 本身就是扁平对象，不嵌套 location。
            asn = probe.get("asn")
            # 只采纳大陆指定运营商探针：境外 PoP 与其它 ASN 的回包一律忽略。
            if isinstance(asn, bool) or not isinstance(asn, int) or asn not in carriers:
                continue
            if probe.get("country") != country:
                continue
            timings = outcome.get("timings")
            rtts: tuple[float, ...] = ()
            if isinstance(timings, list):
                rtts = tuple(
                    float(rtt)
                    for rtt in (
                        entry.get("rtt") if isinstance(entry, Mapping) else None
                        for entry in timings
                    )
                    if isinstance(rtt, float)
                    or (isinstance(rtt, int) and not isinstance(rtt, bool))
                )
            stats = outcome.get("stats")
            loss = stats.get("loss") if isinstance(stats, Mapping) else None
            if isinstance(loss, (int, float)) and not isinstance(loss, bool):
                loss_ratio = float(loss)
            else:
                # 探针一个包都没回（timings=[]）时 Globalping 常常不给 stats.loss：
                # 当成 0% 会让它看起来完美，把整条运营商的平均丢包拉回淘汰线以下。
                loss_ratio = (
                    max(0.0, (request.packets - len(rtts)) / request.packets * 100.0)
                    if request.packets > 0
                    else 100.0
                )
            city = probe.get("city")
            samples.append(
                TcpProbeSample(
                    target_ip=target,
                    carrier_asn=asn,
                    probe_city=city if isinstance(city, str) else "",
                    probe_country=country,
                    rtts_ms=rtts,
                    loss_ratio=loss_ratio,
                )
            )
        return tuple(samples), quota

    def measure_http(
        self,
        request: HttpProbeRequest,
        *,
        token: SecretStr,
        timeout_seconds: float = 30.0,
    ) -> tuple[tuple[HttpProbeSample, ...], GlobalpingQuota]:
        """Run one HTTPS GET measurement with ``Host`` header to measure edge TTFB."""
        target, country, carriers = self._validate_scope(
            target_ip=request.target_ip,
            country=request.country,
            carrier_asns=request.carrier_asns,
            probe_limit_per_carrier=request.probe_limit_per_carrier,
            port=request.port,
        )
        host = validate_fqdn(request.host, field_name="host")
        path = request.path if request.path.startswith("/") else f"/{request.path}"
        payload: dict[str, object] = {
            "type": "http",
            "target": target,
            "locations": [
                {"country": country, "asn": asn, "limit": request.probe_limit_per_carrier}
                for asn in carriers
            ],
            "measurementOptions": {
                "protocol": "HTTPS",
                "port": request.port,
                "request": {
                    "host": host,
                    "path": path,
                    "method": "GET",
                },
            },
        }
        results, quota = self._submit_and_poll(
            payload, token=token, timeout_seconds=timeout_seconds
        )
        samples: list[HttpProbeSample] = []
        for item in results:
            probe = item.get("probe") if isinstance(item, Mapping) else None
            outcome = item.get("result") if isinstance(item, Mapping) else None
            if not isinstance(probe, Mapping) or not isinstance(outcome, Mapping):
                continue
            asn = probe.get("asn")
            if isinstance(asn, bool) or not isinstance(asn, int) or asn not in carriers:
                continue
            if probe.get("country") != country:
                continue
            status = outcome.get("status")
            code = outcome.get("statusCode")
            timings = outcome.get("timings")
            ttfb_ms: float | None = None
            if isinstance(timings, Mapping):
                # Globalping 的 timings 是分段增量：以 IP 为目标时 dns 为空，
                # TCP 握手 + TLS + 首字节就是 TTFB；首字节缺失时退到总耗时。
                tcp = _non_negative_float(timings.get("tcp"))
                tls = _non_negative_float(timings.get("tls"))
                first_byte = _non_negative_float(timings.get("firstByte"))
                ttfb_ms = (
                    (tcp or 0.0) + (tls or 0.0) + first_byte
                    if first_byte is not None
                    else _non_negative_float(timings.get("total"))
                )
            http_ok = (
                status == "finished"
                and isinstance(code, int)
                and not isinstance(code, bool)
                and 200 <= code < 500
                and ttfb_ms is not None
            )
            city = probe.get("city")
            samples.append(
                HttpProbeSample(
                    target_ip=target,
                    carrier_asn=asn,
                    probe_city=city if isinstance(city, str) else "",
                    probe_country=country,
                    http_ok=http_ok,
                    ttfb_ms=ttfb_ms if http_ok else None,
                )
            )
        return tuple(samples), quota
