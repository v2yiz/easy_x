"""Gcore CDN REST adapter: account CNAME, origin groups, resources, LE certs and IP lists."""

import contextlib
import ipaddress
import json
import secrets
from collections.abc import Callable, Mapping, Sequence

from easy_x.adapters._common import failure_message, json_string_field, validate_port
from easy_x.domain.constants import (
    GCORE_API_BASE_URL,
    GCORE_EDGE_CERT_REISSUE_LIMIT,
    GCORE_GEOFEED_URL,
    GCORE_PROPAGATION_INTERVAL_SECONDS,
    GCORE_PROPAGATION_MAX_ATTEMPTS,
    GCORE_PROPAGATION_PROGRESS_INTERVAL_SECONDS,
    GCORE_PUBLIC_IP_LIST_URL,
    GCORE_PUBLIC_NET_LIST_URL,
    ORIGIN_KEY_HEADER,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import validate_fqdn, validate_gcore_token
from easy_x.ports.cloud import (
    GcoreCdnResource,
    GcoreEdgeCertState,
    GcoreEdgeCertStatus,
    GcoreOriginGroup,
    GcoreOriginIpList,
    GcoreWaitResult,
)
from easy_x.ports.system import Clock, HttpClient, HttpResponse

_API_ATTEMPTS = 3
_API_RETRY_BACKOFF_SECONDS = 1.0
_RETRY_AFTER_LIMIT_SECONDS = 15.0
_RETRYABLE_SERVER_STATUS = frozenset({502, 503, 504})
_CERT_DELETE_ATTEMPTS = 3
_CERT_DELETE_BACKOFF_SECONDS = 2.0
_PAGE_SIZE = 100
_LE_CERT_NAME_PREFIX = "easy_x-"
_LE_CERT_NAME_LIMIT = 128
_DETAIL_LIMIT = 200
_AUTH_FAILURE = "Gcore API 鉴权失败（HTTP 401/403）：请检查 Permanent API Token 及 CDN 权限"
_DNS01_DISABLED = "Gcore 账号未开启 Managed DNS，无法使用 Let's Encrypt DNS-01 自动签发边缘证书"
_NET_LIST_PATH = GCORE_PUBLIC_NET_LIST_URL.removeprefix(GCORE_API_BASE_URL)
_IP_LIST_PATH = GCORE_PUBLIC_IP_LIST_URL.removeprefix(GCORE_API_BASE_URL)


def _document(value: object, label: str) -> Mapping[str, object]:
    """Refuse a response body that is not the json object the contract needs."""
    if not isinstance(value, Mapping):
        raise CloudApiError(f"gcore returned a malformed {label}")
    return value


def _positive_int(value: object, label: str) -> int:
    """Read one provider identifier that must be a positive integer and never a bool."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CloudApiError(f"gcore {label} must be a positive integer")
    return value


def _optional_positive_int(value: object, label: str) -> int | None:
    """Read one provider identifier that may legitimately be absent."""
    return None if value is None else _positive_int(value, label)


def _is_not_found(exc: CloudApiError) -> bool:
    """Gcore reports a vanished resource as http 404; deleting it again is success."""
    return "returned http 404" in str(exc)


def _origin_group(document: Mapping[str, object]) -> GcoreOriginGroup:
    """Decode one origin group document, splitting the port off its first source."""
    sources = document.get("sources")
    first = sources[0] if isinstance(sources, list) and sources else None
    source = first.get("source") if isinstance(first, Mapping) else None
    origin_domain = ""
    origin_port = 443
    if isinstance(source, str) and source.rpartition(":")[2].isdigit():
        origin_domain, _, raw_port = source.rpartition(":")
        origin_port = int(raw_port)
    elif isinstance(source, str):
        origin_domain = source
    return GcoreOriginGroup(
        group_id=_positive_int(document.get("id"), "origin group id"),
        name=json_string_field(document, "name", "gcore origin group"),
        origin_domain=origin_domain,
        origin_port=origin_port,
    )


def _resource_dns01(document: Mapping[str, object]) -> bool:
    """Whether the resource is configured to issue its Let's Encrypt cert over DNS-01."""
    options = document.get("options")
    configured = options.get("use_dns01_le_challenge") if isinstance(options, Mapping) else None
    return isinstance(configured, Mapping) and configured.get("value") is True


def _cdn_resource(document: Mapping[str, object], account_cname: str) -> GcoreCdnResource:
    """Decode one CDN resource document into the port DTO."""
    options = document.get("options")
    static_headers = options.get("staticRequestHeaders") if isinstance(options, Mapping) else None
    header_map = static_headers.get("value") if isinstance(static_headers, Mapping) else None
    origin_group = document.get("originGroup")
    return GcoreCdnResource(
        resource_id=_positive_int(document.get("id"), "cdn resource id"),
        user_cname=json_string_field(document, "cname", "gcore cdn resource"),
        account_cname=account_cname,
        # 只配单个 origin 的资源由 Gcore 内部建组，列表里的 originGroup 可能为空。
        origin_group_id=_optional_positive_int(origin_group, "cdn resource origin group id") or 0,
        status=json_string_field(document, "status", "gcore cdn resource"),
        ssl_enabled=document.get("sslEnabled") is True,
        ssl_data=_optional_positive_int(document.get("sslData"), "cdn resource ssl id"),
        # enabled=false 的 staticRequestHeaders 只是留着值不生效，Gcore 不会把它发给源站，
        # 光看 value 会不会带这个头会把一张没配置好的资源误判成“已收敛”。
        origin_header_present=isinstance(static_headers, Mapping)
        and static_headers.get("enabled") is not False
        and isinstance(header_map, Mapping)
        and ORIGIN_KEY_HEADER in header_map,
    )


def _edge_cert_state(document: Mapping[str, object]) -> GcoreEdgeCertState:
    """Map one Let's Encrypt issuing-status document to the states easy_x acts on."""
    latest = document.get("latest_status")
    attempt = latest if isinstance(latest, Mapping) else None
    status = attempt.get("status") if attempt is not None else None
    if attempt is None:
        return "PENDING"
    if status == "DONE":
        return "ACTIVE"
    if status in ("CANCELLED", "FORBIDDEN"):
        return "CANCELLED"
    if status == "FAILED":
        # 首次传播期 Gcore 会先记一次 FAILED 并自动安排下一次；只有签发进程真正结束才算终态。
        finished = document.get("finished")
        active = document.get("active")
        next_attempt = document.get("next_attempt_time")
        if finished is None and (active is True or next_attempt is not None):
            return "PENDING"
        return "FAILED"
    return "UNKNOWN"


def _cert_detail(document: Mapping[str, object]) -> str:
    """The provider's own explanation of a failed issuing attempt, with no secrets in it."""
    latest = document.get("latest_status")
    attempt = latest if isinstance(latest, Mapping) else {}
    parts = [str(attempt.get(key) or "").strip() for key in ("error", "details")]
    return "; ".join(part for part in parts if part)[:_DETAIL_LIMIT]


class GcoreAdapter:
    """GcoreGateway implementation that only speaks through the injected HttpClient and Clock."""

    def __init__(
        self, http: HttpClient, clock: Clock, *, api_base: str = GCORE_API_BASE_URL
    ) -> None:
        self._http = http
        self._clock = clock
        self._api_base = api_base.rstrip("/")

    def _request(
        self,
        method: str,
        url: str,
        *,
        token: SecretStr | None,
        payload: Mapping[str, object] | None = None,
    ) -> HttpResponse:
        """One API call with the shared retry contract, never echoing the API token.

        Only ``429`` (any method) and ``GET`` on ``502/503/504``/timeout are retried: a write
        that timed out may already have landed, so retrying it would duplicate the object.
        """
        headers = {"Content-Type": "application/json"}
        redact: tuple[str, ...] = ()
        if token is not None:
            raw = validate_gcore_token(token)
            headers["Authorization"] = f"APIKey {raw}"
            redact = (raw,)
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        response: HttpResponse | None = None
        for attempt in range(1, _API_ATTEMPTS + 1):
            try:
                response = self._http.request(method, url, headers=headers, body=body)
            except ExternalCommandError as exc:
                if method != "GET" or attempt == _API_ATTEMPTS:
                    raise CloudApiError(
                        failure_message(f"gcore {method} {url}", str(exc), redact=redact)
                    ) from None
                self._clock.sleep(_API_RETRY_BACKOFF_SECONDS * 2 ** (attempt - 1))
                continue
            retryable = response.status == 429 or (
                method == "GET" and response.status in _RETRYABLE_SERVER_STATUS
            )
            if not retryable or attempt == _API_ATTEMPTS:
                break
            pause = _API_RETRY_BACKOFF_SECONDS * 2 ** (attempt - 1)
            if response.status == 429:
                retry_after = next(
                    (
                        value
                        for name, value in response.headers.items()
                        if name.lower() == "retry-after"
                    ),
                    "",
                )
                with contextlib.suppress(ValueError):
                    pause = min(float(retry_after), _RETRY_AFTER_LIMIT_SECONDS)
            self._clock.sleep(pause)
        assert response is not None
        if response.status in (401, 403):
            raise CloudApiError(_AUTH_FAILURE)
        if not 200 <= response.status < 300:
            detail = ""
            if response.body:
                try:
                    document: object = json.loads(response.body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    document = None
                errors = document.get("errors") if isinstance(document, Mapping) else None
                if isinstance(errors, Mapping):
                    detail = ": " + " ".join(str(value) for value in errors.values())
                elif isinstance(errors, list):
                    detail = ": " + " ".join(str(entry) for entry in errors)
            raise CloudApiError(
                f"gcore {method} {url} returned http {response.status}{detail[:_DETAIL_LIMIT]}"
            )
        return response

    def _api_json(
        self,
        method: str,
        path: str,
        *,
        token: SecretStr | None,
        payload: Mapping[str, object] | None = None,
    ) -> object:
        """One API call whose body is parsed as json (``None`` for an empty body)."""
        response = self._request(
            method, f"{self._api_base}{path}", token=token, payload=payload
        )
        if not response.body:
            return None
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudApiError(f"gcore {method} {path} returned malformed json") from exc

    def _paged(
        self, token: SecretStr, path: str, *, label: str
    ) -> list[Mapping[str, object]]:
        """Collect every page of one list endpoint as document mappings.

        Gcore 的部分端点不包 ``results``/``next`` 而直接返回数组；这种形状同样按
        ``limit``/``offset`` 分页，装满一页时必须继续拉，否则第 101 条起会被静默截掉。
        """
        entries: list[Mapping[str, object]] = []
        offset = 0
        last_ids: tuple[object, ...] = ()
        while True:
            result = self._api_json(
                "GET", f"{path}?limit={_PAGE_SIZE}&offset={offset}", token=token
            )
            if isinstance(result, list):
                page = [_document(entry, label) for entry in result]
                page_ids = tuple(entry.get("id") for entry in page)
                if offset and page_ids == last_ids:
                    # 端点不认 offset：再拉就是死循环，按已收集的结果收手。
                    return entries
                entries.extend(page)
                if len(page) < _PAGE_SIZE:
                    return entries
                last_ids = page_ids
                offset += _PAGE_SIZE
                continue
            page_document = _document(result, f"{label} list")
            results = page_document.get("results")
            if not isinstance(results, list):
                raise CloudApiError(f"gcore returned a malformed {label} list")
            entries.extend(_document(entry, label) for entry in results)
            if not isinstance(page_document.get("next"), str):
                return entries
            offset += _PAGE_SIZE

    def _resource_document(
        self, token: SecretStr, resource_id: int
    ) -> Mapping[str, object] | None:
        """One CDN resource document, or None when the API reports it as gone."""
        identifier = _positive_int(resource_id, "cdn resource id")
        try:
            result = self._api_json("GET", f"/cdn/resources/{identifier}", token=token)
        except CloudApiError as exc:
            if _is_not_found(exc):
                return None
            raise
        return _document(result, "cdn resource")

    def _le_status_document(self, token: SecretStr, cert_id: int) -> Mapping[str, object]:
        """The latest Let's Encrypt issuing attempt of one edge certificate."""
        identifier = _positive_int(cert_id, "lets encrypt certificate id")
        result = self._api_json("GET", f"/cdn/sslData/{identifier}/status", token=token)
        return _document(result, "lets encrypt certificate status")

    def verify_token_and_get_account_cname(self, token: SecretStr) -> str:
        """Validate the APIKey token on ``/cdn/clients/me`` and return the account CNAME."""
        result = self._api_json("GET", "/cdn/clients/me", token=token)
        return json_string_field(result, "cname", "gcore cdn service")

    def fetch_dns_nameservers(self, token: SecretStr) -> tuple[str, ...]:
        """Read the account's Gcore DNS nameservers, empty when the account has none."""
        result = self._api_json("GET", "/dns/v2/platform/info", token=token)
        document = _document(result, "dns platform info")
        info = document
        for key in ("settings", "Info", "info"):
            candidate = document.get(key)
            if isinstance(candidate, Mapping):
                info = candidate
                break
        names = (info.get("name_server_1"), info.get("name_server_2"))
        resolved = tuple(
            name.rstrip(".") for name in names if isinstance(name, str) and name.strip()
        )
        return resolved if len(resolved) == 2 else ()

    def ensure_origin_group(
        self,
        token: SecretStr,
        *,
        name: str,
        origin_domain: str,
        origin_port: int = 443,
    ) -> GcoreOriginGroup:
        """Reuse the origin group with this name, converging a drifted origin first."""
        domain = validate_fqdn(origin_domain)
        validate_port(origin_port, label="origin port")
        source = domain if origin_port == 443 else f"{domain}:{origin_port}"
        for group in self.list_origin_groups(token):
            if group.name != name:
                continue
            if group.origin_domain == domain and group.origin_port == origin_port:
                return group
            # 同名但回源漂移（旧域名/旧端口/控制台改过）：按 Gcore 的整组替换语义收敛回来。
            replaced = self._api_json(
                "PUT",
                f"/cdn/origin_groups/{group.group_id}",
                token=token,
                payload={"name": name, "use_next": False, "sources": [{"source": source}]},
            )
            return _origin_group(_document(replaced, "origin group"))
        created = self._api_json(
            "POST",
            "/cdn/origin_groups",
            token=token,
            payload={"name": name, "sources": [{"source": source}]},
        )
        return _origin_group(_document(created, "origin group"))

    def list_origin_groups(self, token: SecretStr) -> tuple[GcoreOriginGroup, ...]:
        return tuple(
            _origin_group(entry)
            for entry in self._paged(token, "/cdn/origin_groups", label="origin group")
        )

    def delete_origin_group(self, token: SecretStr, group_id: int) -> None:
        identifier = _positive_int(group_id, "origin group id")
        try:
            self._api_json("DELETE", f"/cdn/origin_groups/{identifier}", token=token)
        except CloudApiError as exc:
            if not _is_not_found(exc):
                raise

    def ensure_cdn_resource(
        self,
        token: SecretStr,
        *,
        user_cname: str,
        origin_group_id: int,
        origin_domain: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> GcoreCdnResource:
        """Create the resource for ``user_cname``, or converge the one already carrying it."""
        cname = validate_fqdn(user_cname)
        group_id = _positive_int(origin_group_id, "origin group id")
        domain = validate_fqdn(origin_domain)
        header_name = origin_header_name.strip()
        if not header_name:
            raise ValidationError("gcore origin header name must not be empty")
        # 关缓存 + 只放行 GET/HEAD + 注入回源头 + WS + 强制 DNS-01：模式 4 的唯一合法组合。
        options: dict[str, object] = {
            "hostHeader": {"enabled": True, "value": domain},
            "staticRequestHeaders": {
                "enabled": True,
                "value": {header_name: origin_header_secret.reveal()},
            },
            "websockets": {"enabled": True, "value": True},
            "edge_cache_settings": {"enabled": True, "value": "0s"},
            # 默认 30s 内收不到任何回源数据就 504；WS 长连接必须调满 120s。
            "proxy_read_timeout": {"enabled": True, "value": "120s"},
            "browser_cache_settings": {"enabled": True, "value": "0s"},
            "ignoreQueryString": {"enabled": False, "value": False},
            "allowedHttpMethods": {"enabled": True, "value": ["GET", "HEAD"]},
            "tls_versions": {"enabled": True, "value": ["TLSv1.2", "TLSv1.3"]},
            "use_dns01_le_challenge": {"enabled": True, "value": True},
        }
        account_cname = self.verify_token_and_get_account_cname(token)
        for entry in self._paged(token, "/cdn/resources", label="cdn resource"):
            if entry.get("cname") != cname:
                continue
            resource_id = _positive_int(entry.get("id"), "cdn resource id")
            patch_payload: dict[str, object] = {
                "originGroup": group_id,
                "originProtocol": "HTTPS",
                "options": options,
            }
            # Gcore 要求 sslEnabled=True 必须同时带 sslData；无证书的资源留给后续
            # issue_edge_le_certificate 挂载证书时再一起开启 HTTPS。
            existing_ssl = _optional_positive_int(
                entry.get("sslData"), "cdn resource ssl id"
            )
            if existing_ssl is None:
                # 列表条目未必带 sslData：补读详情再判定，免得把“列表没给这个字段”
                # 当成“资源没有证书”，漏开 HTTPS 并让上层重签一张重复证书。
                detail = self._resource_document(token, resource_id)
                existing_ssl = (
                    None
                    if detail is None
                    else _optional_positive_int(detail.get("sslData"), "cdn resource ssl id")
                )
            if existing_ssl is not None:
                patch_payload["sslEnabled"] = True
                patch_payload["sslData"] = existing_ssl
            changed = self._api_json(
                "PATCH",
                f"/cdn/resources/{resource_id}",
                token=token,
                payload=patch_payload,
            )
            return _cdn_resource(_document(changed, "cdn resource"), account_cname)
        created = self._api_json(
            "POST",
            "/cdn/resources",
            token=token,
            payload={
                "cname": cname,
                "originGroup": group_id,
                "originProtocol": "HTTPS",
                "options": options,
            },
        )
        return _cdn_resource(_document(created, "cdn resource"), account_cname)

    def get_cdn_resource(
        self, token: SecretStr, resource_id: int
    ) -> GcoreCdnResource | None:
        document = self._resource_document(token, resource_id)
        if document is None:
            return None
        return _cdn_resource(document, self.verify_token_and_get_account_cname(token))

    def list_cdn_resources(self, token: SecretStr) -> tuple[GcoreCdnResource, ...]:
        account_cname = self.verify_token_and_get_account_cname(token)
        return tuple(
            _cdn_resource(entry, account_cname)
            for entry in self._paged(token, "/cdn/resources", label="cdn resource")
        )

    def delete_cdn_resource(self, token: SecretStr, resource_id: int) -> None:
        identifier = _positive_int(resource_id, "cdn resource id")
        try:
            # Gcore 要求先停用（active=false）才能 DELETE；同时解绑 sslData，
            # 确保紧随其后的 DELETE /cdn/sslData/{id} 不会因仍被引用而报 400。
            self._api_json(
                "PATCH",
                f"/cdn/resources/{identifier}",
                token=token,
                payload={"active": False, "sslEnabled": False, "sslData": None},
            )
            self._api_json("DELETE", f"/cdn/resources/{identifier}", token=token)
        except CloudApiError as exc:
            if not _is_not_found(exc):
                raise

    def issue_edge_le_certificate(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        user_cname: str,
    ) -> GcoreEdgeCertStatus:
        """Create a Let's Encrypt certificate and attach it, failing fast on any missing piece."""
        cname = validate_fqdn(user_cname)
        identifier = _positive_int(resource_id, "cdn resource id")
        document = self._resource_document(token, identifier)
        if document is None:
            raise CloudApiError(f"gcore cdn resource {identifier} does not exist")
        if not _resource_dns01(document):
            raise CloudApiError(_DNS01_DISABLED)
        # Gcore 要求证书 name 全局唯一：带随机后缀避免重签或旧孤儿证书重名报 400。
        suffix = secrets.token_hex(4)
        cert_name = f"{_LE_CERT_NAME_PREFIX}{cname}-{suffix}"
        if len(cert_name) > _LE_CERT_NAME_LIMIT:
            # name 有长度上限：超长 CNAME 截断，唯一性由随机后缀保证。
            room = _LE_CERT_NAME_LIMIT - len(_LE_CERT_NAME_PREFIX) - len(suffix) - 1
            cert_name = f"{_LE_CERT_NAME_PREFIX}{cname[:room]}-{suffix}"
        created = self._api_json(
            "POST",
            "/cdn/sslData",
            token=token,
            payload={"name": cert_name, "automated": True},
        )
        cert_id = _positive_int(
            _document(created, "lets encrypt certificate").get("id"),
            "lets encrypt certificate id",
        )
        try:
            self._api_json(
                "PATCH",
                f"/cdn/resources/{identifier}",
                token=token,
                payload={"sslData": cert_id, "sslEnabled": True},
            )
        except CloudApiError as exc:
            # 证书已建但没挂上资源：不回收就是一张孤儿证书，purge-cloud 也无从发现。
            self._discard_orphan_certificate(token, cert_id)
            raise CloudApiError(
                f"Gcore 边缘证书 {cert_id} 创建后挂载到资源 {identifier} 失败（{exc}）"
            ) from None
        return GcoreEdgeCertStatus(
            cert_id=cert_id,
            status="PENDING",
            use_dns01_le_challenge=True,
        )

    def _discard_orphan_certificate(self, token: SecretStr, cert_id: int) -> None:
        """Best-effort delete of a certificate no resource points at any more.

        A leftover certificate is pure garbage, but failing to clean it must never fail the
        reissue the caller actually needs; the id stays visible in the raised error or in
        ``retained_cloud_inventory``.
        """
        try:
            self.delete_edge_certificate(token, cert_id)
        except CloudApiError:
            # 回收失败不阻断主流程：证书 ID 已经出现在抛出的错误或 retained_cloud_inventory 里。
            return

    def get_edge_cert_status(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        cert_id: int | None = None,
    ) -> GcoreEdgeCertStatus:
        identifier = _positive_int(resource_id, "cdn resource id")
        document = self._resource_document(token, identifier)
        if document is None:
            raise CloudApiError(f"gcore cdn resource {identifier} does not exist")
        resolved = _optional_positive_int(cert_id, "lets encrypt certificate id")
        if resolved is None:
            resolved = _optional_positive_int(document.get("sslData"), "cdn resource ssl id")
        if resolved is None:
            raise CloudApiError("Gcore CDN Resource 尚未关联 Let's Encrypt 边缘证书")
        status_document = self._le_status_document(token, resolved)
        return GcoreEdgeCertStatus(
            cert_id=resolved,
            status=_edge_cert_state(status_document),
            use_dns01_le_challenge=_resource_dns01(document),
            error_detail=_cert_detail(status_document),
        )

    def retry_edge_le_certificate(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        cert_id: int,
        user_cname: str,
    ) -> GcoreEdgeCertStatus:
        """Force-retry the failed attempt, or reissue when no retry is left to wait for."""
        identifier = _positive_int(resource_id, "cdn resource id")
        current = _positive_int(cert_id, "lets encrypt certificate id")
        try:
            self._api_json("POST", f"/cdn/sslData/{current}/force-retry", token=token)
        except CloudApiError as exc:
            # 429：force-retry 配额耗尽。400：签发末期已无下次排期。Gcore 不公开 400 文案，
            # 所以 400 先核一次状态：只有确认终态 FAILED 才重签，其余 400 原样抛出，
            # 免得白烧一次签发、把还能用的证书换掉。
            if "returned http 429" not in str(exc):
                if "returned http 400" not in str(exc):
                    raise
                try:
                    state = _edge_cert_state(self._le_status_document(token, current))
                except CloudApiError as status_exc:
                    # 核状态失败时不能猜：安全失败，但别把触发本次调查的 400 丢掉。
                    raise CloudApiError(
                        f"Gcore 边缘证书 {current} 的 force-retry 失败（{exc}），"
                        f"核签发状态也失败：{status_exc}"
                    ) from None
                if state != "FAILED":
                    raise
            try:
                reissued = self.issue_edge_le_certificate(
                    token, identifier, user_cname=user_cname
                )
            except CloudApiError as reissue_exc:
                # 触发重签的那次 force-retry 错误只有这里能留下来，否则排障只剩重签失败。
                raise CloudApiError(
                    f"Gcore 边缘证书 {current} 的 force-retry 失败（{exc}），"
                    f"重签也没成功：{reissue_exc}"
                ) from None
            # 资源已指向新证书，旧的那张不再被引用，立刻回收避免成为孤儿。
            self._discard_orphan_certificate(token, current)
            return reissued
        return self.get_edge_cert_status(token, identifier, cert_id=current)

    def delete_edge_certificate(self, token: SecretStr, cert_id: int) -> None:
        identifier = _positive_int(cert_id, "lets encrypt certificate id")
        for attempt in range(1, _CERT_DELETE_ATTEMPTS + 1):
            try:
                self._api_json("DELETE", f"/cdn/sslData/{identifier}", token=token)
                return
            except CloudApiError as exc:
                if _is_not_found(exc):
                    return
                # 409：资源刚解绑的短暂占用，退避后重试；其余错误原样抛出。
                if "returned http 409" not in str(exc) or attempt == _CERT_DELETE_ATTEMPTS:
                    raise
                self._clock.sleep(_CERT_DELETE_BACKOFF_SECONDS)

    def wait_edge_ready(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        user_cname: str,
        cert_id: int,
        max_attempts: int = GCORE_PROPAGATION_MAX_ATTEMPTS,
        interval_seconds: float = GCORE_PROPAGATION_INTERVAL_SECONDS,
        on_progress: Callable[[int, int, float, str], None] | None = None,
    ) -> GcoreWaitResult:
        """Poll resource + certificate on the injected clock; a timeout only warns."""
        identifier = _positive_int(resource_id, "cdn resource id")
        current = _positive_int(cert_id, "lets encrypt certificate id")
        started = self._clock.monotonic()
        last_report = started
        attempts = 0
        resource_status = "unknown"
        cert_state: GcoreEdgeCertState = "PENDING"
        cert_detail = ""
        remediations = 0
        accelerated = False
        ready = False
        while attempts < max_attempts:
            if attempts:
                self._clock.sleep(interval_seconds)
            attempts += 1
            document = self._resource_document(token, identifier)
            resource_status = (
                str(document.get("status", "unknown")) if document is not None else "missing"
            )
            status_document = self._le_status_document(token, current)
            cert_state = _edge_cert_state(status_document)
            cert_detail = _cert_detail(status_document)
            now = self._clock.monotonic()
            if on_progress is not None and (
                attempts == 1
                or attempts == max_attempts
                or now - last_report >= GCORE_PROPAGATION_PROGRESS_INTERVAL_SECONDS
            ):
                on_progress(attempts, max_attempts, now - started, resource_status)
                last_report = now
            if cert_state == "CANCELLED":
                raise CloudApiError(
                    f"Gcore 边缘证书签发失败（status=CANCELLED，cert_id={current}）："
                    f"{cert_detail}"
                )
            latest_attempt = status_document.get("latest_status")
            attempt_failed = isinstance(latest_attempt, Mapping) and (
                latest_attempt.get("status") == "FAILED"
            )
            if cert_state == "PENDING" and attempt_failed:
                # 传播期的 FAILED 只加速一次：纯 force-retry，失败（含 429）直接忽略。
                # 终态补救额度留给 finished 之后的 FAILED，绝不能在这里重签证书。
                if not accelerated:
                    accelerated = True
                    with contextlib.suppress(CloudApiError):
                        self._api_json(
                            "POST", f"/cdn/sslData/{current}/force-retry", token=token
                        )
                continue
            if cert_state == "FAILED":
                if remediations >= GCORE_EDGE_CERT_REISSUE_LIMIT:
                    raise CloudApiError(
                        f"Gcore 边缘证书签发失败（status=FAILED，cert_id={current}）："
                        f"{cert_detail}"
                    )
                remediations += 1
                retried = self.retry_edge_le_certificate(
                    token, identifier, cert_id=current, user_cname=user_cname
                )
                current = _positive_int(retried.cert_id, "lets encrypt certificate id")
                continue
            if cert_state == "ACTIVE" and resource_status == "active":
                ready = True
                break
        if not ready and cert_state == "FAILED":
            # 最后一次轮询才变 FAILED：补救额度已用尽，不能当成“传播慢”返回。
            raise CloudApiError(
                f"Gcore 边缘证书签发失败（status=FAILED，cert_id={current}）：{cert_detail}"
            )
        elapsed = self._clock.monotonic() - started
        warning = None
        if not ready:
            warning = (
                f"Gcore 边缘配置/证书在 {attempts} 次轮询（已等待 {elapsed:.0f}s）后仍未完全就绪"
                f"（resource={resource_status}, cert={cert_state}）；已保留本地安装，"
                "请数分钟后执行 EASY_X_GCORE_API_TOKEN=... sudo easy_x apply-cloud 复验公网链路"
            )
        return GcoreWaitResult(
            ready=ready,
            elapsed_seconds=elapsed,
            attempts=attempts,
            resource_status=resource_status,
            cert_status=cert_state,
            cert_id=current,
            warning=warning,
        )

    def purge_resource_cache(
        self,
        token: SecretStr,
        resource_id: int,
        *,
        paths: Sequence[str] = (),
    ) -> None:
        """Purge every cached path, or only ``paths`` when the caller narrows the scope."""
        identifier = _positive_int(resource_id, "cdn resource id")
        self._api_json(
            "POST",
            f"/cdn/resources/{identifier}/purge",
            token=token,
            payload={"paths": list(paths)},
        )

    def fetch_origin_ip_list(self) -> GcoreOriginIpList:
        """Read the public CDN network list the preferred-IP candidate pool is built from."""
        result = self._api_json("GET", _NET_LIST_PATH, token=None)
        addresses = _document(result, "public net list").get("addresses")
        if not isinstance(addresses, list):
            raise CloudApiError("gcore returned a malformed public net list")
        ipv4: list[str] = []
        ipv6: list[str] = []
        for address in addresses:
            try:
                network = ipaddress.ip_network(str(address), strict=False)
            except ValueError:
                continue
            (ipv4 if network.version == 4 else ipv6).append(str(network))
        return GcoreOriginIpList(
            ipv4_cidrs=tuple(ipv4),
            ipv6_cidrs=tuple(ipv6),
            fetched_at_utc=self._clock.now_utc().strftime("%Y-%m-%dT%H:%M:%SZ"),
        )

    def fetch_public_edge_ips(self) -> tuple[str, ...]:
        """Read the official CDN host addresses used as preferred edge candidates."""
        result = self._api_json("GET", _IP_LIST_PATH, token=None)
        addresses = _document(result, "public ip list").get("addresses")
        if not isinstance(addresses, list):
            raise CloudApiError("gcore returned a malformed public ip list")
        hosts: list[str] = []
        for address in addresses:
            try:
                hosts.append(str(ipaddress.IPv4Address(str(address).partition("/")[0])))
            except ValueError:
                continue
        return tuple(hosts)

    def fetch_geofeed_csv(self) -> str:
        """Read the AS199524 geofeed used to map CDN prefixes onto东亚 POPs."""
        response = self._request("GET", GCORE_GEOFEED_URL, token=None)
        try:
            return response.body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CloudApiError("gcore geofeed is not valid utf-8") from exc
