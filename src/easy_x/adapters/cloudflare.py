"""Cloudflare API adapter: token, DNS records, Transform Rules and official edge IPs."""

import hashlib
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor

from easy_x.adapters._common import json_string_field
from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CF_OWNED_COMMENT_PREFIX,
    CF_TOKEN_RE,
    CLOUDFLARE_IPS_API_URL,
    CLOUDFLARE_IPS_V4_TEXT_URL,
    ORIGIN_KEY_HEADER,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import matches_domain_scope, validate_fqdn
from easy_x.ports.cloud import DnsRecord, ZoneSettingsSnapshot
from easy_x.ports.system import HttpClient

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
CF_TRANSFORM_RULESET_PHASE = "http_request_late_transform"
CF_RULE_REF_PREFIX = "easy_x-"
_CF_TRANSFORM_RULESET_NAME = "easy_x-transform-rules"
# rulesets 与 zones 列表的 per_page 上限就是 50，超了直接 400：两者统一按 50 分页。
_PAGE_SIZE = 50
_RULE_HOST_RE = re.compile(r'http\.host\s+eq\s+"([^"]+)"')
_API_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_CF_ATTEMPTS = 3
_CF_RETRY_BACKOFF = 2.0
_CF_RETRYABLE_SERVER_STATUS = frozenset({500, 502, 503, 504})


def validate_cf_token(token: SecretStr) -> str:
    """Return the raw Cloudflare API token after a format check that never echoes it."""
    raw = token.reveal()
    if not CF_TOKEN_RE.match(raw):
        raise ValidationError("cloudflare api token format is invalid")
    return raw


def _api_id(value: str, label: str) -> str:
    """Refuse an identifier that could escape its url path segment."""
    if not isinstance(value, str) or _API_ID_RE.fullmatch(value) is None:
        raise ValidationError(f"cloudflare {label} must be 1..128 characters of [A-Za-z0-9_-]")
    return value


def _dns_record(value: object) -> DnsRecord:
    """Decode one DNS record the API returned."""
    if not isinstance(value, Mapping):
        raise CloudApiError("cloudflare returned a malformed dns record")
    content = value.get("content")
    proxied = value.get("proxied")
    ttl = value.get("ttl")
    if not isinstance(content, str) or not isinstance(proxied, bool):
        raise CloudApiError("cloudflare returned a malformed dns record")
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise CloudApiError("cloudflare returned a malformed dns record")
    comment = value.get("comment")
    return DnsRecord(
        id=json_string_field(value, "id", "cloudflare dns record"),
        record_type=json_string_field(value, "type", "cloudflare dns record"),
        name=json_string_field(value, "name", "cloudflare dns record"),
        content=content,
        proxied=proxied,
        ttl=ttl,
        comment=comment if isinstance(comment, str) else "",
    )


def cloudflare_rule_ref(hostname: str) -> str:
    """Return the stable easy_x ruleset ref for one hostname."""
    host = validate_fqdn(hostname)
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
    return f"{CF_RULE_REF_PREFIX}{digest}"


def _is_not_found(exc: CloudApiError) -> bool:
    """Cloudflare reports a vanished resource as http 404; deleting it again is success."""
    return "returned http 404" in str(exc)


class CloudflareAdapter:
    """CloudflareGateway implementation that only speaks through the injected HttpClient."""

    def __init__(self, http: HttpClient, *, api_base: str = CLOUDFLARE_API_BASE) -> None:
        self._http = http
        self._api_base = api_base.rstrip("/")

    def _zone_path(self, zone_id: str, suffix: str) -> str:
        """One zone-scoped path with the zone identifier validated first."""
        return f"/zones/{_api_id(zone_id, 'zone id')}{suffix}"

    def _ruleset_path(self, zone_id: str, ruleset_id: str) -> str:
        """One ruleset-scoped path with both identifiers validated first."""
        return f"{self._zone_path(zone_id, '/rulesets')}/{_api_id(ruleset_id, 'ruleset id')}"

    def _api_json(
        self,
        method: str,
        path: str,
        *,
        token: SecretStr,
        payload: Mapping[str, object] | None = None,
    ) -> tuple[object, Mapping[str, object]]:
        """One authenticated API call that returns the result and its pagination info."""
        headers = {
            "Authorization": f"Bearer {validate_cf_token(token)}",
            "Content-Type": "application/json",
        }
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        for attempt in range(1, _CF_ATTEMPTS + 1):
            try:
                response = self._http.request(
                    method, f"{self._api_base}{path}", headers=headers, body=body
                )
            except ExternalCommandError as exc:
                # 只重试读命令：超时的创建/修改可能已经落地。
                if method == "GET" and attempt < _CF_ATTEMPTS:
                    time.sleep(_CF_RETRY_BACKOFF * attempt)
                    continue
                raise CloudApiError(f"cloudflare {method} {path} failed: {exc}") from None
            # 429 在请求执行前就被拒，任何方法都可重试；5xx 可能已经落地，只重试读命令。
            retryable = response.status == 429 or (
                method == "GET" and response.status in _CF_RETRYABLE_SERVER_STATUS
            )
            if attempt < _CF_ATTEMPTS and retryable:
                time.sleep(_CF_RETRY_BACKOFF * attempt)
                continue
            break
        if method == "DELETE" and response.status in (200, 204) and not response.body:
            return None, {}
        document: dict[str, object] | None = None
        if response.body:
            try:
                parsed: object = json.loads(response.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            document = parsed if isinstance(parsed, dict) else None
        detail = ""
        if document is not None and isinstance(document.get("errors"), list):
            errors = document["errors"]
            assert isinstance(errors, list)
            detail = "; ".join(
                f"{entry.get('code')}: {entry.get('message')}"
                for entry in errors
                if isinstance(entry, Mapping)
            )
        suffix = f": {detail}" if detail else ""
        message = f"cloudflare {method} {path} returned http {response.status}{suffix}"
        if not 200 <= response.status < 300:
            raise CloudApiError(message)
        if document is None or document.get("success") is not True:
            raise CloudApiError(message)
        info = document.get("result_info")
        return document.get("result"), info if isinstance(info, Mapping) else {}

    def _paged_results(
        self,
        token: SecretStr,
        path: str,
        *,
        label: str,
        extra: Sequence[str] = (),
    ) -> list[object]:
        """Collect every page of one list endpoint, honouring total pages and cursors."""
        entries: list[object] = []
        page = 1
        cursor: str | None = None
        while True:
            position = f"page={page}" if cursor is None else f"cursor={cursor}"
            query = "&".join([position, f"per_page={_PAGE_SIZE}", *extra])
            result, info = self._api_json("GET", f"{path}?{query}", token=token)
            if not isinstance(result, list):
                raise CloudApiError(f"cloudflare returned a malformed {label} list")
            entries.extend(result)
            cursors = info.get("cursors")
            after = cursors.get("after") if isinstance(cursors, Mapping) else None
            if isinstance(after, str) and after:
                cursor = after
                page += 1
                continue
            total_pages = info.get("total_pages", 1)
            if isinstance(total_pages, bool) or not isinstance(total_pages, int):
                return entries
            if page >= total_pages:
                return entries
            page += 1

    def verify_token_and_zone(self, token: SecretStr, zone_name: str) -> str:
        zone = validate_fqdn(zone_name, field_name="zone_name")
        result, _ = self._api_json("GET", f"/zones?name={zone}&status=active", token=token)
        if not isinstance(result, list) or len(result) != 1:
            raise CloudApiError("cloudflare zone lookup must return exactly one active zone")
        return json_string_field(result[0], "id", "cloudflare zone lookup")

    def get_zone_settings(self, token: SecretStr, zone_id: str) -> ZoneSettingsSnapshot:
        result, _ = self._api_json(
            "GET", self._zone_path(zone_id, "/settings/ssl"), token=token
        )
        if not isinstance(result, Mapping):
            raise CloudApiError("cloudflare returned a malformed zone setting")
        value = result.get("value")
        if not isinstance(value, str) or not value:
            raise CloudApiError("cloudflare returned a malformed zone setting")
        return ZoneSettingsSnapshot(ssl_mode=value)

    def list_active_zones(self, token: SecretStr) -> tuple[tuple[str, str], ...]:
        """Every active zone the token can see, as ``(zone_id, zone_name)`` pairs."""
        zones: list[tuple[str, str]] = []
        for entry in self._paged_results(
            token, "/zones", label="zone", extra=("status=active",)
        ):
            zones.append(
                (
                    json_string_field(entry, "id", "cloudflare zone"),
                    json_string_field(entry, "name", "cloudflare zone"),
                )
            )
        return tuple(zones)

    def _transform_rulesets(self, token: SecretStr, zone_id: str) -> list[Mapping[str, object]]:
        """Every zone ruleset in the transform phase, as mappings."""
        rulesets: list[Mapping[str, object]] = []
        for entry in self._paged_results(
            token, self._zone_path(zone_id, "/rulesets"), label="ruleset"
        ):
            if not isinstance(entry, Mapping):
                raise CloudApiError("cloudflare returned a malformed ruleset list")
            if entry.get("kind") != "zone" or entry.get("phase") != CF_TRANSFORM_RULESET_PHASE:
                continue
            rulesets.append(entry)
        return rulesets

    def list_dns_records(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        name: str | None = None,
        record_type: str | None = None,
    ) -> tuple[DnsRecord, ...]:
        extra: list[str] = []
        if name is not None:
            extra.append(f"name={validate_fqdn(name, allow_underscore=True)}")
        if record_type is not None:
            extra.append(f"type={record_type}")
        return tuple(
            _dns_record(entry)
            for entry in self._paged_results(
                token,
                self._zone_path(zone_id, "/dns_records"),
                label="dns record",
                extra=extra,
            )
        )

    def upsert_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record_type: str,
        name: str,
        content: str,
        proxied: bool,
        ttl: int = 1,
        comment: str = CF_MANAGED_COMMENT,
        confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    ) -> DnsRecord:
        """Create the record, or converge one easy_x already owns.

        ``confirm_takeover`` is asked once per same-name record created by another tool,
        with the content about to be written; accepting it rewrites the record together
        with the easy_x comment, so later runs converge it as an owned record silently.
        """
        fqdn = validate_fqdn(name, allow_underscore=True)
        normalized_content = (
            content.strip().rstrip(".") if record_type.upper() == "CNAME" else content
        )
        existing = self.list_dns_records(
            token, zone_id, name=fqdn, record_type=record_type
        )
        if len(existing) > 1:
            raise CloudApiError(f"cloudflare returned {len(existing)} records for {fqdn}")
        payload: dict[str, object] = {
            "type": record_type,
            "name": fqdn,
            "content": normalized_content,
            "proxied": proxied,
            "ttl": ttl,
            "comment": comment,
        }
        if not existing:
            created, _ = self._api_json(
                "POST", self._zone_path(zone_id, "/dns_records"), token=token, payload=payload
            )
            return _dns_record(created)
        current = existing[0]
        if not current.comment.startswith(CF_OWNED_COMMENT_PREFIX):
            if confirm_takeover is None or not confirm_takeover(current, normalized_content):
                raise CloudApiError(
                    f"cloudflare record {fqdn} 不属于 easy_x（注释不以 {CF_OWNED_COMMENT_PREFIX} "
                    "开头），拒绝覆盖；请在 Cloudflare 控制台删除它或把注释改成 "
                    f"{CF_MANAGED_COMMENT}，或在交互终端重跑并在提示时选择接管"
                )
            # 接管必须同时写入归属注释，否则下一次运行又会把它当成他人记录。
            if not comment.startswith(CF_OWNED_COMMENT_PREFIX):
                raise ValidationError("接管既有 DNS 记录时必须写入 easy_x 归属注释")
        updated, _ = self._api_json(
            "PATCH",
            f"{self._zone_path(zone_id, '/dns_records')}/{_api_id(current.id, 'record id')}",
            token=token,
            payload=payload,
        )
        return _dns_record(updated)

    def delete_owned_dns_record(
        self,
        token: SecretStr,
        zone_id: str,
        *,
        record: DnsRecord,
        expected_comment_prefix: str = CF_OWNED_COMMENT_PREFIX,
    ) -> bool:
        """Delete one record only when its comment still proves easy_x owns it."""
        if not record.comment.startswith(expected_comment_prefix):
            return False
        try:
            self._api_json(
                "DELETE",
                f"{self._zone_path(zone_id, '/dns_records')}/{_api_id(record.id, 'record id')}",
                token=token,
            )
        except CloudApiError as exc:
            if not _is_not_found(exc):
                raise
        return True

    def _ruleset_rules(
        self, token: SecretStr, zone_id: str, ruleset_id: str
    ) -> list[object]:
        """The rule list of one ruleset."""
        detail, _ = self._api_json(
            "GET", self._ruleset_path(zone_id, ruleset_id), token=token
        )
        rules = detail.get("rules") if isinstance(detail, Mapping) else None
        if not isinstance(rules, list):
            raise CloudApiError("cloudflare returned a malformed ruleset")
        return rules

    def ensure_transform_rule_header(
        self,
        token: SecretStr,
        zone_id: str,
        hostname: str,
        header_secret: SecretStr,
    ) -> tuple[str, str]:
        """Create or converge the single origin-header rewrite rule of this hostname."""
        host = validate_fqdn(hostname)
        ref = cloudflare_rule_ref(host)
        secret = header_secret.reveal()
        rule: dict[str, object] = {
            "ref": ref,
            "expression": f'http.host eq "{host}"',
            "action": "rewrite",
            "action_parameters": {
                "headers": {ORIGIN_KEY_HEADER: {"operation": "set", "value": secret}}
            },
        }
        matching = self._transform_rulesets(token, zone_id)
        if len(matching) > 1:
            raise CloudApiError(f"cloudflare zone has {len(matching)} transform rulesets")
        if not matching:
            created, _ = self._api_json(
                "POST",
                self._zone_path(zone_id, "/rulesets"),
                token=token,
                payload={
                    "name": _CF_TRANSFORM_RULESET_NAME,
                    "kind": "zone",
                    "phase": CF_TRANSFORM_RULESET_PHASE,
                    "rules": [rule],
                },
            )
            return json_string_field(created, "id", "cloudflare ruleset"), _rule_id(created, ref)
        ruleset_id = _api_id(
            json_string_field(matching[0], "id", "cloudflare ruleset"), "ruleset id"
        )
        owned = [
            entry
            for entry in self._ruleset_rules(token, zone_id, ruleset_id)
            if isinstance(entry, Mapping) and entry.get("ref") == ref
        ]
        if len(owned) > 1:
            raise CloudApiError(f"cloudflare ruleset {ruleset_id} has {len(owned)} rules with ref")
        if not owned:
            created_rule, _ = self._api_json(
                "POST",
                f"{self._ruleset_path(zone_id, ruleset_id)}/rules",
                token=token,
                payload=rule,
            )
            return ruleset_id, _rule_id(created_rule, ref)
        if not _rule_matches(owned[0], rule):
            raise CloudApiError("cloudflare rule ref is owned by a different rule")
        updated, _ = self._api_json(
            "PATCH",
            f"{self._ruleset_path(zone_id, ruleset_id)}/rules/"
            f"{_api_id(json_string_field(owned[0], 'id', 'cloudflare rule'), 'rule id')}",
            token=token,
            payload=rule,
        )
        return ruleset_id, _rule_id(updated, ref)

    def delete_ruleset_rule(
        self, token: SecretStr, zone_id: str, phase: str, ruleset_id: str, rule_id: str
    ) -> None:
        if phase != CF_TRANSFORM_RULESET_PHASE:
            raise ValidationError(f"cloudflare ruleset phase is not managed by easy_x: {phase}")
        try:
            self._api_json(
                "DELETE",
                f"{self._ruleset_path(zone_id, ruleset_id)}/rules/{_api_id(rule_id, 'rule id')}",
                token=token,
            )
        except CloudApiError as exc:
            if not _is_not_found(exc):
                raise

    def delete_own_transform_rules(
        self, token: SecretStr, zone_id: str, scope: Sequence[str]
    ) -> tuple[str, ...]:
        """Delete easy_x transform rules whose target host falls inside scope."""
        deleted: list[str] = []
        for entry in self._transform_rulesets(token, zone_id):
            ruleset_id = json_string_field(entry, "id", "cloudflare ruleset")
            for rule in self._ruleset_rules(token, zone_id, ruleset_id):
                if not isinstance(rule, Mapping):
                    continue
                ref = rule.get("ref")
                expression = rule.get("expression")
                matched = (
                    _RULE_HOST_RE.fullmatch(expression.strip())
                    if isinstance(expression, str)
                    else None
                )
                if not isinstance(ref, str) or not ref.startswith(CF_RULE_REF_PREFIX):
                    continue
                if matched is None or not matches_domain_scope(matched.group(1), scope):
                    continue
                expected = {
                    "expression": f'http.host eq "{matched.group(1)}"',
                    "action": "rewrite",
                }
                if not _rule_matches(rule, expected):
                    continue
                rule_id = json_string_field(rule, "id", "cloudflare rule")
                try:
                    self._api_json(
                        "DELETE",
                        f"{self._ruleset_path(zone_id, ruleset_id)}/rules/"
                        f"{_api_id(rule_id, 'rule id')}",
                        token=token,
                    )
                except CloudApiError as exc:
                    if not _is_not_found(exc):
                        raise
                deleted.append(f"cloudflare:ruleset:{ruleset_id}/{rule_id}")
        return tuple(deleted)

    def fetch_official_ipv4_cidrs(self) -> tuple[str, ...]:
        """Fetch Cloudflare's unauthenticated official IPv4 CIDR list (API with text fallback)."""
        raw_cidrs: list[str] = []
        try:
            response = self._http.request("GET", CLOUDFLARE_IPS_API_URL, timeout=15.0)
            if 200 <= response.status < 300 and response.body:
                parsed: object = json.loads(response.body.decode("utf-8"))
                result = parsed.get("result") if isinstance(parsed, Mapping) else None
                entries = result.get("ipv4_cidrs") if isinstance(result, Mapping) else None
                if isinstance(entries, list):
                    raw_cidrs = [str(item).strip() for item in entries if isinstance(item, str)]
        except (ExternalCommandError, UnicodeDecodeError, json.JSONDecodeError):
            raw_cidrs = []
        if not raw_cidrs:
            try:
                fallback = self._http.request("GET", CLOUDFLARE_IPS_V4_TEXT_URL, timeout=15.0)
            except ExternalCommandError as exc:
                raise CloudApiError(f"cloudflare ips-v4 fetch failed: {exc}") from None
            if not 200 <= fallback.status < 300:
                raise CloudApiError(f"cloudflare ips-v4 returned http {fallback.status}")
            raw_cidrs = [
                line.strip()
                for line in fallback.body.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
        validated: list[str] = []
        for cidr in raw_cidrs:
            try:
                validated.append(str(ipaddress.IPv4Network(cidr, strict=False)))
            except ValueError:
                continue
        if not validated:
            raise CloudApiError("cloudflare official ipv4 cidr list is empty")
        return tuple(validated)

    def filter_tls_h2_candidates(
        self,
        ips: Sequence[str],
        *,
        sni: str,
        limit: int,
        timeout: float = 1.5,
    ) -> tuple[str, ...]:
        """Keep up to ``limit`` IPs that negotiate TLS + ALPN ``h2`` for ``sni``."""
        if not ips or limit <= 0:
            return ()
        host = validate_fqdn(sni)
        workers = min(16, len(ips))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                (ip, pool.submit(probe_tls_h2, ip, sni=host, timeout=timeout)) for ip in ips
            ]
            accepted: list[str] = []
            for index, (ip, future) in enumerate(futures):
                if len(accepted) >= limit:
                    for _, pending in futures[index:]:
                        pending.cancel()
                    break
                if future.result():
                    accepted.append(ip)
        return tuple(accepted)


_H2_SSL_CONTEXT: ssl.SSLContext | None = None
_H2_SSL_CONTEXT_LOCK = threading.Lock()


def probe_tls_h2(ip: str, *, sni: str, timeout: float = 1.5) -> bool:
    """Return whether ``ip:443`` completes a TLS handshake negotiating ALPN ``h2``."""
    global _H2_SSL_CONTEXT
    # 并发预检共用一份上下文：建默认上下文要读系统 CA，每个线程各建一份既慢又白费。
    with _H2_SSL_CONTEXT_LOCK:
        if _H2_SSL_CONTEXT is None:
            created = ssl.create_default_context()
            created.set_alpn_protocols(["h2"])
            _H2_SSL_CONTEXT = created
        context = _H2_SSL_CONTEXT
    try:
        with (
            socket.create_connection((ip, PORT_PUBLIC_HTTPS), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=sni) as tls,
        ):
            return tls.selected_alpn_protocol() == "h2"
    except OSError:
        return False


def _rule_matches(existing: Mapping[str, object], expected: Mapping[str, object]) -> bool:
    """Whether a rule still carries the shape easy_x authored for that ref."""
    if existing.get("expression") != expected.get("expression"):
        return False
    if existing.get("action") != expected.get("action"):
        return False
    parameters = existing.get("action_parameters")
    if not isinstance(parameters, Mapping):
        return False
    headers = parameters.get("headers")
    header = headers.get(ORIGIN_KEY_HEADER) if isinstance(headers, Mapping) else None
    return (
        isinstance(headers, Mapping)
        and set(headers) == {ORIGIN_KEY_HEADER}
        and isinstance(header, Mapping)
        and header.get("operation") == "set"
    )


def _rule_id(value: object, ref: str) -> str:
    """The rule id carrying ``ref`` in a rule or ruleset response document."""
    if not isinstance(value, Mapping):
        raise CloudApiError("cloudflare returned a malformed rule")
    rules = value.get("rules")
    if rules is None:
        if value.get("ref") != ref:
            raise CloudApiError(f"cloudflare did not return the rule with ref {ref}")
        return json_string_field(value, "id", "cloudflare rule")
    if not isinstance(rules, list):
        raise CloudApiError("cloudflare returned a malformed ruleset")
    for entry in rules:
        if isinstance(entry, Mapping) and entry.get("ref") == ref:
            return json_string_field(entry, "id", "cloudflare rule")
    raise CloudApiError(f"cloudflare did not return the rule with ref {ref}")

