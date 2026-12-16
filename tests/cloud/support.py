"""End-to-end tests for the cloud adapters (fake ports, isolated files)."""

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path

from easy_x.adapters.certbot import CertbotAdapter
from easy_x.adapters.cloudflare import (
    CLOUDFLARE_API_BASE,
)
from easy_x.adapters.fs import AtomicFileStore
from easy_x.domain.constants import CF_MANAGED_COMMENT, CF_MANAGED_TAG_VALUE
from easy_x.domain.models import SecretStr
from easy_x.ports.cloud import DnsRecord
from easy_x.ports.system import CommandResult, HttpResponse

_CF_TOKEN = SecretStr("a" * 40)

_CERTBOT_CF_TOKEN = SecretStr("cf-" + "b" * 38)

_ORIGIN_SECRET = SecretStr("origin-secret-value")

_ACCESS_KEY = "test-access-key-id"

_SECRET_KEY = SecretStr("test-secret-access-key")

_ACM_ARN = "arn:aws:acm:us-east-1:123456789012:certificate/abc"

_WAF_ARN = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/easy-x-cdn-example-com/waf-1"

_OPENSSL_X509_OUTPUT = (
    "notAfter=Jun  1 00:00:00 2030 GMT\n"
    f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    "X509v3 Subject Alternative Name: \n"
    "    DNS:example.com, DNS:www.example.com\n"
)

_S_CLIENT_OUTPUT = (
    "CONNECTED(00000003)\n-----BEGIN CERTIFICATE-----\nMIIBFAKE\n-----END CERTIFICATE-----\n---\n"
)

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

"""End-to-end tests for the cloud adapters (fake ports, isolated files)."""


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


class _ScriptedHttpClient:
    """HttpClient double answering from an ordered script of responses."""

    def __init__(self, responses: Sequence[HttpResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str]] = []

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
        self.calls.append((method, url))
        if not self._responses:
            raise AssertionError(f"unexpected request: {method} {url}")
        return self._responses.pop(0)


class _ScriptedRunner:
    """CommandRunner double answering from an ordered script of results."""

    def __init__(self, results: Sequence[CommandResult | Exception]) -> None:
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
        nxt = self._results.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def assert_exhausted(self) -> None:
        assert not self._results, f"unconsumed scripted results: {self._results}"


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
    parameters = [f"page={page}", "per_page=50"]
    if name is not None:
        parameters.append(f"name={name}")
    if record_type is not None:
        parameters.append(f"type={record_type}")
    return _cf_url(f"/zones/{zone_id}/dns_records?{'&'.join(parameters)}")


def _rulesets_url(zone_id: str, *, page: int = 1) -> str:
    return _cf_url(f"/zones/{zone_id}/rulesets?page={page}&per_page=50")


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
        "ARN": f"arn:aws:cloudfront::123456789012:distribution/{distribution_id}",
        "DomainName": f"{distribution_id}.cloudfront.net",
        "Status": "Deployed",
        "Comment": comment,
        "Enabled": True,
        "WebACLId": _WAF_ARN,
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
        "ARN": f"arn:aws:cloudfront::123456789012:distribution/{distribution_id}",
        "DomainName": f"{distribution_id}.cloudfront.net",
        "Status": "Deployed",
        "DistributionConfig": {
            "Comment": comment,
            "Enabled": True,
            "WebACLId": _WAF_ARN,
            "Aliases": {"Quantity": len(aliases), "Items": list(aliases)},
            "Origins": {"Quantity": 1, "Items": [{"DomainName": origin_domain}]},
            "ViewerCertificate": {"ACMCertificateArn": _ACM_ARN},
        },
    }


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
        "PriceClass": "PriceClass_All",
        "WebACLId": _WAF_ARN,
    }
    config.update(overrides)
    return config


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


def _cname_record() -> dict[str, object]:
    return {
        "Name": "_x.sub.example.com.",
        "Type": "CNAME",
        "Value": "_y.acm-validations.aws.",
    }
