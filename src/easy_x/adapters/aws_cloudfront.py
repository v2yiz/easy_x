"""AWS CLI adapter: ACM certificates, WAFv2 Web ACLs and CloudFront Flat-Rate Free."""

import copy
import json
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from easy_x.adapters._common import failure_message, json_string_field
from easy_x.adapters.aws_cli import ensure_aws_cli, verify_aws_cli_version
from easy_x.domain.constants import CF_MANAGED_COMMENT, CF_MANAGED_TAG_VALUE
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import validate_fqdn
from easy_x.ports.cloud import AcmCertificateSummary, CloudFrontDistribution
from easy_x.ports.system import Clock, CommandRunner

_AWS_REGION = "us-east-1"
_ACM_TERMINAL_FAILURES = frozenset({"FAILED", "VALIDATION_TIMED_OUT", "REVOKED", "EXPIRED"})
_ORIGIN_ID = "easy-x-origin"
_CACHE_POLICY_ID = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_ORIGIN_REQUEST_POLICY_ID = "b689b0a8-53d0-40ab-baf2-68738e2966ac"
_VIEWER_PROTOCOL_POLICY = "https-only"
_HTTP_VERSION = "http2"
_IPV6_ENABLED = False
# Flat-Rate Free 套餐覆盖全球边缘节点，不按 PriceClass 分档计费；新建时用默认值，收敛时不覆盖。
_DEFAULT_PRICE_CLASS = "PriceClass_All"
_SSL_SUPPORT_METHOD = "sni-only"
_MINIMUM_PROTOCOL_VERSION = "TLSv1.2_2021"
_PENDING_VALIDATION_MAX_AGE = timedelta(hours=24)
_WAF_SCOPE = "CLOUDFRONT"
_WAF_NAME_SANITIZE_RE = re.compile(r"[^A-Za-z0-9-_]+")
_WAF_SUFFIX_RE = re.compile(r"-\d+$")
_FLAT_RATE_PLAN_FAMILY = "CloudFront"
_FLAT_RATE_PLAN_TIER = "FREE"
_FLAT_RATE_APPROVAL_MODE = "IMMEDIATE"
_ACTIVE_FREE_SUBSCRIPTION_STATUSES = frozenset({"ACTIVE", "SYNC_IN_PROGRESS"})
# SYNC_IN_PROGRESS 期间 AWS 不接受任何订阅改动，只能等它同步完；因此不列为可取消状态。
_CANCELABLE_SUBSCRIPTION_STATUSES = frozenset({"ACTIVE", "PENDING_APPROVAL"})
# 只有这几种状态真的把套餐挂在资源上；FAILED 等失败记录不阻塞删除。
_PLAN_ATTACHED_SUBSCRIPTION_STATUSES = frozenset(
    {"ACTIVE", "SYNC_IN_PROGRESS", "PENDING_APPROVAL"}
)
_MANAGED_TOP: Mapping[str, object] = {
    "Comment": CF_MANAGED_COMMENT,
    "Enabled": True,
    "HttpVersion": _HTTP_VERSION,
    "IsIPV6Enabled": _IPV6_ENABLED,
}
_EASY_X_TAG_KEY = CF_MANAGED_COMMENT
_EASY_X_TAG_VALUE = CF_MANAGED_TAG_VALUE
_ACM_RETRY_LIMIT = 3
_AWS_ATTEMPTS = 3
_AWS_RETRY_BACKOFF = 2.0
# 限流错误在 AWS 侧就被拒了，重试不会重复应用；其余瞬时错误只对读命令重试。
_AWS_THROTTLE_MARKERS: tuple[str, ...] = (
    "Throttling",
    "RequestLimitExceeded",
    "TooManyRequests",
    "Rate exceeded",
)
_AWS_TRANSIENT_MARKERS: tuple[str, ...] = (
    *_AWS_THROTTLE_MARKERS,
    "ServiceUnavailable",
    "InternalFailure",
    "InternalError",
)


def _custom_origin_config() -> dict[str, object]:
    return {
        "HTTPPort": 80,
        "HTTPSPort": 443,
        "OriginProtocolPolicy": "https-only",
        "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
    }


def _custom_headers(header_name: str, header_value: str) -> dict[str, object]:
    """The single custom origin header block easy_x manages on every distribution."""
    return {
        "Quantity": 1,
        "Items": [{"HeaderName": header_name, "HeaderValue": header_value}],
    }


def _managed_behavior() -> dict[str, object]:
    """Cache behaviour settings easy_x converges on every distribution."""
    return {
        "ViewerProtocolPolicy": _VIEWER_PROTOCOL_POLICY,
        "AllowedMethods": {
            "Quantity": 7,
            "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
            "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
        },
        "CachePolicyId": _CACHE_POLICY_ID,
        "OriginRequestPolicyId": _ORIGIN_REQUEST_POLICY_ID,
    }


def _managed_viewer(certificate_arn: str) -> dict[str, object]:
    """Viewer certificate settings easy_x converges on every distribution."""
    return {
        "ACMCertificateArn": certificate_arn,
        "SSLSupportMethod": _SSL_SUPPORT_METHOD,
        "MinimumProtocolVersion": _MINIMUM_PROTOCOL_VERSION,
    }


def _differs(actual: Mapping[str, object], expected: Mapping[str, object]) -> bool:
    """Whether any managed key of ``expected`` disagrees with ``actual``."""
    return any(actual.get(key) != value for key, value in expected.items())


def _target_origin(config: Mapping[str, object]) -> dict[str, object]:
    """The origin ``DefaultCacheBehavior.TargetOriginId`` selects.

    Payloads without a cache behaviour still resolve to their only origin, which keeps
    the listing path usable on the summarised documents AWS returns there.
    """
    origins = config.get("Origins")
    items = origins.get("Items") if isinstance(origins, Mapping) else None
    candidates = [
        entry for entry in (items if isinstance(items, list) else []) if isinstance(entry, dict)
    ]
    if not candidates:
        raise CloudApiError("cloudfront returned malformed origins")
    behavior = config.get("DefaultCacheBehavior")
    if behavior is None:
        if len(candidates) == 1:
            return candidates[0]
        raise CloudApiError("cloudfront returned malformed origins")
    if not isinstance(behavior, Mapping):
        raise CloudApiError("cloudfront returned malformed origins")
    target = behavior.get("TargetOriginId")
    if isinstance(target, str) and target:
        origin = next((entry for entry in candidates if entry.get("Id") == target), None)
        if origin is not None:
            return origin
    raise CloudApiError("cloudfront returned malformed origins")


def _origin_header_values(config: Mapping[str, object]) -> tuple[str, ...]:
    """Every custom origin header value of one distribution, for redaction."""
    origins = config.get("Origins")
    items = origins.get("Items") if isinstance(origins, Mapping) else None
    values: list[str] = []
    for origin in items if isinstance(items, list) else []:
        headers = origin.get("CustomHeaders") if isinstance(origin, Mapping) else None
        for header in (headers.get("Items") or []) if isinstance(headers, Mapping) else []:
            value = header.get("HeaderValue") if isinstance(header, Mapping) else None
            if isinstance(value, str) and value:
                values.append(value)
    return tuple(values)


def _is_not_found(exc: CloudApiError, marker: str) -> bool:
    """AWS names a missing resource in stderr; deleting it again is success."""
    return marker in str(exc)


def _aws_label(args: Sequence[str]) -> str:
    service = args[0] if args else "aws"
    operation = args[1] if len(args) > 1 else ""
    return f"aws {service} {operation}".strip()


def _retryable_aws_failure(operation: str, detail: str) -> bool:
    """Whether one failed AWS call may be retried without risking a double apply.

    Throttling is rejected before the request runs, so every operation can be retried.
    Other transient markers are only retried for reads: a write that actually landed
    would come back as ``InvalidIfMatchVersion`` on the retry.
    """
    if any(marker in detail for marker in _AWS_THROTTLE_MARKERS):
        return True
    return operation.startswith(("list-", "get-", "describe-")) and any(
        marker in detail for marker in _AWS_TRANSIENT_MARKERS
    )


def _mapping_field(value: object, key: str, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise CloudApiError(f"{label} returned a malformed document")
    field = value.get(key)
    if not isinstance(field, Mapping):
        raise CloudApiError(f"{label} is missing {key}")
    return field


def _validation_cnames(described: object) -> tuple[tuple[str, str], ...]:
    """Every distinct DNS validation CNAME the certificate still needs."""
    certificate = _mapping_field(described, "Certificate", "acm describe-certificate")
    options = certificate.get("DomainValidationOptions", [])
    if not isinstance(options, list):
        raise CloudApiError("acm describe-certificate returned malformed validation options")
    cnames: list[tuple[str, str]] = []
    for option in options:
        record = option.get("ResourceRecord") if isinstance(option, Mapping) else None
        if not isinstance(record, Mapping) or record.get("Type") != "CNAME":
            continue
        name = record.get("Name")
        value = record.get("Value")
        if not isinstance(name, str) or not isinstance(value, str) or not name or not value:
            raise CloudApiError("acm describe-certificate returned a malformed cname record")
        if (name, value) not in cnames:
            cnames.append((name, value))
    return tuple(cnames)


def _distribution_document(value: object) -> CloudFrontDistribution:
    if not isinstance(value, Mapping):
        raise CloudApiError("cloudfront returned a malformed distribution")
    # list-distributions answers with a flat DistributionSummary; get/create/update nest the
    # same managed fields under DistributionConfig.
    config = value.get("DistributionConfig")
    if not isinstance(config, Mapping):
        config = value
    enabled = config.get("Enabled")
    if not isinstance(enabled, bool):
        raise CloudApiError("cloudfront returned a malformed distribution")
    aliases_block = config.get("Aliases")
    aliases: tuple[str, ...] = ()
    if isinstance(aliases_block, Mapping):
        items = aliases_block.get("Items", [])
        if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
            raise CloudApiError("cloudfront returned malformed distribution aliases")
        aliases = tuple(items)
    origin = _target_origin(config)
    viewer = config.get("ViewerCertificate")
    certificate = viewer.get("ACMCertificateArn") if isinstance(viewer, Mapping) else None
    etag = value.get("ETag")
    comment = config.get("Comment")
    arn = value.get("ARN")
    web_acl = config.get("WebACLId")
    return CloudFrontDistribution(
        distribution_id=json_string_field(value, "Id", "cloudfront distribution"),
        domain_name=json_string_field(value, "DomainName", "cloudfront distribution"),
        status=json_string_field(value, "Status", "cloudfront distribution"),
        enabled=enabled,
        aliases=aliases,
        origin_domain=json_string_field(origin, "DomainName", "cloudfront origin"),
        acm_certificate_arn=certificate if isinstance(certificate, str) else "",
        etag=etag if isinstance(etag, str) else "",
        comment=comment if isinstance(comment, str) else "",
        arn=arn if isinstance(arn, str) else "",
        web_acl_arn=web_acl if isinstance(web_acl, str) else "",
    )


@dataclass(frozen=True)
class _DistributionRequest:
    """The identity, alias and origin settings one ensure/converge run applies."""

    access_key_id: str
    secret_access_key: SecretStr
    alias_host: str
    origin_host: str
    acm_certificate_arn: str
    origin_header_name: str
    header_value: str


class AwsCloudFrontAdapter:
    """AwsCloudFrontGateway implementation built on the AWS CLI and an injected runner."""

    def __init__(
        self,
        runner: CommandRunner,
        clock: Clock,
        *,
        poll_interval_seconds: float = 10.0,
        work_root: Path = Path("/var/lib/easy_x"),
    ) -> None:
        self._runner = runner
        self._clock = clock
        self._poll_interval = poll_interval_seconds
        self._work_root = work_root

    def _run_aws_json(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        args: Sequence[str],
        *,
        region: str = _AWS_REGION,
        input_data: bytes | None = None,
        redact: Sequence[str] = (),
    ) -> object:
        """Run one AWS CLI call with only the explicit IAM credentials in the env."""
        secret = secret_access_key.reveal()
        if not access_key_id or not secret:
            raise ValidationError("aws credentials must not be empty")
        env = {
            "AWS_ACCESS_KEY_ID": access_key_id,
            "AWS_SECRET_ACCESS_KEY": secret,
            "AWS_DEFAULT_REGION": region,
            "AWS_PAGER": "",
        }
        argv = ["aws", *args, "--output", "json"]
        secrets = (access_key_id, secret, *redact)
        operation = args[1] if len(args) > 1 else ""
        for attempt in range(1, _AWS_ATTEMPTS + 1):
            try:
                result = self._runner.run(
                    argv, env=env, input_data=input_data, clear_env_prefixes=("AWS_",)
                )
            except ExternalCommandError as exc:
                if attempt < _AWS_ATTEMPTS and _retryable_aws_failure(operation, str(exc)):
                    self._clock.sleep(_AWS_RETRY_BACKOFF * attempt)
                    continue
                raise CloudApiError(
                    failure_message(_aws_label(args), str(exc), secrets)
                ) from None
            if result.returncode == 0:
                break
            if attempt < _AWS_ATTEMPTS and _retryable_aws_failure(operation, result.stderr):
                self._clock.sleep(_AWS_RETRY_BACKOFF * attempt)
                continue
            raise CloudApiError(
                failure_message(
                    _aws_label(args), f"exit {result.returncode}: {result.stderr}", secrets
                )
            )
        if not result.stdout.strip():
            # delete-distribution / delete-certificate 成功时没有任何输出。
            return {}
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            raise CloudApiError(f"{_aws_label(args)} returned invalid json") from None

    def _describe_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> object:
        return self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "acm",
                "describe-certificate",
                "--region",
                _AWS_REGION,
                "--certificate-arn",
                cert_arn,
            ],
        )

    def _list_acm_summaries(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        include_all_statuses: bool = False,
    ) -> list[object]:
        """Every managed ACM summary, following NextToken."""
        summaries: list[object] = []
        next_token: str | None = None
        while True:
            args = ["acm", "list-certificates", "--region", _AWS_REGION]
            if not include_all_statuses:
                # 复用只能看活证书；purge 必须看见 FAILED 等终态残留。
                args.extend(
                    ["--certificate-statuses", "ISSUED", "PENDING_VALIDATION"]
                )
            if next_token is not None:
                args.extend(["--next-token", next_token])
            listing = self._run_aws_json(access_key_id, secret_access_key, args)
            if not isinstance(listing, Mapping):
                raise CloudApiError("acm list-certificates returned a malformed document")
            page = listing.get("CertificateSummaryList", [])
            if not isinstance(page, list):
                raise CloudApiError("acm list-certificates returned a malformed document")
            summaries.extend(page)
            token = listing.get("NextToken")
            if not isinstance(token, str) or not token:
                return summaries
            next_token = token

    def _certificate_tags(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> dict[str, str]:
        """The tag map of one certificate, keyed by tag key."""
        payload = self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "acm",
                "list-tags-for-certificate",
                "--region",
                _AWS_REGION,
                "--certificate-arn",
                cert_arn,
            ],
        )
        entries = payload.get("Tags") if isinstance(payload, Mapping) else None
        tags: dict[str, str] = {}
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, Mapping) and isinstance(entry.get("Key"), str):
                tags[entry["Key"]] = str(entry.get("Value", ""))
        return tags

    def ensure_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, domain_name: str
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        """Reuse a live certificate for the domain, otherwise request and describe one."""
        domain = validate_fqdn(domain_name, field_name="domain_name")
        summaries = [
            summary
            for summary in self._list_acm_summaries(access_key_id, secret_access_key)
            if isinstance(summary, Mapping) and summary.get("DomainName") == domain
        ]
        arn: str | None = None
        # ISSUED 优先，同状态下按 ARN 定序：同名域名存两张可用证书时，每次收敛都要选同一张，
        # 否则会反复改写分发的 ViewerCertificate，每改一次都多一轮部署与 900s 等待。
        for summary in sorted(
            summaries,
            key=lambda item: (
                item.get("Status") != "ISSUED",
                str(item.get("CertificateArn", "")),
            ),
        ):
            candidate = summary.get("CertificateArn")
            if not isinstance(candidate, str) or not candidate:
                continue
            if (
                self._certificate_tags(access_key_id, secret_access_key, candidate).get(
                    _EASY_X_TAG_KEY
                )
                != _EASY_X_TAG_VALUE
            ):
                # 用户自备的同域名证书不能冒领：直接删它会损失用户资产。
                continue
            if summary.get("Status") == "PENDING_VALIDATION":
                created = summary.get("CreatedAt")
                if isinstance(created, str):
                    try:
                        stamp = datetime.fromisoformat(created)
                    except ValueError:
                        continue
                    if stamp.tzinfo is None:
                        stamp = stamp.replace(tzinfo=timezone.utc)
                    if self._clock.now_utc() - stamp >= _PENDING_VALIDATION_MAX_AGE:
                        continue
                described = self._describe_certificate(
                    access_key_id, secret_access_key, candidate
                )
                certificate = _mapping_field(
                    described, "Certificate", "acm describe-certificate"
                )
                validation = certificate.get("DomainValidationOptions", [])
                statuses = {certificate.get("Status")}
                if isinstance(validation, list):
                    statuses.update(
                        option.get("ValidationStatus")
                        for option in validation
                        if isinstance(option, Mapping)
                    )
                if any(
                    isinstance(status, str) and status in _ACM_TERMINAL_FAILURES
                    for status in statuses
                ):
                    # A certificate that already failed validation never comes back.
                    continue
                if not _validation_cnames(described):
                    continue
            arn = candidate
            break
        if arn is None:
            created_certificate = self._run_aws_json(
                access_key_id,
                secret_access_key,
                [
                    "acm",
                    "request-certificate",
                    "--region",
                    _AWS_REGION,
                    "--domain-name",
                    domain,
                    "--validation-method",
                    "DNS",
                    "--tags",
                    f"Key={_EASY_X_TAG_KEY},Value={_EASY_X_TAG_VALUE}",
                ],
            )
            arn = json_string_field(
                created_certificate, "CertificateArn", "acm request-certificate"
            )
        for attempt in range(5):
            cnames = _validation_cnames(
                self._describe_certificate(access_key_id, secret_access_key, arn)
            )
            if cnames or attempt == 4:
                return arn, cnames
            self._clock.sleep(self._poll_interval)
        return arn, ()

    def list_acm_certificates(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[AcmCertificateSummary, ...]:
        """Every managed certificate with its tags, so purge can spot easy_x orphans."""
        certificates: list[AcmCertificateSummary] = []
        for summary in self._list_acm_summaries(
            access_key_id, secret_access_key, include_all_statuses=True
        ):
            if not isinstance(summary, Mapping):
                raise CloudApiError("acm list-certificates returned a malformed document")
            arn = json_string_field(summary, "CertificateArn", "acm certificate")
            tags = self._certificate_tags(access_key_id, secret_access_key, arn)
            in_use = summary.get("InUseBy")
            certificates.append(
                AcmCertificateSummary(
                    arn=arn,
                    domain_name=json_string_field(summary, "DomainName", "acm certificate"),
                    in_use_by=(
                        tuple(str(item) for item in in_use) if isinstance(in_use, list) else ()
                    ),
                    tags=tags,
                )
            )
        return tuple(certificates)

    def wait_acm_issued(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        cert_arn: str,
        *,
        timeout_seconds: float = 300.0,
    ) -> None:
        if not cert_arn:
            raise ValidationError("acm certificate arn must not be empty")
        deadline = self._clock.monotonic() + timeout_seconds
        while True:
            certificate = _mapping_field(
                self._describe_certificate(access_key_id, secret_access_key, cert_arn),
                "Certificate",
                "acm describe-certificate",
            )
            status = certificate.get("Status")
            if status == "ISSUED":
                return
            if isinstance(status, str) and status in _ACM_TERMINAL_FAILURES:
                raise CloudApiError(f"acm certificate {cert_arn} is {status}")
            if self._clock.monotonic() >= deadline:
                raise CloudApiError(
                    f"acm certificate {cert_arn} was not issued within {timeout_seconds:g} seconds"
                )
            self._clock.sleep(self._poll_interval)

    def delete_acm_certificate(
        self, access_key_id: str, secret_access_key: SecretStr, cert_arn: str
    ) -> None:
        """Delete one certificate, retrying the transient in-use window a few times."""
        if not cert_arn:
            raise ValidationError("acm certificate arn must not be empty")
        for attempt in range(_ACM_RETRY_LIMIT):
            try:
                self._run_aws_json(
                    access_key_id,
                    secret_access_key,
                    [
                        "acm",
                        "delete-certificate",
                        "--region",
                        _AWS_REGION,
                        "--certificate-arn",
                        cert_arn,
                    ],
                )
                return
            except CloudApiError as exc:
                if _is_not_found(exc, "ResourceNotFoundException"):
                    return
                if "ResourceInUseException" not in str(exc) or attempt == _ACM_RETRY_LIMIT - 1:
                    raise
                self._clock.sleep(self._poll_interval)

    def list_distributions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> tuple[CloudFrontDistribution, ...]:
        distributions: list[CloudFrontDistribution] = []
        marker: str | None = None
        while True:
            args = ["cloudfront", "list-distributions"]
            if marker is not None:
                args.extend(["--marker", marker])
            payload = self._run_aws_json(access_key_id, secret_access_key, args)
            listing = _mapping_field(
                payload, "DistributionList", "cloudfront list-distributions"
            )
            items = listing.get("Items", [])
            if not isinstance(items, list):
                raise CloudApiError("cloudfront list-distributions returned malformed items")
            distributions.extend(_distribution_document(item) for item in items)
            if listing.get("IsTruncated") is not True:
                return tuple(distributions)
            next_marker = listing.get("NextMarker")
            if not isinstance(next_marker, str) or not next_marker:
                raise CloudApiError("cloudfront pagination is missing NextMarker")
            marker = next_marker

    def _waf_tags(
        self, access_key_id: str, secret_access_key: SecretStr, resource_arn: str
    ) -> dict[str, str]:
        """The tag map of one WAFv2 Web ACL, keyed by tag key."""
        payload = self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "wafv2",
                "list-tags-for-resource",
                "--region",
                _AWS_REGION,
                "--resource-arn",
                resource_arn,
            ],
        )
        info = payload.get("TagInfoForResource") if isinstance(payload, Mapping) else None
        entries = info.get("TagList") if isinstance(info, Mapping) else None
        tags: dict[str, str] = {}
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, Mapping) and isinstance(entry.get("Key"), str):
                tags[entry["Key"]] = str(entry.get("Value", ""))
        return tags

    def verify_cli_version(self) -> str:
        """Verify AWS CLI v2 >= 2.36.12 is installed (required for pricing-plan-manager)."""
        return verify_aws_cli_version(self._runner)

    def ensure_cli_version(
        self,
        *,
        follow_latest: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> str:
        """Install or upgrade the official AWS CLI v2, then report the version in use."""
        return ensure_aws_cli(
            self._runner,
            follow_latest=follow_latest,
            work_root=self._work_root,
            on_step=on_step,
        )

    def _list_waf_web_acls(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> list[Mapping[str, object]]:
        """Every CLOUDFRONT-scoped WAFv2 Web ACL summary, following NextMarker."""
        acls: list[Mapping[str, object]] = []
        next_marker: str | None = None
        while True:
            args = ["wafv2", "list-web-acls", "--region", _AWS_REGION, "--scope", _WAF_SCOPE]
            if next_marker is not None:
                args.extend(["--next-marker", next_marker])
            payload = self._run_aws_json(access_key_id, secret_access_key, args)
            if not isinstance(payload, Mapping):
                raise CloudApiError("wafv2 list-web-acls returned a malformed document")
            items = payload.get("WebACLs", [])
            if not isinstance(items, list):
                raise CloudApiError("wafv2 list-web-acls returned malformed WebACLs")
            acls.extend(item for item in items if isinstance(item, Mapping))
            marker = payload.get("NextMarker")
            if not isinstance(marker, str) or not marker:
                return acls
            next_marker = marker

    def _ensure_waf_web_acl(
        self, access_key_id: str, secret_access_key: SecretStr, alias_host: str
    ) -> str:
        """Reuse an easy_x-managed CLOUDFRONT Web ACL for this alias, or create one."""
        sanitized = _WAF_NAME_SANITIZE_RE.sub("-", alias_host).strip("-") or "default"
        base_name = f"easy-x-{sanitized}"[:128]
        taken_names: set[str] = set()
        candidates: list[tuple[str, str]] = []
        for item in self._list_waf_web_acls(access_key_id, secret_access_key):
            item_name = item.get("Name")
            if not isinstance(item_name, str):
                continue
            taken_names.add(item_name)
            suffix_match = _WAF_SUFFIX_RE.search(item_name)
            is_candidate = item_name == base_name or (
                suffix_match is not None
                and item_name[: suffix_match.start()]
                == base_name[: 128 - len(suffix_match.group(0))]
            )
            arn = item.get("ARN")
            if is_candidate and isinstance(arn, str) and arn:
                candidates.append((item_name, arn))
        ordered = sorted(
            candidates, key=lambda pair: (pair[0] != base_name, pair[0], pair[1])
        )
        for _, arn in ordered:
            if (
                self._waf_tags(access_key_id, secret_access_key, arn).get(_EASY_X_TAG_KEY)
                == _EASY_X_TAG_VALUE
            ):
                return arn
        name = base_name
        suffix = 2
        while name in taken_names:
            tag = f"-{suffix}"
            name = f"{base_name[: 128 - len(tag)]}{tag}"
            suffix += 1
        metric_name = re.sub(r"[^A-Za-z0-9]", "", name)[:128] or "easyx"
        created = self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "wafv2",
                "create-web-acl",
                "--region",
                _AWS_REGION,
                "--scope",
                _WAF_SCOPE,
                "--name",
                name,
                "--default-action",
                '{"Allow":{}}',
                "--visibility-config",
                json.dumps(
                    {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": metric_name,
                    }
                ),
                "--tags",
                f"Key={_EASY_X_TAG_KEY},Value={_EASY_X_TAG_VALUE}",
            ],
        )
        summary = _mapping_field(created, "Summary", "wafv2 create-web-acl")
        return json_string_field(summary, "ARN", "wafv2 create-web-acl")

    def _list_flat_rate_subscriptions(
        self, access_key_id: str, secret_access_key: SecretStr
    ) -> list[Mapping[str, object]]:
        """Every pricing plan subscription summary in the account."""
        subscriptions: list[Mapping[str, object]] = []
        starting_token: str | None = None
        while True:
            args = ["pricing-plan-manager", "list-subscriptions", "--region", _AWS_REGION]
            if starting_token is not None:
                args.extend(["--starting-token", starting_token])
            payload = self._run_aws_json(access_key_id, secret_access_key, args)
            if not isinstance(payload, Mapping):
                raise CloudApiError(
                    "pricing-plan-manager list-subscriptions returned a malformed document"
                )
            items = payload.get("subscriptionSummaries", [])
            if not isinstance(items, list):
                raise CloudApiError(
                    "pricing-plan-manager list-subscriptions returned malformed summaries"
                )
            subscriptions.extend(item for item in items if isinstance(item, Mapping))
            token = payload.get("NextToken") or payload.get("nextToken")
            if not isinstance(token, str) or not token:
                return subscriptions
            starting_token = token

    def ensure_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        alias: str,
        origin_domain: str,
        acm_certificate_arn: str,
        origin_header_name: str,
        origin_header_secret: SecretStr,
    ) -> CloudFrontDistribution:
        """Create the distribution for this alias, then converge it onto every policy."""
        alias_host = validate_fqdn(alias, field_name="alias")
        origin_host = validate_fqdn(origin_domain, field_name="origin_domain")
        header_value = origin_header_secret.reveal()
        if not acm_certificate_arn or not origin_header_name or not header_value:
            raise ValidationError("acm certificate arn and origin header must not be empty")
        request = _DistributionRequest(
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            alias_host=alias_host,
            origin_host=origin_host,
            acm_certificate_arn=acm_certificate_arn,
            origin_header_name=origin_header_name,
            header_value=header_value,
        )
        for distribution in self.list_distributions(access_key_id, secret_access_key):
            if alias_host in distribution.aliases:
                return self._converge_distribution(distribution, request)
        web_acl_arn = self._ensure_waf_web_acl(access_key_id, secret_access_key, alias_host)
        config: dict[str, object] = {
            "CallerReference": f"easy-x-{alias_host}-{int(self._clock.now_utc().timestamp())}",
            "Comment": CF_MANAGED_COMMENT,
            "Enabled": True,
            "Aliases": {"Quantity": 1, "Items": [alias_host]},
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": _ORIGIN_ID,
                        "DomainName": origin_host,
                        "CustomOriginConfig": _custom_origin_config(),
                        "CustomHeaders": _custom_headers(origin_header_name, header_value),
                    }
                ],
            },
            "DefaultCacheBehavior": {"TargetOriginId": _ORIGIN_ID, **_managed_behavior()},
            "ViewerCertificate": _managed_viewer(acm_certificate_arn),
            "HttpVersion": _HTTP_VERSION,
            "IsIPV6Enabled": _IPV6_ENABLED,
            "PriceClass": _DEFAULT_PRICE_CLASS,
            "WebACLId": web_acl_arn,
        }
        try:
            created = self._run_aws_json(
                access_key_id,
                secret_access_key,
                [
                    "cloudfront",
                    "create-distribution",
                    "--distribution-config",
                    "file:///dev/stdin",
                ],
                input_data=json.dumps(config).encode("utf-8"),
                redact=(header_value,),
            )
        except CloudApiError:
            with suppress(CloudApiError):
                self._delete_managed_waf_web_acl(access_key_id, secret_access_key, web_acl_arn)
            raise
        payload = dict(_mapping_field(created, "Distribution", "cloudfront create-distribution"))
        payload["ETag"] = created.get("ETag") if isinstance(created, Mapping) else ""
        return self._converge_distribution(_distribution_document(payload), request)

    def _distribution_config(
        self, access_key_id: str, secret_access_key: SecretStr, distribution_id: str
    ) -> tuple[str, dict[str, object]]:
        """The current ETag and a mutable copy of the distribution config."""
        label = "cloudfront get-distribution-config"
        payload = self._run_aws_json(
            access_key_id,
            secret_access_key,
            ["cloudfront", "get-distribution-config", "--id", distribution_id],
        )
        return json_string_field(payload, "ETag", label), copy.deepcopy(
            dict(_mapping_field(payload, "DistributionConfig", label))
        )

    def _update_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        etag: str,
        config: Mapping[str, object],
        *,
        redact: Sequence[str],
    ) -> CloudFrontDistribution:
        """Write one distribution config back and decode the refreshed distribution."""
        updated = self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "cloudfront",
                "update-distribution",
                "--id",
                distribution_id,
                "--if-match",
                etag,
                "--distribution-config",
                "file:///dev/stdin",
            ],
            input_data=json.dumps(config).encode("utf-8"),
            redact=redact,
        )
        refreshed_etag = updated.get("ETag") if isinstance(updated, Mapping) else None
        return replace(
            _distribution_document(
                _mapping_field(updated, "Distribution", "cloudfront update-distribution")
            ),
            etag=refreshed_etag if isinstance(refreshed_etag, str) else "",
        )

    def _converge_distribution(
        self, distribution: CloudFrontDistribution, request: _DistributionRequest
    ) -> CloudFrontDistribution:
        """Rewrite every managed field of the owned distribution and re-issue the update."""
        label = f"cloudfront distribution {distribution.distribution_id}"
        if distribution.comment != CF_MANAGED_COMMENT:
            raise CloudApiError(f"{label} for {request.alias_host} is not managed by easy_x")
        if distribution.origin_domain != request.origin_host:
            raise CloudApiError(f"{label} serves {request.alias_host} from another origin")
        access_key_id = request.access_key_id
        secret_access_key = request.secret_access_key
        etag, config = self._distribution_config(
            access_key_id, secret_access_key, distribution.distribution_id
        )
        expected_headers = _custom_headers(request.origin_header_name, request.header_value)
        behavior = config.get("DefaultCacheBehavior")
        viewer = config.get("ViewerCertificate")
        origin = _target_origin(config)
        custom = origin.get("CustomOriginConfig")
        if (
            not isinstance(behavior, dict)
            or not isinstance(viewer, dict)
            or not isinstance(custom, dict)
        ):
            raise CloudApiError("cloudfront get-distribution-config returned malformed origins")
        managed = dict(_MANAGED_TOP)
        expected_behavior = _managed_behavior()
        expected_viewer = _managed_viewer(request.acm_certificate_arn)
        expected_origin = _custom_origin_config()
        existing_web_acl = config.get("WebACLId")
        has_web_acl = isinstance(existing_web_acl, str) and bool(existing_web_acl)
        drifted = (
            _differs(config, managed)
            or _differs(behavior, expected_behavior)
            or _differs(viewer, expected_viewer)
            or _differs(custom, expected_origin)
            or origin.get("CustomHeaders") != expected_headers
            or "CloudFrontDefaultCertificate" in viewer
            or not has_web_acl
        )
        if not drifted:
            return replace(
                distribution,
                etag=etag,
                web_acl_arn=existing_web_acl if isinstance(existing_web_acl, str) else "",
            )
        config.update(managed)
        if not has_web_acl:
            config["WebACLId"] = self._ensure_waf_web_acl(
                access_key_id, secret_access_key, request.alias_host
            )
        behavior.update(expected_behavior)
        viewer.update(expected_viewer)
        custom.update(expected_origin)
        origin["CustomHeaders"] = expected_headers
        viewer.pop("CloudFrontDefaultCertificate", None)
        updated = self._update_distribution(
            access_key_id,
            secret_access_key,
            distribution.distribution_id,
            etag,
            config,
            redact=(*_origin_header_values(config), request.header_value),
        )
        return updated

    def wait_distribution_deployed(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None:
        """Poll until CloudFront reports every edge configuration as Deployed."""
        if not distribution_id:
            raise ValidationError("cloudfront distribution id must not be empty")
        deadline = self._clock.monotonic() + timeout_seconds
        while True:
            payload = self._run_aws_json(
                access_key_id,
                secret_access_key,
                ["cloudfront", "get-distribution", "--id", distribution_id],
            )
            document = _mapping_field(payload, "Distribution", "cloudfront get-distribution")
            if document.get("Status") == "Deployed":
                return
            if self._clock.monotonic() >= deadline:
                raise CloudApiError(
                    f"cloudfront distribution {distribution_id} did not reach Deployed "
                    f"within {timeout_seconds:g} seconds"
                )
            self._clock.sleep(self._poll_interval)

    def ensure_free_plan_subscription(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        distribution_arn: str,
        web_acl_arn: str,
    ) -> None:
        """Idempotently attach the CloudFront Flat-Rate Free plan to this distribution."""
        if not distribution_arn or not web_acl_arn:
            raise ValidationError("distribution arn and web acl arn must not be empty")
        for subscription in self._list_flat_rate_subscriptions(access_key_id, secret_access_key):
            status = str(subscription.get("status", "")).strip().upper()
            if status not in _ACTIVE_FREE_SUBSCRIPTION_STATUSES:
                continue
            if (
                str(subscription.get("planFamily", "")).strip().lower()
                != _FLAT_RATE_PLAN_FAMILY.lower()
                or str(subscription.get("planTier", "")).strip().lower()
                != _FLAT_RATE_PLAN_TIER.lower()
            ):
                continue
            arns = subscription.get("resourceArns", [])
            if isinstance(arns, list) and distribution_arn in arns and web_acl_arn in arns:
                return
        self._run_aws_json(
            access_key_id,
            secret_access_key,
            [
                "pricing-plan-manager",
                "create-subscription",
                "--region",
                _AWS_REGION,
                "--plan-family",
                _FLAT_RATE_PLAN_FAMILY,
                "--plan-tier",
                _FLAT_RATE_PLAN_TIER,
                "--resource-arns",
                distribution_arn,
                web_acl_arn,
                "--approval-mode",
                _FLAT_RATE_APPROVAL_MODE,
            ],
        )

    def _delete_managed_waf_web_acl(
        self, access_key_id: str, secret_access_key: SecretStr, web_acl_arn: str
    ) -> bool:
        """Delete an unattached easy_x-managed CLOUDFRONT WAFv2 Web ACL."""
        if not web_acl_arn or ":global/webacl/" not in web_acl_arn:
            return False
        try:
            tags = self._waf_tags(access_key_id, secret_access_key, web_acl_arn)
        except CloudApiError as exc:
            if _is_not_found(exc, "WAFNonexistentItemException"):
                return False
            raise
        if tags.get(_EASY_X_TAG_KEY) != _EASY_X_TAG_VALUE:
            return False
        marker: str | None = None
        while True:
            args = ["cloudfront", "list-distributions-by-web-acl-id", "--web-acl-id", web_acl_arn]
            if marker is not None:
                args.extend(["--marker", marker])
            attached_payload = self._run_aws_json(access_key_id, secret_access_key, args)
            dist_list = _mapping_field(
                attached_payload,
                "DistributionList",
                "cloudfront list-distributions-by-web-acl-id",
            )
            attached_items = dist_list.get("Items", [])
            if not isinstance(attached_items, list):
                raise CloudApiError(
                    "cloudfront list-distributions-by-web-acl-id returned malformed items"
                )
            if attached_items:
                return False
            if dist_list.get("IsTruncated") is not True:
                break
            next_marker = dist_list.get("NextMarker")
            if not isinstance(next_marker, str) or not next_marker:
                raise CloudApiError("cloudfront pagination is missing NextMarker")
            marker = next_marker
        acl_name, _, acl_id = web_acl_arn.split(":global/webacl/", 1)[1].partition("/")
        if not acl_name or not acl_id:
            return False
        try:
            described = self._run_aws_json(
                access_key_id,
                secret_access_key,
                [
                    "wafv2",
                    "get-web-acl",
                    "--region",
                    _AWS_REGION,
                    "--scope",
                    _WAF_SCOPE,
                    "--name",
                    acl_name,
                    "--id",
                    acl_id,
                ],
            )
            lock_token = json_string_field(described, "LockToken", "wafv2 get-web-acl")
            self._run_aws_json(
                access_key_id,
                secret_access_key,
                [
                    "wafv2",
                    "delete-web-acl",
                    "--region",
                    _AWS_REGION,
                    "--scope",
                    _WAF_SCOPE,
                    "--name",
                    acl_name,
                    "--id",
                    acl_id,
                    "--lock-token",
                    lock_token,
                ],
            )
            return True
        except CloudApiError as exc:
            if _is_not_found(exc, "WAFNonexistentItemException"):
                return False
            raise

    def delete_orphan_web_acls(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        *,
        scope: Sequence[str] | None = None,
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Delete unattached easy_x-managed CLOUDFRONT WAFv2 Web ACLs within scope."""
        if isinstance(scope, str):
            raise ValidationError("scope must be a sequence of domains, not a string")
        sanitized_scope = tuple(
            _WAF_NAME_SANITIZE_RE.sub("-", domain).strip("-")
            for domain in (scope or ())
            if domain
        )
        removed: list[str] = []
        errors: list[str] = []
        for item in self._list_waf_web_acls(access_key_id, secret_access_key):
            name = item.get("Name")
            arn = item.get("ARN")
            if not isinstance(name, str) or not isinstance(arn, str):
                continue
            if scope is not None:
                suffix_match = _WAF_SUFFIX_RE.search(name)
                prefix = name[: suffix_match.start()] if suffix_match else name
                limit = 128 - len(suffix_match.group(0)) if suffix_match else 128
                in_scope = any(
                    prefix == f"easy-x-{suffix}"[:limit] for suffix in sanitized_scope
                )
                if not in_scope:
                    continue
            try:
                if self._delete_managed_waf_web_acl(access_key_id, secret_access_key, arn):
                    removed.append(arn)
            except CloudApiError as exc:
                errors.append(f"aws:wafv2:{arn} 清理失败：{exc}")
        return tuple(removed), tuple(errors)

    def delete_distribution(
        self,
        access_key_id: str,
        secret_access_key: SecretStr,
        distribution_id: str,
        *,
        timeout_seconds: float = 900.0,
    ) -> None:
        """Cancel the Flat-Rate plan, wait for it to detach, disable, delete, clean WAF."""
        if not distribution_id:
            raise ValidationError("cloudfront distribution id must not be empty")
        try:
            etag, config = self._distribution_config(
                access_key_id, secret_access_key, distribution_id
            )
        except CloudApiError as exc:
            if _is_not_found(exc, "NoSuchDistribution"):
                return
            raise
        raw_web_acl = config.get("WebACLId")
        web_acl_arn = raw_web_acl if isinstance(raw_web_acl, str) and raw_web_acl else ""
        # 绑定 Flat-Rate 套餐的分发既不能删除、也不能摘除 Web ACL：先取消订阅并等 AWS
        # 真正解绑（SYNC_IN_PROGRESS 通常 2-5 分钟），解绑前任何配置改动都会被拒绝。
        dist_suffix = f"/{distribution_id}"
        deadline = self._clock.monotonic() + timeout_seconds
        canceled: set[str] = set()
        while True:
            covering: list[Mapping[str, object]] = []
            for subscription in self._list_flat_rate_subscriptions(
                access_key_id, secret_access_key
            ):
                arns = subscription.get("resourceArns", [])
                status = str(subscription.get("status", "")).strip().upper()
                if status not in _PLAN_ATTACHED_SUBSCRIPTION_STATUSES:
                    continue
                if isinstance(arns, list) and any(
                    isinstance(item, str) and item.endswith(dist_suffix) for item in arns
                ):
                    covering.append(subscription)
            if not covering:
                break
            for subscription in covering:
                status = str(subscription.get("status", "")).strip().upper()
                change = subscription.get("scheduledChange")
                if isinstance(change, Mapping):
                    # 付费套餐的降档/取消要到当期账单结束才生效，本轮不可能删除成功。
                    raise CloudApiError(
                        f"cloudfront distribution {distribution_id} keeps its flat-rate plan "
                        f"until {change.get('effectiveDate', 'the billing cycle ends')}; "
                        "delete it after that date"
                    )
                sub_arn = json_string_field(
                    subscription, "arn", "pricing-plan-manager subscription"
                )
                if sub_arn in canceled or status not in _CANCELABLE_SUBSCRIPTION_STATUSES:
                    continue
                sub_etag = subscription.get("eTag")
                if not isinstance(sub_etag, str) or not sub_etag:
                    detail = self._run_aws_json(
                        access_key_id,
                        secret_access_key,
                        [
                            "pricing-plan-manager",
                            "get-subscription",
                            "--region",
                            _AWS_REGION,
                            "--arn",
                            sub_arn,
                        ],
                    )
                    sub_etag = (
                        detail.get("eTag")
                        if isinstance(detail, Mapping) and isinstance(detail.get("eTag"), str)
                        else None
                    )
                    if not sub_etag:
                        sub_doc = (
                            detail.get("subscription")
                            if isinstance(detail, Mapping)
                            and isinstance(detail.get("subscription"), Mapping)
                            else detail
                        )
                        sub_etag = json_string_field(
                            sub_doc, "eTag", "pricing-plan-manager get-subscription"
                        )
                self._run_aws_json(
                    access_key_id,
                    secret_access_key,
                    [
                        "pricing-plan-manager",
                        "cancel-subscription",
                        "--region",
                        _AWS_REGION,
                        "--arn",
                        sub_arn,
                        "--if-match",
                        sub_etag,
                    ],
                )
                canceled.add(sub_arn)
            if self._clock.monotonic() >= deadline:
                statuses = ", ".join(
                    str(item.get("status", "")).strip().upper() or "UNKNOWN"
                    for item in covering
                )
                raise CloudApiError(
                    f"cloudfront distribution {distribution_id} is still covered by a "
                    f"flat-rate plan ({statuses}) after {timeout_seconds:g} seconds; "
                    "cancel the plan and wait for AWS to detach it before deleting"
                )
            self._clock.sleep(self._poll_interval)
        try:
            if config.get("Enabled") is True:
                config["Enabled"] = False
                self._update_distribution(
                    access_key_id,
                    secret_access_key,
                    distribution_id,
                    etag,
                    config,
                    redact=_origin_header_values(config),
                )
            # Even an already-disabled distribution must be Deployed before it is deleted.
            deadline = self._clock.monotonic() + timeout_seconds
            while True:
                payload = self._run_aws_json(
                    access_key_id,
                    secret_access_key,
                    ["cloudfront", "get-distribution", "--id", distribution_id],
                )
                document = _mapping_field(
                    payload, "Distribution", "cloudfront get-distribution"
                )
                deployed = payload.get("ETag") if isinstance(payload, Mapping) else None
                if (
                    document.get("Status") == "Deployed"
                    and isinstance(deployed, str)
                    and deployed
                ):
                    etag = deployed
                    break
                if self._clock.monotonic() >= deadline:
                    raise CloudApiError(
                        f"cloudfront distribution {distribution_id} did not reach Deployed "
                        f"within {timeout_seconds:g} seconds"
                    )
                self._clock.sleep(self._poll_interval)
            self._run_aws_json(
                access_key_id,
                secret_access_key,
                [
                    "cloudfront",
                    "delete-distribution",
                    "--id",
                    distribution_id,
                    "--if-match",
                    etag,
                ],
            )
        except CloudApiError as exc:
            if not _is_not_found(exc, "NoSuchDistribution"):
                raise
        # 分发已删除成功后，WAF 清理失败不再把整次删除标为失败，避免连带跳过 ACM 清理。
        with suppress(CloudApiError):
            self._delete_managed_waf_web_acl(access_key_id, secret_access_key, web_acl_arn)
