"""Unified first-install and resume orchestration for every topology."""

import secrets
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from easy_x.adapters.cloudflare import validate_cf_token
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
    GCORE_ACME_NS_RECORDS,
    ORIGIN_KEY_HEADER,
    PORT_PUBLIC_HTTPS,
    STATE_SCHEMA_VERSION,
)
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    EasyXError,
    ExternalCommandError,
    StateError,
    ValidationError,
)
from easy_x.domain.models import (
    InstallIdentity,
    SecretStr,
    State,
    SubscriptionConfig,
    TcpAcceleration,
)
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.domain.validators import (
    validate_fqdn,
    validate_gcore_token,
    validate_globalping_token,
    validate_ipv4,
    validate_local_node_name,
    validate_sub_download_name,
    validate_subscription_domain_conflict,
    validate_token_value,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.renderers import (
    CamouflageArchetype,
    RealityKeypair,
    parse_xray_x25519_output,
    render_camouflage_site,
)
from easy_x.workflows._common import (
    converge_cloudfront_distribution,
    ensure_probe_log_ready,
    read_camouflage_manifest,
    require_ssl_strict,
)
from easy_x.workflows.container import (
    CADDY_UNIT,
    GCORE_IP_REFRESH_UNITS,
    ServiceContainer,
)
from easy_x.workflows.gcore_ips import refresh_gcore_cdn_ips
from easy_x.workflows.host_init import run_init
from easy_x.workflows.journal import InstallJournal
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.subscription_txn import (
    SubscriptionPublishResult,
    publish_subscription_transaction,
    republish_gcore_subscription,
)
from easy_x.workflows.traffic_guard import period_end_epoch
from easy_x.workflows.verification import verify_local_deployment, verify_public_deployment

TRAFFIC_GUARD_SERVICE = "easy_x-cdn-traffic-guard.service"
TRAFFIC_GUARD_TIMER = "easy_x-cdn-traffic-guard.timer"
REBOOT_SERVICE = "easy_x-reboot.service"
REBOOT_TIMER = "easy_x-reboot.timer"
CERT_RENEW_SERVICE = "easy_x-certbot-renew.service"
CERT_RENEW_TIMER = "easy_x-certbot-renew.timer"
_TRAFFIC_POLL_SECONDS = "15s"


@dataclass(frozen=True)
class InstallRequest:
    """Every value one install needs, with credentials kept in memory only."""

    protocol: ProtocolId
    vps_public_ipv4: str
    cf_zone: str
    cf_token: SecretStr
    sub_download_name: str
    owner_token: SecretStr
    subscription_config: SubscriptionConfig
    arch: str = "amd64"
    cf_node_domain: str | None = None
    cf_node_prefix: str | None = None
    direct_domain: str | None = None
    direct_node_name: str | None = None
    subscription_domain: str | None = None
    cf_origin_domain: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: SecretStr | None = None
    gcore_api_token: SecretStr | None = None
    globalping_token: SecretStr | None = None
    tcp_acceleration: TcpAcceleration | None = None
    ssh_port: int | None = None
    scheduled_reboot_enabled: bool = False
    scheduled_reboot_hour: int | None = None
    deploy_subscription: bool = True
    camouflage_archetype: CamouflageArchetype = "studio"
    camouflage_seed: int = 1
    verify_public: bool = False

    @classmethod
    def from_answers(
        cls,
        *,
        protocol: ProtocolId,
        answers: Mapping[str, str],
        cf_token: SecretStr,
        allowed_tokens: Mapping[str, SecretStr],
        cdn_edge_address: str | None,
        aws_access_key_id: str | None,
        aws_secret_access_key: SecretStr | None,
        gcore_api_token: SecretStr | None = None,
        globalping_token: SecretStr | None = None,
        arch: str,
        scheduled_reboot_hour: int | None,
        camouflage: CamouflageArchetype,
        camouflage_seed: int,
        verify_public: bool,
        deploy_subscription: bool = True,
        tcp_acceleration: TcpAcceleration | None = None,
        ssh_port: int | None = None,
    ) -> "InstallRequest":
        """Build one install request from the prompted answers and the CLI options."""
        # The single owner_token field is derived from the token table so a multi-user
        # table can never be silently collapsed back into one credential.
        owner_token = allowed_tokens[min(allowed_tokens)]
        return cls(
            protocol=protocol,
            vps_public_ipv4=answers["ipv4"],
            cf_zone=answers["cf_zone"],
            cf_node_domain=answers.get("cf_node_domain"),
            cf_node_prefix=answers.get("cf_node_prefix"),
            cf_token=cf_token,
            sub_download_name=answers["sub_download_name"],
            owner_token=owner_token,
            subscription_config=SubscriptionConfig(
                allowed_tokens=allowed_tokens, nodes=(), cdn_edge_address=cdn_edge_address
            ),
            arch=arch,
            direct_domain=answers.get("direct_domain"),
            direct_node_name=answers.get("direct_node_name"),
            subscription_domain=answers.get("subscription_domain"),
            cf_origin_domain=answers.get("cf_origin_domain"),
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
            gcore_api_token=gcore_api_token,
            globalping_token=globalping_token,
            tcp_acceleration=tcp_acceleration,
            ssh_port=ssh_port,
            scheduled_reboot_enabled=scheduled_reboot_hour is not None,
            scheduled_reboot_hour=scheduled_reboot_hour,
            deploy_subscription=deploy_subscription,
            camouflage_archetype=camouflage,
            camouflage_seed=camouflage_seed,
            verify_public=verify_public,
        )


@dataclass(frozen=True)
class InstallResult:
    """Persisted state plus the published products and the retained cloud inventory."""

    state: State
    subscription: SubscriptionPublishResult
    retained_cloud_inventory: tuple[str, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class _CloudResources:
    """Cloud identifiers and secrets created while provisioning."""

    cloudflare_zone_id: str
    warnings: tuple[str, ...] = ()
    origin_header_secret: SecretStr | None = None
    aws_acm_certificate_arn: str | None = None
    aws_cloudfront_distribution_id: str | None = None
    aws_cloudfront_domain: str | None = None
    transform_ruleset_id: str | None = None
    transform_rule_id: str | None = None
    gcore_origin_group_id: int | None = None
    gcore_cdn_resource_id: int | None = None
    gcore_cdn_cname: str | None = None
    gcore_edge_cert_id: int | None = None


def aws_credentials(request: InstallRequest) -> tuple[str, SecretStr]:
    """The explicit IAM identity this CloudFront topology must install with."""
    key_id = request.aws_access_key_id.strip() if request.aws_access_key_id else None
    secret = request.aws_secret_access_key
    if not key_id or secret is None:
        raise ValidationError(f"{request.protocol.value} 需要 AWS 凭据")
    return key_id, secret


def direct_lineage_domains(
    protocol: ProtocolId, direct_domain: str | None, cf_origin_domain: str | None
) -> tuple[str, ...]:
    """Domains the single Certbot lineage must cover."""
    if direct_domain is None or cf_origin_domain is None:
        raise ValidationError(f"{protocol.value} 需要直连域名与回源域名")
    ordered: list[str] = []
    for domain in (direct_domain, cf_origin_domain):
        if domain not in ordered:
            ordered.append(domain)
    return tuple(ordered)


def run_install(
    container: ServiceContainer,
    request: InstallRequest,
    *,
    confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    on_step: Callable[[str], None] | None = None,
    choose_grub_pc: Callable[[], str | None] | None = None,
    retry_zone_setting: Callable[[str], None] | None = None,
) -> InstallResult:
    """Install one topology, resuming an interrupted install or rolling local steps back.

    The steps below run in a fixed order and are deliberately written as one straight
    line pipeline: each one happens once per install, so a separate helper would only
    add a name to read without ever being reused. ``on_step`` gets one line after every
    finished step, so a long install reports progress instead of staying silent.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    spec = get_topology(request.protocol)
    paths = container.paths
    # --- request validation -------------------------------------------------------
    if isinstance(request.camouflage_seed, bool) or request.camouflage_seed < 1:
        raise ValidationError("camouflage_seed 必须是 >= 1 的整数")
    if request.scheduled_reboot_enabled:
        reboot_hour = request.scheduled_reboot_hour
        if (
            isinstance(reboot_hour, bool)
            or not isinstance(reboot_hour, int)
            or not 0 <= reboot_hour <= 23
        ):
            raise ValidationError("启用定时重启时必须给出 0..23 的小时")
    direct_domain = request.direct_domain
    direct_node_name = request.direct_node_name
    subscription_domain = request.subscription_domain
    cf_origin_domain = request.cf_origin_domain
    cf_node_domain: str | None = None
    cf_node_prefix: str | None = None
    validate_token_value(request.owner_token.reveal(), field_name="owner_token")
    validate_cf_token(request.cf_token)
    if spec.direct_reality:
        if direct_domain is None or direct_node_name is None:
            raise ValidationError(f"{request.protocol.value} 需要直连域名与直连节点名")
        direct_domain = validate_fqdn(direct_domain, field_name="direct_domain")
        direct_node_name = validate_local_node_name(
            direct_node_name, field_name="direct_node_name"
        )
    if spec.cdn_provider != "none":
        if request.cf_node_domain is None or request.cf_node_prefix is None:
            raise ValidationError(f"{request.protocol.value} 需要 CDN 节点域名与 CDN 节点名")
        cf_node_domain = validate_fqdn(request.cf_node_domain, field_name="cf_node_domain")
        cf_node_prefix = validate_local_node_name(
            request.cf_node_prefix, field_name="cf_node_prefix"
        )
        if direct_domain == cf_node_domain:
            raise ValidationError("直连域名与 CDN 节点域名不能相同")
        if direct_node_name == cf_node_prefix:
            raise ValidationError("直连节点名与 CDN 节点名不能相同")
    elif request.cf_node_domain is not None or request.cf_node_prefix is not None:
        raise ValidationError(f"{request.protocol.value} 不使用 CDN 节点域名与 CDN 节点名")
    if spec.cdn_provider == "cloudfront":
        if subscription_domain is None or cf_origin_domain is None:
            raise ValidationError(f"{request.protocol.value} 需要订阅域名与回源域名")
        subscription_domain = validate_fqdn(subscription_domain, field_name="subscription_domain")
        cf_origin_domain = validate_fqdn(cf_origin_domain, field_name="cf_origin_domain")
        validate_subscription_domain_conflict(
            subscription_domain=subscription_domain,
            cf_origin_domain=cf_origin_domain,
            direct_domain=direct_domain,
        )
        aws_credentials(request)
    elif spec.cdn_provider == "none":
        if not request.deploy_subscription:
            if subscription_domain is not None:
                raise ValidationError(f"{request.protocol.value} 未部署订阅时不使用订阅域名")
        else:
            if subscription_domain is None:
                raise ValidationError(f"{request.protocol.value} 需要订阅域名")
            subscription_domain = validate_fqdn(
                subscription_domain, field_name="subscription_domain"
            )
            validate_subscription_domain_conflict(
                subscription_domain=subscription_domain,
                cf_origin_domain=None,
                direct_domain=direct_domain,
            )
    if spec.cdn_provider == "gcore":
        if subscription_domain is None or cf_origin_domain is None:
            raise ValidationError(f"{request.protocol.value} 需要订阅域名与回源域名")
        subscription_domain = validate_fqdn(subscription_domain, field_name="subscription_domain")
        cf_origin_domain = validate_fqdn(cf_origin_domain, field_name="cf_origin_domain")
        validate_subscription_domain_conflict(
            subscription_domain=subscription_domain,
            cf_origin_domain=cf_origin_domain,
            direct_domain=direct_domain,
        )
        if cf_node_domain != subscription_domain:
            raise ValidationError(
                f"{request.protocol.value} 的订阅域名必须等于 CDN 节点域名"
            )
        if request.gcore_api_token is None or request.globalping_token is None:
            raise ValidationError(f"{request.protocol.value} 需要 Gcore 与 Globalping Token")
        validate_gcore_token(request.gcore_api_token)
        validate_globalping_token(request.globalping_token)
    request = replace(
        request,
        vps_public_ipv4=validate_ipv4(request.vps_public_ipv4),
        cf_zone=validate_fqdn(request.cf_zone, field_name="cf_zone"),
        cf_node_domain=cf_node_domain,
        cf_node_prefix=cf_node_prefix,
        sub_download_name=validate_sub_download_name(request.sub_download_name),
        direct_domain=direct_domain,
        direct_node_name=direct_node_name,
        subscription_domain=subscription_domain,
        cf_origin_domain=cf_origin_domain,
    )
    for label, managed_domain in (
        ("节点域名", cf_node_domain),
        ("直连域名", direct_domain),
        ("订阅域名", subscription_domain),
        ("回源域名", cf_origin_domain),
    ):
        if managed_domain is not None and managed_domain == request.cf_zone:
            # 卸载按后缀作用域清理记录：顶点域名会把整个 Zone 都算进作用域。
            raise ValidationError(
                f"{label}不能是 Zone 顶点 {request.cf_zone}；请改用该 Zone 的一级子域名"
            )
    with container.lock.acquire(paths.runtime_write_lock):
        store = StateStore(container.fs, paths)
        if store.state_exists():
            raise StateError("已存在 state.json，拒绝覆盖已安装节点")
        notify("开始：服务器初始化")
        init_result = run_init(
            container,
            tcp_acceleration=request.tcp_acceleration,
            ssh_port=request.ssh_port,
            arch=request.arch,
            choose_grub_pc=choose_grub_pc,
            on_step=on_step,
        )
        mode = init_result.marker.tcp_acceleration
        notify("已完成：服务器初始化")
        journal = InstallJournal(store, container)
        progress = journal.start_or_resume(request.protocol)
        # --- install identity (resume compatible, otherwise fresh) -----------------
        identity = store.load_identity()
        if identity is None:
            identity = InstallIdentity(
                protocol=request.protocol,
                cf_zone=validate_fqdn(request.cf_zone, field_name="cf_zone"),
                cf_node_domain=request.cf_node_domain,
                vless_uuid=str(uuid.uuid4()),
                vless_path="/" + secrets.token_hex(8),
                direct_domain=None if not spec.direct_reality else request.direct_domain,
                reality_public_key=None,
                reality_short_id=secrets.token_hex(4) if spec.direct_reality else None,
                subscription_domain=request.subscription_domain,
                cf_origin_domain=request.cf_origin_domain,
            )
            store.save_identity(identity)
        else:
            if identity.protocol != request.protocol:
                raise StateError(
                    f"安装身份属于 {identity.protocol.value}，"
                    f"不能续装 {request.protocol.value}"
                )
            compared: list[tuple[str, str | None, str | None]] = [
                ("cf_zone", identity.cf_zone, request.cf_zone)
            ]
            if spec.cdn_provider == "cloudflare":
                compared.append(("cf_node_domain", identity.cf_node_domain, request.cf_node_domain))
            if spec.cdn_provider in {"cloudfront", "gcore", "none"}:
                compared.append(
                    (
                        "subscription_domain",
                        identity.subscription_domain,
                        request.subscription_domain,
                    )
                )
            if spec.direct_reality:
                compared.append(("direct_domain", identity.direct_domain, request.direct_domain))
            if spec.cdn_provider in {"cloudfront", "gcore"}:
                compared.append(
                    ("cf_origin_domain", identity.cf_origin_domain, request.cf_origin_domain)
                )
            # 模式 1 的 identity 从一开始就带全字段：saved 为空只可能是上次选了不部署订阅，
            # 这时续装改选部署会让订阅域名绕过比对（建出的 DNS 记录无人认领），按不一致处理。
            strict = spec.cdn_provider == "none"
            mismatched = [
                name
                for name, saved, current in compared
                if saved != current and (strict or saved is not None)
            ]
            if mismatched:
                raise StateError(
                    f"安装身份与本次域名不一致（{', '.join(mismatched)}）；"
                    "请先执行 sudo easy_x cleanup-partial 回滚本机残留"
                )
            if (
                identity.subscription_domain is None or identity.cf_origin_domain is None
            ) and spec.cdn_provider in {"cloudfront", "gcore"}:
                identity = replace(
                    identity,
                    subscription_domain=request.subscription_domain,
                    cf_origin_domain=request.cf_origin_domain,
                )
                store.save_identity(identity)
        packages = [
            "ca-certificates",
            "certbot",
            "python3-certbot-dns-cloudflare",
        ]
        if spec.cdn_provider == "cloudfront":
            packages.append("awscli")
        local_warnings: list[str] = []
        try:
            notify("开始：系统依赖安装")
            local_warnings.extend(
                container.host_init.install_apt_packages(
                    tuple(packages), choose_grub_pc=choose_grub_pc, on_step=on_step
                )
            )
            notify("已完成：系统依赖安装")
            # --- cloud provisioning ------------------------------------------------
            progress = journal.record_stage(progress, "cloud")
            token = request.cf_token
            zone_id = container.cloudflare.verify_token_and_zone(token, request.cf_zone)
            if spec.cdn_provider == "cloudflare":
                require_ssl_strict(container, token, zone_id, retry_zone_setting)
            notify("已完成：Cloudflare 区域校验")
            origin_secret = (
                SecretStr(secrets.token_urlsafe(32))
                if spec.edge_guard == "origin_secret"
                else None
            )
            cloud = _CloudResources(
                cloudflare_zone_id=zone_id, origin_header_secret=origin_secret
            )
            if spec.cdn_provider == "cloudfront":
                key_id, aws_secret = aws_credentials(request)
                if (
                    request.cf_origin_domain is None
                    or request.subscription_domain is None
                    or origin_secret is None
                ):
                    raise ValidationError(f"{request.protocol.value} 需要订阅域名与回源域名")
                cert_arn, validation = container.cloudfront.ensure_acm_certificate(
                    key_id, aws_secret, request.subscription_domain
                )
                progress = journal.record_cloud_resource(progress, f"aws:acm:{cert_arn}")
                notify("已完成：ACM 证书申请")
                for name, value in validation:
                    container.cloudflare.upsert_dns_record(
                        token, zone_id, record_type="CNAME", name=name, content=value,
                        proxied=False, confirm_takeover=confirm_takeover,
                    )
                    progress = journal.record_cloud_resource(progress, f"cloudflare:dns:{name}")
                notify("已完成：ACM 验证 DNS 记录写入")
                container.cloudfront.wait_acm_issued(key_id, aws_secret, cert_arn)
                notify("已完成：ACM 证书签发")
                distribution = converge_cloudfront_distribution(
                    container,
                    token,
                    zone_id,
                    aws_access_key_id=key_id,
                    aws_secret_access_key=aws_secret,
                    origin_domain=request.cf_origin_domain,
                    subscription_domain=request.subscription_domain,
                    certificate_arn=cert_arn,
                    origin_secret=origin_secret,
                    origin_ipv4=request.vps_public_ipv4,
                    origin_header_name=ORIGIN_KEY_HEADER,
                    confirm_takeover=confirm_takeover,
                )
                for resource in (
                    f"cloudflare:dns:{request.cf_origin_domain}",
                    f"aws:cloudfront:{distribution.distribution_id}",
                    f"cloudflare:dns:{request.subscription_domain}",
                ):
                    progress = journal.record_cloud_resource(progress, resource)
                cloud = replace(
                    cloud,
                    aws_acm_certificate_arn=cert_arn,
                    aws_cloudfront_distribution_id=distribution.distribution_id,
                    aws_cloudfront_domain=distribution.domain_name,
                )
                notify("已完成：CloudFront 分配与回源/订阅 DNS 记录")
            elif spec.cdn_provider == "cloudflare":
                assert cf_node_domain is not None  # 入口已校验 CDN 拓扑必需
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=cf_node_domain,
                    content=request.vps_public_ipv4,
                    proxied=True,
                    confirm_takeover=confirm_takeover,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{cf_node_domain}"
                )
                notify("已完成：CDN 节点 DNS 记录")
            if spec.cdn_provider == "gcore":
                gcore_token = request.gcore_api_token
                if (
                    gcore_token is None
                    or request.cf_origin_domain is None
                    or request.subscription_domain is None
                    or origin_secret is None
                ):
                    raise ValidationError(
                        f"{request.protocol.value} 需要订阅域名、回源域名与 Gcore Token"
                    )
                account_cname = container.gcore.verify_token_and_get_account_cname(
                    gcore_token
                )
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=request.cf_origin_domain,
                    content=request.vps_public_ipv4,
                    proxied=False,
                    confirm_takeover=confirm_takeover,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.cf_origin_domain}"
                )
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="CNAME",
                    name=request.subscription_domain,
                    content=account_cname,
                    proxied=False,
                    confirm_takeover=confirm_takeover,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.subscription_domain}"
                )
                delegation_name = f"_acme-challenge.{request.subscription_domain}"
                try:
                    nameservers = container.gcore.fetch_dns_nameservers(gcore_token)
                except CloudApiError as exc:
                    nameservers = ()
                    local_warnings.append(
                        f"读取 Gcore DNS nameserver 失败（{exc}），回退到默认 NS"
                    )
                container.cloudflare.ensure_ns_delegation(
                    token,
                    zone_id,
                    name=delegation_name,
                    nameservers=nameservers or GCORE_ACME_NS_RECORDS,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{delegation_name}"
                )
                notify("已完成：Gcore 回源/订阅 DNS 记录")
                origin_group = container.gcore.ensure_origin_group(
                    gcore_token,
                    name=f"easy_x-{request.subscription_domain}",
                    origin_domain=request.cf_origin_domain,
                )
                progress = journal.record_cloud_resource(
                    progress, f"gcore:origin_group:{origin_group.group_id}"
                )
                cdn_resource = container.gcore.ensure_cdn_resource(
                    gcore_token,
                    user_cname=request.subscription_domain,
                    origin_group_id=origin_group.group_id,
                    origin_domain=request.cf_origin_domain,
                    origin_header_name=ORIGIN_KEY_HEADER,
                    origin_header_secret=origin_secret,
                )
                progress = journal.record_cloud_resource(
                    progress, f"gcore:cdn_resource:{cdn_resource.resource_id}"
                )
                notify("已完成：Gcore Origin Group 与 CDN Resource")
                if cdn_resource.ssl_data is None:
                    edge_cert = container.gcore.issue_edge_le_certificate(
                        gcore_token,
                        cdn_resource.resource_id,
                        user_cname=request.subscription_domain,
                    )
                else:
                    edge_cert = container.gcore.get_edge_cert_status(
                        gcore_token,
                        cdn_resource.resource_id,
                        cert_id=cdn_resource.ssl_data,
                    )
                cert_id = edge_cert.cert_id
                if cert_id is None:
                    raise CloudApiError("Gcore 边缘证书状态未返回有效 cert_id")
                if edge_cert.status == "CANCELLED":
                    raise CloudApiError(
                        "Gcore 边缘证书处于 CANCELLED/FORBIDDEN 终态，已停止 force-retry；"
                        "请先在 Gcore 控制台核对 Managed DNS 与 _acme-challenge NS 委派，"
                        "清理残留后重跑安装"
                    )
                if edge_cert.status == "FAILED":
                    edge_cert = container.gcore.retry_edge_le_certificate(
                        gcore_token,
                        cdn_resource.resource_id,
                        cert_id=cert_id,
                        user_cname=request.subscription_domain,
                    )
                    cert_id = edge_cert.cert_id
                if cert_id is None:
                    raise CloudApiError("Gcore 边缘证书申请未返回有效 cert_id")
                progress = journal.record_cloud_resource(
                    progress, f"gcore:edge_cert:{cert_id}"
                )
                cloud = replace(
                    cloud,
                    gcore_origin_group_id=origin_group.group_id,
                    gcore_cdn_resource_id=cdn_resource.resource_id,
                    gcore_cdn_cname=account_cname,
                    gcore_edge_cert_id=edge_cert.cert_id,
                )
                notify("已完成：Gcore Let's Encrypt 边缘证书申请")
            if spec.cdn_provider == "none" and request.deploy_subscription:
                assert request.subscription_domain is not None  # 入口已校验
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=request.subscription_domain,
                    content=request.vps_public_ipv4,
                    proxied=False,
                    confirm_takeover=confirm_takeover,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.subscription_domain}"
                )
                notify("已完成：订阅域名 DNS 记录")
            if (
                spec.direct_reality
                and request.direct_domain is not None
                and request.direct_domain != request.cf_origin_domain
            ):
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=request.direct_domain,
                    content=request.vps_public_ipv4,
                    proxied=False,
                    confirm_takeover=confirm_takeover,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.direct_domain}"
                )
                notify("已完成：直连域名 DNS 记录")
            progress = journal.record_local_step(progress, "certbot_lineages")
            if spec.cert_topology == "single_le":
                container.certbot.issue_or_renew_dns_cf(
                    CERTBOT_LINEAGE_DIRECT,
                    direct_lineage_domains(
                        request.protocol, request.direct_domain, request.cf_origin_domain
                    ),
                    cf_token=token,
                )
            else:
                container.certbot.issue_or_renew_dns_cf(
                    CERTBOT_LINEAGE_DIRECT, (request.direct_domain or "",), cf_token=token
                )
                cdn_lineage_domain = (
                    request.cf_node_domain
                    if spec.cdn_provider == "cloudflare"
                    else request.subscription_domain
                )
                if cdn_lineage_domain is None and request.deploy_subscription:
                    raise ConfigError(f"{request.protocol.value} 缺少第二张证书的域名")
                if cdn_lineage_domain is not None:
                    container.certbot.issue_or_renew_dns_cf(
                        CERTBOT_LINEAGE_CDN, (cdn_lineage_domain,), cf_token=token
                    )
            notify("已完成：TLS 证书签发")
            if spec.cf_rule_kind == "transform_rule_header":
                if cloud.origin_header_secret is None:
                    raise ConfigError(f"{request.protocol.value} 缺少源站头密钥")
                assert cf_node_domain is not None  # 入口已校验 CDN 拓扑必需
                ruleset_id, rule_id = container.cloudflare.ensure_transform_rule_header(
                    token, zone_id, cf_node_domain, cloud.origin_header_secret
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:ruleset:{ruleset_id}"
                )
                cloud = replace(
                    cloud, transform_ruleset_id=ruleset_id, transform_rule_id=rule_id
                )
                notify("已完成：Cloudflare Transform Rule 下发")
            # --- application runtime ----------------------------------------------
            progress = journal.record_stage(progress, "local")
            progress = journal.record_local_step(progress, "core_services")
            container.core_installer.install_caddy(arch=request.arch)
            notify("已完成：Caddy 安装")
            container.core_installer.install_xray(arch=request.arch)
            notify("已完成：Xray 安装")
            # --- state document ---------------------------------------------------
            private_key: SecretStr | None = None
            if spec.direct_reality:
                key_result = container.runner.run([str(paths.xray_bin), "x25519"])
                if key_result.returncode != 0:
                    raise ExternalCommandError(
                        f"{paths.xray_bin} 生成 Reality 密钥失败，退出码 {key_result.returncode}"
                    )
                keypair: RealityKeypair = parse_xray_x25519_output(key_result.stdout)
                private_key = keypair.private_key
                identity = replace(
                    identity,
                    reality_public_key=keypair.public_key,
                    reality_short_id=identity.reality_short_id or secrets.token_hex(4),
                )
                store.save_identity(identity)
            payload: dict[str, object] = {
                "schema_version": STATE_SCHEMA_VERSION,
                "protocol": request.protocol.value,
                "tcp_acceleration": mode,
                "vps_public_ipv4": validate_ipv4(request.vps_public_ipv4),
                "cf_zone": validate_fqdn(request.cf_zone, field_name="cf_zone"),
                "cloudflare_zone_id": cloud.cloudflare_zone_id,
                "sub_download_name": validate_sub_download_name(request.sub_download_name),
                "owner_token": request.owner_token.reveal(),
                "subscription_config": request.subscription_config.to_json_dict(),
                "deploy_subscription": request.deploy_subscription,
                "mihomo_template_snapshot": store.load_template_text(
                    container.templates_dir, "mihomo.yaml"
                ),
                "scheduled_reboot_enabled": request.scheduled_reboot_enabled,
                "vless_uuid": identity.vless_uuid,
                "vless_path": identity.vless_path,
            }
            if spec.cdn_provider != "none":
                if request.cf_node_domain is None or request.cf_node_prefix is None:
                    raise ConfigError(f"{request.protocol.value} 缺少 CDN 节点字段")
                payload.update(
                    {
                        "cf_node_domain": validate_fqdn(
                            request.cf_node_domain, field_name="cf_node_domain"
                        ),
                        "cf_node_prefix": validate_local_node_name(
                            request.cf_node_prefix, field_name="cf_node_prefix"
                        ),
                    }
                )
            if (
                spec.cdn_provider in {"cloudfront", "gcore", "none"}
                and request.subscription_domain is not None
            ):
                payload["subscription_domain"] = validate_fqdn(
                    request.subscription_domain, field_name="subscription_domain"
                )
            if request.scheduled_reboot_enabled:
                payload["scheduled_reboot_hour"] = request.scheduled_reboot_hour
            if spec.direct_reality:
                if (
                    private_key is None
                    or request.direct_domain is None
                    or request.direct_node_name is None
                ):
                    raise ConfigError(f"{request.protocol.value} 缺少 Reality 必要字段")
                payload.update(
                    {
                        "direct_domain": validate_fqdn(
                            request.direct_domain, field_name="direct_domain"
                        ),
                        "direct_node_name": validate_local_node_name(
                            request.direct_node_name, field_name="direct_node_name"
                        ),
                        "reality_private_key": private_key.reveal(),
                        "reality_public_key": identity.reality_public_key,
                        "reality_short_id": identity.reality_short_id,
                    }
                )
            if spec.cdn_provider == "cloudfront":
                if request.cf_origin_domain is None:
                    raise ConfigError(f"{request.protocol.value} 缺少 CloudFront 回源域名")
                payload.update(
                    {
                        "cf_origin_domain": validate_fqdn(
                            request.cf_origin_domain, field_name="cf_origin_domain"
                        ),
                        "aws_cloudfront_distribution_id": cloud.aws_cloudfront_distribution_id,
                        "aws_cloudfront_domain": cloud.aws_cloudfront_domain,
                        "aws_acm_certificate_arn": cloud.aws_acm_certificate_arn,
                        "cdn_traffic_protection_gb": DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
                    }
                )
            if spec.cdn_provider == "gcore":
                if request.cf_origin_domain is None:
                    raise ConfigError(f"{request.protocol.value} 缺少 Gcore 回源域名")
                if cloud.gcore_cdn_cname is None:
                    raise ConfigError(f"{request.protocol.value} 缺少 Gcore 账号 CNAME")
                payload.update(
                    {
                        "cf_origin_domain": validate_fqdn(
                            request.cf_origin_domain, field_name="cf_origin_domain"
                        ),
                        "gcore_origin_group_id": cloud.gcore_origin_group_id,
                        "gcore_cdn_resource_id": cloud.gcore_cdn_resource_id,
                        "gcore_cdn_cname": validate_fqdn(
                            cloud.gcore_cdn_cname, field_name="gcore_cdn_cname"
                        ),
                        "gcore_edge_cert_id": cloud.gcore_edge_cert_id,
                    }
                )
            if spec.edge_guard == "origin_secret":
                if cloud.origin_header_secret is None:
                    raise ConfigError(f"{request.protocol.value} 缺少源站头密钥")
                payload["origin_header_secret"] = cloud.origin_header_secret.reveal()
            if spec.cf_rule_kind == "transform_rule_header":
                payload["cloudflare_transform_ruleset_id"] = cloud.transform_ruleset_id
                payload["cloudflare_transform_rule_id"] = cloud.transform_rule_id
            state = State.from_json_dict(payload)
            # --- camouflage site ---------------------------------------------------
            deploy_camouflage = False
            if spec.direct_reality:
                if container.fs.exists(paths.camouflage_manifest):
                    entries = read_camouflage_manifest(container.fs, paths.camouflage_manifest)
                    deploy_camouflage = not entries or any(
                        not container.fs.exists(paths.camouflage_dir / relative)
                        for relative, _ in entries
                    )
                else:
                    deploy_camouflage = not container.fs.exists(paths.camouflage_dir / "index.html")
            if deploy_camouflage:
                progress = journal.record_local_step(progress, "camouflage")
                template = store.load_template_text(
                    container.templates_dir,
                    f"camouflage-{request.camouflage_archetype}.html",
                )
                bundle = render_camouflage_site(
                    domain=state.direct_domain or "",
                    archetype=request.camouflage_archetype,
                    html_template=template,
                    seed=request.camouflage_seed,
                    year=container.clock.now_utc().year,
                )
                container.fs.write_atomic(
                    paths.camouflage_manifest, bundle.managed_manifest_json, mode=0o600
                )
                for relative, content in bundle.files.items():
                    container.fs.write_atomic(
                        paths.camouflage_dir / relative, content, mode=0o644
                    )
                notify("已完成：伪装站点部署")
            # --- runtime units, subscription products and host access --------------
            container.write_proxy_config(state)
            container.systemd.install_units(
                (
                    (
                        container.proxy_unit(state),
                        container.systemd.render_service_unit(
                            description=f"easy_x {spec.proxy_core}",
                            exec_start=f"{paths.xray_bin} run -c {paths.xray_config}",
                        ),
                    ),
                    (
                        CADDY_UNIT,
                        container.systemd.render_service_unit(
                            description="easy_x caddy",
                            exec_start=(
                                f"{paths.caddy_bin} run --config {paths.caddy_config} "
                                "--adapter caddyfile"
                            ),
                            runtime_directory="easy_x-caddy",
                        ),
                    ),
                )
            )
            container.systemd.enable_and_start(container.proxy_unit(state))
            notify("已完成：代理服务启动")
            if spec.traffic_guard and state.deploy_subscription and not container.fs.exists(
                container.userinfo_file()
            ):
                limit_bytes = DEFAULT_CDN_TRAFFIC_PROTECTION_GB * (1024**3)
                period = container.clock.now_utc().strftime("%Y-%m")
                container.fs.write_atomic(
                    container.userinfo_file(),
                    (
                        f"upload=0; download=0; total={limit_bytes}; "
                        f"expire={period_end_epoch(period)}"
                    ).encode(),
                    mode=0o600,
                )
            subscription = publish_subscription_transaction(
                container, state, verify=False, reload_caddyfile=False
            )
            notify(
                "已完成：订阅产物发布"
                if state.deploy_subscription
                else "已完成：本地配置发布（未部署订阅）"
            )
            container.systemd.enable_and_start(CADDY_UNIT)
            notify("已完成：Caddy 服务启动")
            progress = journal.record_local_step(progress, "maintenance_timers")
            maintenance = [
                (
                    CERT_RENEW_SERVICE,
                    container.systemd.render_service_unit(
                        description="easy_x certbot certificate renewal",
                        exec_start=f"{paths.command_path} renew-cert",
                        unit_type="oneshot",
                        restart="no",
                    ),
                ),
                (
                    CERT_RENEW_TIMER,
                    container.systemd.render_timer_unit(
                        description="easy_x certbot certificate renewal timer",
                        unit=CERT_RENEW_SERVICE,
                        on_calendar="weekly",
                    ),
                ),
            ]
            timer_names = [CERT_RENEW_TIMER]
            if spec.traffic_guard:
                maintenance += [
                    (
                        TRAFFIC_GUARD_SERVICE,
                        container.systemd.render_service_unit(
                            description="easy_x CDN traffic guard",
                            exec_start=f"{paths.command_path} cdn-traffic-sync",
                            unit_type="oneshot",
                            restart="no",
                        ),
                    ),
                    (
                        TRAFFIC_GUARD_TIMER,
                        container.systemd.render_timer_unit(
                            description="easy_x CDN traffic guard timer",
                            unit=TRAFFIC_GUARD_SERVICE,
                            on_unit_active_sec=_TRAFFIC_POLL_SECONDS,
                            on_boot_sec=_TRAFFIC_POLL_SECONDS,
                            accuracy_sec="1s",
                        ),
                    ),
                ]
                timer_names.append(TRAFFIC_GUARD_TIMER)
            if request.scheduled_reboot_enabled:
                if request.scheduled_reboot_hour is None:
                    raise ValidationError("启用定时重启时必须给出 0..23 的小时")
                maintenance += [
                    (
                        REBOOT_SERVICE,
                        container.systemd.render_service_unit(
                            description="easy_x scheduled reboot",
                            exec_start="systemctl reboot",
                            unit_type="oneshot",
                            restart="no",
                        ),
                    ),
                    (
                        REBOOT_TIMER,
                        container.systemd.render_timer_unit(
                            description="easy_x scheduled reboot timer",
                            unit=REBOOT_SERVICE,
                            on_calendar=f"*-*-* {request.scheduled_reboot_hour:02d}:00:00",
                        ),
                    ),
                ]
                timer_names.append(REBOOT_TIMER)
            if spec.cdn_provider == "gcore":
                ip_timer, ip_service = GCORE_IP_REFRESH_UNITS
                maintenance += [
                    (
                        ip_service,
                        container.systemd.render_service_unit(
                            description="easy_x Gcore preferred IP refresh",
                            exec_start=f"{paths.command_path} gcore-refresh-ips",
                            unit_type="oneshot",
                            restart="no",
                        ),
                    ),
                    (
                        ip_timer,
                        container.systemd.render_timer_unit(
                            description="easy_x Gcore preferred IP refresh timer",
                            unit=ip_service,
                            on_unit_active_sec="2h",
                            on_boot_sec="5m",
                            randomized_delay_sec="10m",
                        ),
                    ),
                ]
                timer_names.append(ip_timer)
            container.systemd.install_units(maintenance)
            for timer in timer_names:
                container.systemd.enable_and_start(timer)
            notify("已完成：维护定时器启用")
            if spec.traffic_guard:
                progress = journal.record_local_step(progress, "mangle")
                container.mangle.ensure_rules()
                notify("已完成：CDN 流量保护规则启用")
            progress = journal.record_local_step(progress, "ufw_rules")
            container.firewall.allow_tcp_port(PORT_PUBLIC_HTTPS)
            notify("已完成：防火墙 443 放行")
            if spec.probe_log:
                # After ufw on purpose: enabling the firewall rebuilds INPUT and would
                # drop a LOG rule inserted before it.
                progress = journal.record_local_step(progress, "probe_log")
                ensure_probe_log_ready(container)
                notify("已完成：GFW 探针日志规则启用")
            if spec.cdn_provider == "gcore":
                progress = journal.record_local_step(progress, "gcore_local_state")
            verify_local_deployment(container, state)
            notify("已完成：本地部署校验")
            edge_ready = True
            if spec.cdn_provider == "gcore":
                gcore_token = request.gcore_api_token
                if (
                    gcore_token is None
                    or state.gcore_cdn_resource_id is None
                    or state.gcore_edge_cert_id is None
                    or state.subscription_domain is None
                ):
                    raise ConfigError(f"{request.protocol.value} 缺少 Gcore 边缘字段")
                wait_started = container.clock.monotonic()
                edge_wait = container.gcore.wait_edge_ready(
                    gcore_token,
                    state.gcore_cdn_resource_id,
                    user_cname=state.subscription_domain,
                    cert_id=state.gcore_edge_cert_id,
                    on_progress=lambda attempt, total, _elapsed, status: notify(
                        f"等待 Gcore 边缘就绪：第 {attempt}/{total} 次，已等待 "
                        f"{container.clock.monotonic() - wait_started:.0f}s（resource={status}）"
                    ),
                )
                if edge_wait.cert_id != state.gcore_edge_cert_id:
                    progress = journal.record_cloud_resource(
                        progress, f"gcore:edge_cert:{edge_wait.cert_id}"
                    )
                    state = replace(state, gcore_edge_cert_id=edge_wait.cert_id)
                edge_ready = edge_wait.ready
                terminal_failure = edge_wait.cert_status in {"FAILED", "CANCELLED"}
                if not edge_wait.ready and terminal_failure:
                    # 证书已是终态失败：这不是“慢传播”，不能当超时静默落盘。
                    raise CloudApiError(
                        "Gcore 边缘证书签发失败（status="
                        f"{edge_wait.cert_status}，cert_id={edge_wait.cert_id}）；"
                        "请先在 Gcore 控制台核对 Managed DNS 与 _acme-challenge NS "
                        "委派，清理云端残留后重跑安装"
                    )
                if not edge_wait.ready and edge_wait.warning is not None:
                    local_warnings.append(edge_wait.warning)
                notify("已完成：Gcore 边缘就绪等待")
            if request.verify_public and edge_ready:
                verify_public_deployment(
                    container,
                    state,
                    cf_token=request.cf_token,
                    gcore_api_token=request.gcore_api_token,
                )
                notify("已完成：公网部署校验")
            store.save_cf_token(request.cf_token)
            if request.globalping_token is not None:
                store.save_globalping_token(request.globalping_token)
            store.save_state(state)
            notify("已完成：安装状态保存")
        except BaseException as exc:
            latest = store.load_progress()
            report = journal.rollback_local(latest if latest is not None else progress)
            details = [
                *(f"步骤 {step} 未清理：{msg}" for step, msg in report.non_critical_errors),
                *(f"已保留云端资源：{item}" for item in report.retained_cloud_inventory),
            ]
            if report.retained_cloud_inventory:
                details.append(
                    "如需清理云端残留，请执行 sudo easy_x purge-cloud"
                    "（模式 4 需带 EASY_X_GCORE_API_TOKEN）"
                )
            if not details:
                raise
            suffix = "；".join(details)
            if isinstance(exc, EasyXError):
                raise type(exc)(f"{exc}；{suffix}") from exc
            if isinstance(exc, KeyboardInterrupt):
                # Ctrl-C 也要能看到云端残留，退出码仍由 CLI 保 130。
                raise KeyboardInterrupt(suffix) from exc
            raise

        # 收尾删除在事务区外：删失败不能回滚一次已成功的安装。
        store.remove_progress()
        store.remove_identity()

        # 优选刷新要花 1-2 分钟，且在 state.json 落盘之后：放在回滚事务区外，
        # 这样 Ctrl-C 或与安装成败无关的探测失败都不会把已完成的部署回滚成脑裂态。
        if spec.cdn_provider == "gcore":
            try:
                ip_report = refresh_gcore_cdn_ips(
                    container, token=request.globalping_token
                )
                local_warnings.extend(ip_report.warnings)
                # 首次发布发生在优选缓存生成之前；重发失败也只告警，不回滚已成功的安装。
                republish_gcore_subscription(
                    container,
                    state,
                    has_entries=bool(ip_report.entries),
                    verify=False,
                    reload_caddyfile=False,
                )
            except (EasyXError, OSError) as exc:
                local_warnings.append(
                    f"Gcore 优选 IP 刷新或订阅重发失败（{exc}），"
                    "已保留现有缓存与订阅"
                )
            notify("已完成：Gcore 优选 IP 刷新")
    return InstallResult(
        state=state,
        subscription=subscription,
        retained_cloud_inventory=progress.retained_cloud_inventory,
        warnings=(*init_result.warnings, *cloud.warnings, *local_warnings),
    )
