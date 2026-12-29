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
    ORIGIN_KEY_HEADER,
    STATE_SCHEMA_VERSION,
)
from easy_x.domain.errors import (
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
from easy_x.domain.units import format_gb, format_gb_whole
from easy_x.domain.validators import (
    validate_fqdn,
    validate_ipv4,
    validate_local_node_conflict,
    validate_local_node_name,
    validate_sub_download_name,
    validate_subscription_domain_conflict,
    validate_token_value,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.renderers import (
    CamouflageArchetype,
    parse_xray_x25519_output,
    render_camouflage_site,
)
from easy_x.workflows._common import (
    assert_public_https_firewall_ready,
    converge_cloudfront_distribution,
    converge_public_https_firewall,
    ensure_probe_log_ready,
    read_camouflage_manifest,
    require_ssl_strict,
)
from easy_x.workflows.container import CADDY_UNIT, ServiceContainer, ensure_core_service_units
from easy_x.workflows.host_init import run_init
from easy_x.workflows.journal import InstallJournal
from easy_x.workflows.rulesets import ensure_rule_set_refresh_units, refresh_rule_sets
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.subscription_txn import (
    SubscriptionPublishResult,
    publish_subscription_transaction,
)
from easy_x.workflows.traffic_guard import (
    TRAFFIC_USAGE_SCHEMA_VERSION,
    TrafficUsage,
    ensure_sampling_units,
    limit_bytes_for,
    quarantine_traffic_usage,
    read_traffic_usage,
    save_traffic_usage,
    seed_userinfo,
    write_userinfo,
)
from easy_x.workflows.user_traffic import ensure_user_traffic_units
from easy_x.workflows.verification import verify_local_deployment, verify_public_deployment

REBOOT_SERVICE = "easy_x-reboot.service"
REBOOT_TIMER = "easy_x-reboot.timer"
CERT_RENEW_SERVICE = "easy_x-certbot-renew.service"
CERT_RENEW_TIMER = "easy_x-certbot-renew.timer"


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
        aws_access_key_id: str | None,
        aws_secret_access_key: SecretStr | None,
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
            subscription_config=SubscriptionConfig(allowed_tokens=allowed_tokens, nodes=()),
            arch=arch,
            direct_domain=answers.get("direct_domain"),
            direct_node_name=answers.get("direct_node_name"),
            subscription_domain=answers.get("subscription_domain"),
            cf_origin_domain=answers.get("cf_origin_domain"),
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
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


def aws_credentials(request: InstallRequest) -> tuple[str, SecretStr]:
    """The explicit IAM identity this CloudFront topology must install with."""
    key_id = request.aws_access_key_id.strip() if request.aws_access_key_id else None
    secret = request.aws_secret_access_key
    if not key_id or secret is None:
        raise ValidationError(f"{request.protocol.value} 需要 AWS 凭据")
    return key_id, secret


def direct_lineage_domains(
    protocol: ProtocolId,
    direct_domain: str | None,
    cf_origin_domain: str | None,
    *,
    cf_node_domain: str | None = None,
) -> tuple[str, ...]:
    """Domains the single Certbot lineage must cover."""
    if not get_topology(protocol).direct_reality:
        if cf_node_domain is None:
            raise ValidationError(f"{protocol.value} 需要 CDN 节点域名")
        return (cf_node_domain,)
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
        direct_node_name = validate_local_node_name(direct_node_name, field_name="direct_node_name")
    elif direct_domain is not None or direct_node_name is not None:
        raise ValidationError(f"{request.protocol.value} 不使用直连域名与直连节点名")
    if spec.cdn_provider != "none":
        if request.cf_node_domain is None or request.cf_node_prefix is None:
            raise ValidationError(f"{request.protocol.value} 需要 CDN 节点域名与 CDN 节点名")
        cf_node_domain = validate_fqdn(request.cf_node_domain, field_name="cf_node_domain")
        cf_node_prefix = validate_local_node_name(
            request.cf_node_prefix, field_name="cf_node_prefix"
        )
        if direct_domain == cf_node_domain:
            raise ValidationError("直连域名与 CDN 节点域名不能相同")
        validate_local_node_conflict(
            direct_node_name=direct_node_name,
            cf_node_prefix=cf_node_prefix,
            cdn_provider=spec.cdn_provider,
        )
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
    if spec.cdn_provider == "cloudflare" and (
        subscription_domain is not None or cf_origin_domain is not None
    ):
        raise ValidationError(f"{request.protocol.value} 不使用独立订阅域名或回源域名")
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
        assert_public_https_firewall_ready(
            container, request.protocol, public_ipv4=request.vps_public_ipv4
        )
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
                    f"安装身份属于 {identity.protocol.value}，不能续装 {request.protocol.value}"
                )
            compared: list[tuple[str, str | None, str | None]] = [
                ("cf_zone", identity.cf_zone, request.cf_zone)
            ]
            if spec.cdn_provider == "cloudflare":
                compared.append(("cf_node_domain", identity.cf_node_domain, request.cf_node_domain))
            if spec.cdn_provider in {"cloudfront", "none"}:
                compared.append(
                    (
                        "subscription_domain",
                        identity.subscription_domain,
                        request.subscription_domain,
                    )
                )
            if spec.direct_reality:
                compared.append(("direct_domain", identity.direct_domain, request.direct_domain))
            if spec.cdn_provider == "cloudfront":
                compared.append(
                    ("cf_origin_domain", identity.cf_origin_domain, request.cf_origin_domain)
                )
            mismatched = [name for name, saved, current in compared if saved != current]
            if mismatched:
                raise StateError(
                    f"安装身份与本次域名不一致（{', '.join(mismatched)}）；"
                    "请先执行 sudo easy_x cleanup-partial 回滚本机残留"
                )
        packages = [
            "ca-certificates",
            "certbot",
            "python3-certbot-dns-cloudflare",
        ]
        if spec.cdn_provider == "cloudfront":
            # 自动安装 AWS CLI v2 要用 gnupg 验签、unzip 解包（curl 已在基础清单内）。
            packages.extend(["gnupg", "unzip"])
        local_warnings: list[str] = []
        try:
            notify("开始：系统依赖安装")
            local_warnings.extend(
                container.host_init.install_apt_packages(
                    tuple(packages), choose_grub_pc=choose_grub_pc, on_step=on_step
                )
            )
            notify("已完成：系统依赖安装")
            if spec.cdn_provider == "cloudfront":
                # 自动安装会改 apt 与 /usr/local，放在 run_init() 之后可复用修好的 dpkg 与已校时。
                container.cloudfront.ensure_cli_version(follow_latest=True, on_step=on_step)
            # --- cloud provisioning ------------------------------------------------
            progress = journal.record_stage(progress, "cloud")
            token = request.cf_token
            zone_id = container.cloudflare.verify_token_and_zone(token, request.cf_zone)
            if spec.cdn_provider == "cloudflare":
                require_ssl_strict(container, token, zone_id, retry_zone_setting)
            notify("已完成：Cloudflare 区域校验")
            origin_secret = (
                SecretStr(secrets.token_urlsafe(32)) if spec.edge_guard == "origin_secret" else None
            )
            cloud = _CloudResources(cloudflare_zone_id=zone_id, origin_header_secret=origin_secret)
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
                        token,
                        zone_id,
                        record_type="CNAME",
                        name=name,
                        content=value,
                        proxied=False,
                        confirm_takeover=confirm_takeover,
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
                resources = [
                    f"cloudflare:dns:{request.cf_origin_domain}",
                    f"aws:cloudfront:{distribution.distribution_id}",
                    f"cloudflare:dns:{request.subscription_domain}",
                ]
                if distribution.web_acl_arn:
                    resources.append(f"aws:wafv2:{distribution.web_acl_arn}")
                for resource in resources:
                    progress = journal.record_cloud_resource(progress, resource)
                cloud = replace(
                    cloud,
                    aws_acm_certificate_arn=cert_arn,
                    aws_cloudfront_distribution_id=distribution.distribution_id,
                    aws_cloudfront_domain=distribution.domain_name,
                )
                notify("已完成：CloudFront 分配与回源/订阅 DNS 记录")
                # 绑定 Flat-Rate Free 套餐前必须先等带 WebACLId 的分发部署完成。
                container.cloudfront.wait_distribution_deployed(
                    key_id, aws_secret, distribution.distribution_id
                )
                container.cloudfront.ensure_free_plan_subscription(
                    key_id,
                    aws_secret,
                    distribution_arn=distribution.arn,
                    web_acl_arn=distribution.web_acl_arn,
                )
                notify("已完成：CloudFront Flat-Rate Free 套餐绑定")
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
                        request.protocol,
                        request.direct_domain,
                        request.cf_origin_domain,
                        cf_node_domain=request.cf_node_domain,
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
                cloud = replace(cloud, transform_ruleset_id=ruleset_id, transform_rule_id=rule_id)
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
                key_bin = paths.xray_bin
                key_result = container.runner.run([str(key_bin), "x25519"])
                if key_result.returncode != 0:
                    raise ExternalCommandError(
                        f"{key_bin} 生成 Reality 密钥失败，退出码 {key_result.returncode}"
                    )
                keypair = parse_xray_x25519_output(key_result.stdout)
                private_key = keypair.private_key
                identity = replace(
                    identity,
                    reality_public_key=keypair.public_key,
                    reality_short_id=identity.reality_short_id or secrets.token_hex(4),
                )
                store.save_identity(identity)
            # 每用户独立 UUID：单用户（含 deploy_subscription=False 单 owner）复用
            # identity.vless_uuid 不轮换，多用户全员硬切（与 reconcile 的 pending 规则同源）。
            users = sorted(request.subscription_config.allowed_tokens)
            user_vless_uuids = (
                {users[0]: identity.vless_uuid}
                if len(users) == 1
                else {username: str(uuid.uuid4()) for username in users}
            )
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
                "user_vless_uuids": user_vless_uuids,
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
                spec.cdn_provider in {"cloudfront", "none"}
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
            if spec.direct_reality or spec.edge_guard == "origin_secret":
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
                    domain=state.direct_domain or state.cf_node_domain or "",
                    archetype=request.camouflage_archetype,
                    html_template=template,
                    seed=request.camouflage_seed,
                    year=container.clock.now_utc().year,
                )
                container.fs.write_atomic(
                    paths.camouflage_manifest, bundle.managed_manifest_json, mode=0o600
                )
                for relative, content in bundle.files.items():
                    container.fs.write_atomic(paths.camouflage_dir / relative, content, mode=0o644)
                notify("已完成：伪装站点部署")
            # --- runtime units, subscription products and host access --------------
            # 卸载会保留 cdn-traffic.json（同月重装继续计量），所以新装必须继承检查点：
            # 否则运行时会放行、订阅头却写着额度耗尽，形成 fail-open 的不一致态。
            traffic_usage: TrafficUsage | None = None
            traffic_corrupt = False
            if spec.traffic_guard:
                try:
                    traffic_usage = read_traffic_usage(container)
                except StateError:
                    # 损坏的检查点不能静默按 0 重计：立即隔离并落阻断态检查点，
                    # 与 apply_local / sync_cdn_traffic 的 fail-closed 语义一致。
                    quarantine_traffic_usage(container)
                    traffic_corrupt = True
                    traffic_usage = TrafficUsage(
                        TRAFFIC_USAGE_SCHEMA_VERSION,
                        container.clock.now_utc().strftime("%Y-%m"),
                        0,
                        0,
                        0,
                        True,
                        False,
                    )
                    save_traffic_usage(container, traffic_usage)
                    local_warnings.append(
                        "现有流量检查点已损坏并备份为 cdn-traffic.json.invalid，"
                        "本次安装按熔断态发布，次月 1 日 UTC 自动恢复"
                    )
                if (
                    traffic_usage is not None
                    and traffic_usage.period != container.clock.now_utc().strftime("%Y-%m")
                ):
                    # 跨月的旧计量没有约束力：归零与解封由 cdn-traffic-sync 负责。
                    traffic_usage = None
            limit_bytes = limit_bytes_for(state)
            # 检查点可能停在"已超额但 blocked 还没翻转"的中间态（手工编辑或半途中断）：
            # 安装直接按超额挡住，不留给 15 秒后的 cdn-traffic-sync 去补那一次放行。
            blocked = traffic_usage is not None and (
                traffic_usage.blocked or traffic_usage.used_bytes >= limit_bytes
            )
            if traffic_usage is not None and blocked and not traffic_corrupt:
                local_warnings.append(
                    f"本机保留了本月流量计量（已用 {format_gb(traffic_usage.used_bytes)}，"
                    f"上限 {format_gb_whole(limit_bytes)}）："
                    "本次安装按熔断态发布，次月 1 日 UTC 自动恢复"
                )
            container.write_proxy_config(state, blocked=blocked)
            ensure_core_service_units(container, state)
            proxy_unit = container.proxy_unit(state)
            if container.systemd.is_active(proxy_unit):
                container.systemd.enable(proxy_unit)
                container.systemd.reload_or_restart(proxy_unit)
            else:
                container.systemd.enable_and_start(proxy_unit)
            notify("已完成：代理服务启动")
            if traffic_usage is not None:
                # 已用量立刻写进订阅头：先写 0 再等 15 秒采样会让客户端先看到空额度。
                write_userinfo(container, state, traffic_usage)
            elif spec.traffic_guard:
                seed_userinfo(container, state)
            if state.deploy_subscription:
                refreshed = refresh_rule_sets(container)
                if refreshed.failed:
                    local_warnings.append(
                        "Mihomo 规则集镜像刷新失败（"
                        + "、".join(name for name, _ in refreshed.failed)
                        + "）；客户端暂时拿不到这些规则集，定时任务会重试"
                    )
            subscription = publish_subscription_transaction(
                container, state, blocked=blocked, verify=False, reload_caddyfile=False
            )
            notify(
                "已完成：订阅产物发布"
                if state.deploy_subscription
                else "已完成：本地配置发布（未部署订阅）"
            )
            if container.systemd.is_active(CADDY_UNIT):
                container.systemd.enable(CADDY_UNIT)
                container.systemd.reload_or_restart(CADDY_UNIT)
            else:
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
                ensure_sampling_units(container)
            # 按用户计量单元与拓扑无关且自带 enable_and_start：不进 timer_names，避免重复启用。
            ensure_user_traffic_units(container)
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
            container.systemd.install_units(maintenance)
            if state.deploy_subscription:
                ensure_rule_set_refresh_units(container)
            for timer in timer_names:
                container.systemd.enable_and_start(timer)
            notify("已完成：维护定时器启用")
            if spec.traffic_guard:
                progress = journal.record_local_step(progress, "mangle")
                container.mangle.ensure_rules()
                notify("已完成：CDN 流量保护规则启用")
            progress = journal.record_local_step(progress, "ufw_rules")
            converge_public_https_firewall(
                container, state.protocol, public_ipv4=state.vps_public_ipv4, on_step=on_step
            )
            if spec.probe_log:
                # After ufw on purpose: enabling the firewall rebuilds INPUT and would
                # drop a LOG rule inserted before it.
                progress = journal.record_local_step(progress, "probe_log")
                ensure_probe_log_ready(container)
                notify("已完成：GFW 探针日志规则启用")
            # 熔断态下 10086 入站按设计不再监听：验收要按同一口径跳过它。
            verify_local_deployment(container, state, blocked=blocked)
            notify("已完成：本地部署校验")
            if request.verify_public:
                verify_public_deployment(container, state)
                notify("已完成：公网部署校验")
            store.save_cf_token(request.cf_token)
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
                details.append("如需清理云端残留，请执行 sudo easy_x purge-cloud")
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
    return InstallResult(
        state=state,
        subscription=subscription,
        retained_cloud_inventory=progress.retained_cloud_inventory,
        warnings=(
            *init_result.warnings,
            *cloud.warnings,
            *local_warnings,
            *subscription.warnings,
        ),
    )
