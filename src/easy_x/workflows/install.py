"""Unified first-install and resume orchestration for every topology."""

import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Literal

from easy_x.adapters.cloudflare import validate_cf_token
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
    ORIGIN_KEY_HEADER,
    PORT_PUBLIC_HTTPS,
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
)
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.domain.validators import (
    validate_fqdn,
    validate_ipv4,
    validate_local_node_name,
    validate_sub_download_name,
    validate_subscription_domain_conflict,
    validate_token_value,
)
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
)
from easy_x.workflows.container import (
    CADDY_UNIT,
    ServiceContainer,
    install_skyline_setup_unit,
    remove_skyline_setup_unit,
)
from easy_x.workflows.journal import InstallJournal
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.subscription_txn import (
    SubscriptionPublishResult,
    publish_subscription_transaction,
)
from easy_x.workflows.verification import verify_local_deployment, verify_public_deployment

TRAFFIC_GUARD_SERVICE = "easy_x-cdn-traffic-guard.service"
TRAFFIC_GUARD_TIMER = "easy_x-cdn-traffic-guard.timer"
REBOOT_SERVICE = "easy_x-reboot.service"
REBOOT_TIMER = "easy_x-reboot.timer"
CERT_RENEW_SERVICE = "easy_x-certbot-renew.service"
CERT_RENEW_TIMER = "easy_x-certbot-renew.timer"
_TRAFFIC_POLL_SECONDS = "15"


@dataclass(frozen=True)
class InstallRequest:
    """Every value one install needs, with credentials kept in memory only."""

    protocol: ProtocolId
    vps_public_ipv4: str
    cf_zone: str
    cf_node_domain: str
    cf_node_prefix: str
    cf_token: SecretStr
    sub_download_name: str
    owner_token: SecretStr
    subscription_config: SubscriptionConfig
    arch: str = "amd64"
    direct_domain: str | None = None
    direct_node_name: str | None = None
    subscription_domain: str | None = None
    cf_origin_domain: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: SecretStr | None = None
    ssh_port: int | None = None
    enable_bbr: bool = True
    tcp_acceleration: Literal["skyline", "bbr", "default"] | None = None
    scheduled_reboot_enabled: bool = False
    scheduled_reboot_hour: int | None = None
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
        owner_token: SecretStr,
        aws_access_key_id: str | None,
        aws_secret_access_key: SecretStr | None,
        arch: str,
        ssh_port: int | None,
        tcp_acceleration: Literal["skyline", "bbr", "default"],
        scheduled_reboot_hour: int | None,
        camouflage: CamouflageArchetype,
        camouflage_seed: int,
        verify_public: bool,
    ) -> "InstallRequest":
        """Build one install request from the prompted answers and the CLI options."""
        return cls(
            protocol=protocol,
            vps_public_ipv4=answers["ipv4"],
            cf_zone=answers["cf_zone"],
            cf_node_domain=answers["cf_node_domain"],
            cf_node_prefix=answers["cf_node_prefix"],
            cf_token=cf_token,
            sub_download_name=answers["sub_download_name"],
            owner_token=owner_token,
            subscription_config=SubscriptionConfig(
                allowed_tokens={"owner": owner_token}, nodes=()
            ),
            arch=arch,
            direct_domain=answers.get("direct_domain"),
            direct_node_name=answers.get("direct_node_name"),
            subscription_domain=answers.get("subscription_domain"),
            cf_origin_domain=answers.get("cf_origin_domain"),
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
            ssh_port=ssh_port,
            enable_bbr=tcp_acceleration == "bbr",
            tcp_acceleration=tcp_acceleration,
            scheduled_reboot_enabled=scheduled_reboot_hour is not None,
            scheduled_reboot_hour=scheduled_reboot_hour,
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


def current_ssh_ports(container: ServiceContainer) -> tuple[int, ...]:
    """The ports sshd currently listens on, refusing an unreadable configuration."""
    result = container.runner.run(["sshd", "-T"])
    if result.returncode != 0:
        raise ExternalCommandError(f"无法检测当前 sshd 端口：sshd -T 退出码 {result.returncode}")
    ports: list[int] = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "port" and parts[1].isdigit():
            port = int(parts[1])
            if 1 <= port <= 65535 and port not in ports:
                ports.append(port)
    if not ports:
        raise ExternalCommandError("sshd -T 未返回有效的 port 字段")
    return tuple(ports)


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


def run_install(container: ServiceContainer, request: InstallRequest) -> InstallResult:
    """Install one topology, resuming an interrupted install or rolling local steps back.

    The steps below run in a fixed order and are deliberately written as one straight
    line pipeline: each one happens once per install, so a separate helper would only
    add a name to read without ever being reused.
    """
    spec = get_topology(request.protocol)
    paths = container.paths
    # --- request validation -------------------------------------------------------
    if isinstance(request.camouflage_seed, bool) or request.camouflage_seed < 1:
        raise ValidationError("camouflage_seed 必须是 >= 1 的整数")
    if request.ssh_port is not None and (
        isinstance(request.ssh_port, bool) or not 1 <= request.ssh_port <= 65535
    ):
        raise ValidationError("ssh_port 必须是 1..65535 的整数")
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
    cf_node_domain = validate_fqdn(request.cf_node_domain, field_name="cf_node_domain")
    cf_node_prefix = validate_local_node_name(request.cf_node_prefix, field_name="cf_node_prefix")
    validate_token_value(request.owner_token.reveal(), field_name="owner_token")
    validate_cf_token(request.cf_token)
    if spec.direct_reality:
        if direct_domain is None or direct_node_name is None:
            raise ValidationError(f"{request.protocol.value} 需要直连域名与直连节点名")
        direct_domain = validate_fqdn(direct_domain, field_name="direct_domain")
        direct_node_name = validate_local_node_name(
            direct_node_name, field_name="direct_node_name"
        )
        if direct_domain == cf_node_domain:
            raise ValidationError("直连域名与 CDN 节点域名不能相同")
        if direct_node_name == cf_node_prefix:
            raise ValidationError("直连节点名与 CDN 节点名不能相同")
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
    mode = (
        request.tcp_acceleration
        if request.tcp_acceleration is not None
        else ("bbr" if request.enable_bbr else "default")
    )
    with container.lock.acquire(paths.runtime_write_lock):
        store = StateStore(container.fs, paths)
        if store.state_exists():
            raise StateError("已存在 state.json，拒绝覆盖已安装节点")
        if request.ssh_port is not None and request.ssh_port not in current_ssh_ports(container):
            container.host_init.assert_ssh_port_changeable()
        journal = InstallJournal(store, container)
        progress = journal.start_or_resume(request.protocol)
        # --- install identity (resume compatible, otherwise fresh) -----------------
        identity = store.load_identity()
        if identity is None:
            identity = InstallIdentity(
                protocol=request.protocol,
                cf_zone=validate_fqdn(request.cf_zone, field_name="cf_zone"),
                cf_node_domain=validate_fqdn(request.cf_node_domain, field_name="cf_node_domain"),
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
            if spec.direct_reality:
                compared.append(("direct_domain", identity.direct_domain, request.direct_domain))
            if spec.cdn_provider == "cloudfront":
                compared.append(
                    (
                        "subscription_domain",
                        identity.subscription_domain,
                        request.subscription_domain,
                    )
                )
                compared.append(
                    ("cf_origin_domain", identity.cf_origin_domain, request.cf_origin_domain)
                )
            mismatched = [
                name for name, saved, current in compared if saved is not None and saved != current
            ]
            if mismatched:
                raise StateError(
                    f"安装身份与本次域名不一致（{', '.join(mismatched)}）；"
                    "请先执行 sudo easy_x cleanup-partial 回滚本机残留"
                )
            if (
                identity.subscription_domain is None or identity.cf_origin_domain is None
            ) and spec.cdn_provider == "cloudfront":
                identity = replace(
                    identity,
                    subscription_domain=request.subscription_domain,
                    cf_origin_domain=request.cf_origin_domain,
                )
                store.save_identity(identity)
        packages = [
            "ca-certificates",
            "curl",
            "openssl",
            "ufw",
            "iptables",
            "iproute2",
            "fail2ban",
            "certbot",
            "python3-certbot-dns-cloudflare",
        ]
        if mode == "skyline":
            packages.append("gnupg")
        if spec.cdn_provider == "cloudfront":
            packages.append("awscli")
        container.host_init.install_apt_packages(tuple(packages))
        local_warnings: list[str] = []
        try:
            # --- cloud provisioning ------------------------------------------------
            progress = journal.record_stage(progress, "cloud")
            token = request.cf_token
            zone_id = container.cloudflare.verify_token_and_zone(token, request.cf_zone)
            if spec.cdn_provider == "cloudflare":
                settings = container.cloudflare.get_zone_settings(token, zone_id)
                if settings.ssl_mode != "strict":
                    raise ConfigError(
                        f"Cloudflare 区域 SSL 模式必须是 strict，当前为 {settings.ssl_mode}"
                    )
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
                for name, value in validation:
                    container.cloudflare.upsert_dns_record(
                        token, zone_id, record_type="CNAME", name=name, content=value,
                        proxied=False,
                    )
                    progress = journal.record_cloud_resource(progress, f"cloudflare:dns:{name}")
                container.cloudfront.wait_acm_issued(key_id, aws_secret, cert_arn)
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
            else:
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=request.cf_node_domain,
                    content=request.vps_public_ipv4,
                    proxied=True,
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.cf_node_domain}"
                )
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
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:dns:{request.direct_domain}"
                )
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
                container.certbot.issue_or_renew_dns_cf(
                    CERTBOT_LINEAGE_CDN, (request.cf_node_domain,), cf_token=token
                )
            if spec.cf_rule_kind == "transform_rule_header":
                if cloud.origin_header_secret is None:
                    raise ConfigError(f"{request.protocol.value} 缺少源站头密钥")
                ruleset_id, rule_id = container.cloudflare.ensure_transform_rule_header(
                    token, zone_id, request.cf_node_domain, cloud.origin_header_secret
                )
                progress = journal.record_cloud_resource(
                    progress, f"cloudflare:ruleset:{ruleset_id}"
                )
                cloud = replace(
                    cloud, transform_ruleset_id=ruleset_id, transform_rule_id=rule_id
                )
            # --- local host prerequisites -----------------------------------------
            progress = journal.record_stage(progress, "local")
            progress = journal.record_local_step(progress, "ufw_snapshot")
            if not container.fs.exists(paths.ufw_snapshot_file):
                container.firewall.save_preinstall_snapshot(paths.ufw_snapshot_file)
            container.firewall.disable_ipv6()
            container.host_init.ensure_swap()
            progress = journal.record_local_step(progress, "ipv4_bbr")
            if mode == "skyline":
                container.host_init.configure_ipv4_and_bbr(enable_bbr=False)
                if container.skyline.install_and_enable(arch=request.arch) == "pending_reboot":
                    install_skyline_setup_unit(container)
                    local_warnings.append(
                        "已准备 Zabbly 6.12+ 内核与 Skyline 开机续装任务，"
                        "请重启服务器（或手动执行 sudo easy_x tcp-resume）以激活加速"
                    )
                else:
                    remove_skyline_setup_unit(container)
            else:
                container.host_init.configure_ipv4_and_bbr(enable_bbr=mode == "bbr")
            ssh_ports = current_ssh_ports(container)
            if request.ssh_port is not None:
                container.firewall.allow_tcp_port(request.ssh_port)
                progress = journal.record_local_step(progress, "ssh_port")
                container.host_init.configure_ssh_port(request.ssh_port)
                ssh_ports = (request.ssh_port,)
            progress = journal.record_local_step(progress, "fail2ban")
            container.host_init.configure_fail2ban(ssh_port=ssh_ports[0])
            progress = journal.record_local_step(progress, "core_services")
            container.core_installer.install_caddy(arch=request.arch)
            container.core_installer.install_xray(arch=request.arch)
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
                "mihomo_template_snapshot": store.load_template_text(
                    container.templates_dir, "mihomo.yaml"
                ),
                "scheduled_reboot_enabled": request.scheduled_reboot_enabled,
                "cf_node_domain": validate_fqdn(
                    request.cf_node_domain, field_name="cf_node_domain"
                ),
                "cf_node_prefix": validate_local_node_name(
                    request.cf_node_prefix, field_name="cf_node_prefix"
                ),
                "vless_uuid": identity.vless_uuid,
                "vless_path": identity.vless_path,
            }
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
                if request.subscription_domain is None or request.cf_origin_domain is None:
                    raise ConfigError(f"{request.protocol.value} 缺少 CloudFront 域名字段")
                payload.update(
                    {
                        "subscription_domain": validate_fqdn(
                            request.subscription_domain, field_name="subscription_domain"
                        ),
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
            if spec.traffic_guard and not container.fs.exists(container.userinfo_file()):
                limit_bytes = DEFAULT_CDN_TRAFFIC_PROTECTION_GB * (1024**3)
                container.fs.write_atomic(
                    container.userinfo_file(),
                    f"upload=0; download=0; total={limit_bytes}; expire=0\n".encode(),
                    mode=0o600,
                )
            subscription = publish_subscription_transaction(
                container, state, verify=False, reload_caddy=False
            )
            container.systemd.enable_and_start(CADDY_UNIT)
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
            container.systemd.install_units(maintenance)
            for timer in timer_names:
                container.systemd.enable_and_start(timer)
            if spec.traffic_guard:
                progress = journal.record_local_step(progress, "mangle")
                container.mangle.ensure_rules()
            progress = journal.record_local_step(progress, "ufw_rules")
            for port in (*ssh_ports, PORT_PUBLIC_HTTPS):
                container.firewall.allow_tcp_port(port)
            container.firewall.enable()
            if spec.probe_log:
                # After ufw on purpose: enabling the firewall rebuilds INPUT and would
                # drop a LOG rule inserted before it.
                progress = journal.record_local_step(progress, "probe_log")
                ensure_probe_log_ready(container)
            verify_local_deployment(container, state)
            if request.verify_public:
                verify_public_deployment(container, state)
            store.save_cf_token(request.cf_token)
            store.save_state(state)
            store.remove_progress()
            store.remove_identity()
        except BaseException as exc:
            latest = store.load_progress()
            report = journal.rollback_local(
                latest if latest is not None else progress, remove_state_on_success=False
            )
            if report.retained_cloud_inventory and isinstance(exc, EasyXError):
                retained = ", ".join(report.retained_cloud_inventory)
                raise type(exc)(f"{exc}；已保留云端资源：{retained}") from exc
            raise
    return InstallResult(
        state=state,
        subscription=subscription,
        retained_cloud_inventory=progress.retained_cloud_inventory,
        warnings=(*cloud.warnings, *local_warnings),
    )
