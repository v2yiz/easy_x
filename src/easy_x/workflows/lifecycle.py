"""Local and cloud apply, subscription edits, certificate renewal and read-only status."""

import platform
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from easy_x.adapters.core_installer import resolve_local_arch
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    GCORE_ACME_NS_RECORDS,
    ORIGIN_KEY_HEADER,
)
from easy_x.domain.errors import (
    CloudApiError,
    ConfigError,
    StateError,
    UserInputError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.gcore_ip_pool import gcore_node_names
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.domain.validators import (
    validate_sub_download_name,
    validate_subscription_config,
    validate_subscription_domain_conflict,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.renderers import build_xray_cdn_uri, build_xray_reality_uri
from easy_x.workflows._common import (
    converge_cloudfront_distribution,
    ensure_probe_log_ready,
    reload_caddy,
    require_ssl_strict,
)
from easy_x.workflows.container import (
    CADDY_UNIT,
    ServiceContainer,
    install_skyline_setup_unit,
    remove_skyline_setup_unit,
)
from easy_x.workflows.gcore_ips import load_gcore_cdn_endpoints
from easy_x.workflows.install import direct_lineage_domains
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.subscription_txn import (
    SubscriptionPublishResult,
    publish_subscription_transaction,
)
from easy_x.workflows.traffic_guard import (
    TrafficUsage,
    apply_cdn_traffic_state,
    ensure_sampling_units,
    limit_bytes_for,
    quarantine_traffic_usage,
    read_traffic_usage,
    seed_userinfo,
)
from easy_x.workflows.verification import verify_public_deployment


@dataclass(frozen=True)
class StatusSummary:
    """Read-only view of one deployment with every secret masked."""

    protocol: ProtocolId
    proxy_service_active: bool
    caddy_service_active: bool
    traffic_usage: TrafficUsage | None
    masked_state: Mapping[str, object]
    skyline_status: str | None = None


@dataclass(frozen=True)
class ShowSummary:
    """Subscription endpoints and local node URIs for sharing."""

    protocol: ProtocolId
    subscription_urls: Mapping[str, str]
    node_uris: tuple[str, ...]


def apply_local(
    container: ServiceContainer,
    *,
    blocked: bool = False,
    unblock: bool = False,
    on_step: Callable[[str], None] | None = None,
) -> SubscriptionPublishResult:
    """Rebuild the local proxy configuration and republish without touching any cloud API.

    ``on_step`` gets one line after every finished step: a rebuild that blocks on a slow
    unit otherwise stays silent for the whole timeout.
    """
    notify = (lambda _message: None) if on_step is None else on_step
    if blocked and unblock:
        raise UserInputError("--blocked 与 --unblock 不能同时指定")
    with container.lock.acquire(container.paths.runtime_write_lock):
        state = StateStore(container.fs, container.paths).load_state()
        spec = get_topology(state.protocol)
        if (blocked or unblock) and not spec.traffic_guard:
            raise ConfigError(f"{state.protocol.value} 不使用 CDN 流量保护")
        checkpoint: TrafficUsage | None = None
        effective_blocked = blocked
        counters_ready = False
        if spec.traffic_guard:
            current_period = container.clock.now_utc().strftime("%Y-%m")
            try:
                usage = read_traffic_usage(container)
            except StateError:
                # 损坏的检查点不能让 --blocked 也跟着不可用，也不能静默解封。
                quarantine_traffic_usage(container)
                usage = TrafficUsage(1, current_period, 0, 0, 0, True, False)
            limit = limit_bytes_for(state)
            exhausted = (
                usage is not None
                and usage.period == current_period
                and usage.used_bytes >= limit
            )
            if unblock and exhausted:
                raise ConfigError("本月已达到 CDN 流量上限，不能通过 --unblock 解除配额熔断")
            if unblock:
                if usage is None:
                    usage = TrafficUsage(1, current_period, 0, 0, 0, False, False)
                checkpoint = replace(
                    usage,
                    period=current_period,
                    used_bytes=0 if usage.period != current_period else usage.used_bytes,
                    blocked=False,
                    enforced=False,
                )
                effective_blocked = False
            if blocked:
                if usage is None:
                    # The first checkpoint needs the live counters as its baseline.
                    container.mangle.ensure_rules()
                    counters_ready = True
                    counters = container.mangle.read_counters()
                    usage = TrafficUsage(
                        1,
                        current_period,
                        0,
                        counters.uplink_bytes,
                        counters.downlink_bytes,
                        False,
                        False,
                    )
                checkpoint = replace(
                    usage,
                    period=current_period,
                    used_bytes=0 if usage.period != current_period else usage.used_bytes,
                    blocked=True,
                    enforced=False,
                )
                effective_blocked = True
            if not blocked and not unblock and usage is not None:
                effective_blocked = usage.blocked
                if not usage.enforced:
                    checkpoint = replace(usage, blocked=usage.blocked, enforced=False)
            notify("已完成：读取流量检查点")
        if state.tcp_acceleration == "skyline":
            notify("开始：Skyline Speeder 调优")
            status = container.skyline.ensure_applied(
                arch=resolve_local_arch(platform.machine()), on_step=on_step
            )
            if status == "active":
                remove_skyline_setup_unit(container)
            if status == "pending_reboot":
                install_skyline_setup_unit(container)
            notify("已完成：Skyline Speeder 调优")
        if spec.traffic_guard:
            # 0.12.x 的模式 4 没有这两个单元与 userinfo 文件：apply 负责补齐，
            # 否则旧节点升级后本机熔断静默不生效。
            ensure_sampling_units(container)
            seed_userinfo(container, state)
            if not counters_ready:
                container.mangle.ensure_rules()
            notify("已完成：流量计数规则")
        if spec.probe_log:
            ensure_probe_log_ready(container)
            notify("已完成：GFW 探针日志规则")
        if checkpoint is not None:
            # Every checkpoint direction refreshes userinfo and re-publishes once.
            _, published = apply_cdn_traffic_state(
                container,
                state,
                checkpoint,
                blocked=checkpoint.blocked,
                verify=True,
            )
            notify(
                "已完成：按检查点重建本地配置（未部署订阅）"
                if not state.deploy_subscription
                else "已完成：按检查点重建并发布订阅"
            )
            return published
        container.write_proxy_config(state, blocked=effective_blocked)
        notify("已完成：重建代理配置")
        container.systemd.reload_or_restart(container.proxy_unit(state))
        notify(f"已完成：重启 {container.proxy_unit(state)}")
        published = publish_subscription_transaction(
            container, state, blocked=effective_blocked, verify=True
        )
        notify(
            "已完成：本地配置发布并验收（未部署订阅）"
            if not state.deploy_subscription
            else "已完成：发布订阅并验收"
        )
        return published


def restore_probe_log_rule(container: ServiceContainer) -> None:
    """Re-insert the probe LOG rule; the journald drop-in is an already persisted file."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        container.probe_log.ensure_rule()


def resume_skyline_after_reboot(
    container: ServiceContainer, *, arch: str = "amd64"
) -> str:
    """Finish the deferred Skyline install once the host runs the upgraded kernel."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        marker = StateStore(container.fs, container.paths).load_host_init_marker()
        if marker is None:
            path = container.paths.host_init_marker_file
            raise StateError(f"未完成服务器初始化：缺少 {path}；请先执行 sudo easy_x init")
        if (
            marker.tcp_acceleration != "skyline"
            or not container.fs.exists(container.paths.kernel_reboot_marker)
        ):
            remove_skyline_setup_unit(container, stop_first=False)
            return "skipped"
        if not container.skyline.running_kernel_supported():
            raise ConfigError("重启后内核仍低于 6.12，拒绝重复触发内核升级")
        status = container.skyline.install_and_enable(arch=arch)
        remove_skyline_setup_unit(container, stop_first=False)
        return status


def apply_cloud(
    container: ServiceContainer,
    *,
    cf_token: SecretStr | None = None,
    aws_access_key_id: str | None = None,
    aws_secret_access_key: SecretStr | None = None,
    gcore_api_token: SecretStr | None = None,
    confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    retry_zone_setting: Callable[[str], None] | None = None,
) -> State:
    """Converge the cloud DNS, ruleset and distribution records onto the current host."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        spec = get_topology(state.protocol)
        token = _cloudflare_token(store, cf_token)
        zone_id = container.cloudflare.verify_token_and_zone(token, state.cf_zone)
        if spec.cdn_provider == "cloudflare":
            require_ssl_strict(container, token, zone_id, retry_zone_setting)
        key_id = aws_access_key_id.strip() if aws_access_key_id else None
        if spec.cdn_provider == "cloudfront":
            origin_domain = state.cf_origin_domain
            subscription_domain = state.subscription_domain
            origin_secret = state.origin_header_secret
            if origin_domain is None or subscription_domain is None:
                raise StateError(f"{state.protocol.value} 缺少 CloudFront 状态字段")
            if origin_secret is None:
                raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
            validate_subscription_domain_conflict(
                subscription_domain=subscription_domain,
                cf_origin_domain=origin_domain,
                direct_domain=state.direct_domain,
            )
            if key_id is None or aws_secret_access_key is None:
                raise ValidationError(f"{state.protocol.value} 需要 AWS 凭据")
            # 证书以云上现状为准：state 里的 ARN 被删掉或换掉时在这里自愈。
            cert_arn, validation = container.cloudfront.ensure_acm_certificate(
                key_id, aws_secret_access_key, subscription_domain
            )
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
            container.cloudfront.wait_acm_issued(key_id, aws_secret_access_key, cert_arn)
            distribution = converge_cloudfront_distribution(
                container,
                token,
                zone_id,
                aws_access_key_id=key_id,
                aws_secret_access_key=aws_secret_access_key,
                origin_domain=origin_domain,
                subscription_domain=subscription_domain,
                certificate_arn=cert_arn,
                origin_secret=origin_secret,
                origin_ipv4=state.vps_public_ipv4,
                origin_header_name=ORIGIN_KEY_HEADER,
                confirm_takeover=confirm_takeover,
            )
            state = replace(
                state,
                aws_acm_certificate_arn=cert_arn,
                aws_cloudfront_distribution_id=distribution.distribution_id,
                aws_cloudfront_domain=distribution.domain_name,
            )
            # 先落盘再等部署：900s 超时或后续 DNS/规则失败时，state 仍指向本次收敛的分发。
            store.save_state(state)
            container.cloudfront.wait_distribution_deployed(
                key_id, aws_secret_access_key, distribution.distribution_id
            )
        if spec.cdn_provider == "gcore":
            origin_domain = state.cf_origin_domain
            subscription_domain = state.subscription_domain
            origin_secret = state.origin_header_secret
            if origin_domain is None or subscription_domain is None:
                raise StateError(f"{state.protocol.value} 缺少 Gcore 域名状态字段")
            if origin_secret is None:
                raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
            if gcore_api_token is None:
                raise ValidationError(
                    f"{state.protocol.value} 需要 EASY_X_GCORE_API_TOKEN 才能收敛 Gcore"
                )
            account_cname = container.gcore.verify_token_and_get_account_cname(
                gcore_api_token
            )
            container.cloudflare.upsert_dns_record(
                token,
                zone_id,
                record_type="A",
                name=origin_domain,
                content=state.vps_public_ipv4,
                proxied=False,
                confirm_takeover=confirm_takeover,
            )
            container.cloudflare.upsert_dns_record(
                token,
                zone_id,
                record_type="CNAME",
                name=subscription_domain,
                content=account_cname,
                proxied=False,
                confirm_takeover=confirm_takeover,
            )
            nameservers: tuple[str, ...] = ()
            try:
                nameservers = container.gcore.fetch_dns_nameservers(gcore_api_token)
            except CloudApiError:
                # 只有 CDN 权限的 Token 在这里 403；与 install 一致退回默认 NS，
                # 不让一次 NS 读取失败把整个 apply-cloud 拦在鉴权错误上。
                nameservers = ()
            container.cloudflare.ensure_ns_delegation(
                token,
                zone_id,
                name=f"_acme-challenge.{subscription_domain}",
                nameservers=nameservers or GCORE_ACME_NS_RECORDS,
            )
            origin_group = container.gcore.ensure_origin_group(
                gcore_api_token,
                name=f"easy_x-{subscription_domain}",
                origin_domain=origin_domain,
            )
            resource = container.gcore.ensure_cdn_resource(
                gcore_api_token,
                user_cname=subscription_domain,
                origin_group_id=origin_group.group_id,
                origin_domain=origin_domain,
                origin_header_name=ORIGIN_KEY_HEADER,
                origin_header_secret=origin_secret,
            )
            if resource.ssl_data is None:
                edge_cert = container.gcore.issue_edge_le_certificate(
                    gcore_api_token, resource.resource_id, user_cname=subscription_domain
                )
            else:
                edge_cert = container.gcore.get_edge_cert_status(
                    gcore_api_token, resource.resource_id, cert_id=resource.ssl_data
                )
            cert_id = edge_cert.cert_id
            if cert_id is None:
                raise StateError(f"{state.protocol.value} 缺少有效的边缘证书 ID")
            if edge_cert.status == "CANCELLED":
                raise CloudApiError(
                    "Gcore 边缘证书处于 CANCELLED/FORBIDDEN 终态，已停止 force-retry；"
                    "请先在 Gcore 控制台核对 Managed DNS 与 _acme-challenge NS 委派，"
                    "清理残留后再跑 apply-cloud"
                )
            if edge_cert.status == "FAILED":
                # 上次签发已失败：先补救一次，否则后面的公网验收只能撞在一张废证书上。
                edge_cert = container.gcore.retry_edge_le_certificate(
                    gcore_api_token,
                    resource.resource_id,
                    cert_id=cert_id,
                    user_cname=subscription_domain,
                )
                cert_id = edge_cert.cert_id
                if cert_id is None:
                    raise StateError(f"{state.protocol.value} 补救签发未返回有效证书 ID")
            state = replace(
                state,
                gcore_origin_group_id=origin_group.group_id,
                gcore_cdn_resource_id=resource.resource_id,
                gcore_cdn_cname=account_cname,
                gcore_edge_cert_id=cert_id,
            )
            store.save_state(state)
            if edge_cert.status != "ACTIVE" or resource.status != "active":
                edge_wait = container.gcore.wait_edge_ready(
                    gcore_api_token,
                    resource.resource_id,
                    user_cname=subscription_domain,
                    cert_id=cert_id,
                )
                if edge_wait.cert_id != cert_id:
                    state = replace(state, gcore_edge_cert_id=edge_wait.cert_id)
                    store.save_state(state)
                if not edge_wait.ready:
                    detail = (
                        f"：{edge_cert.error_detail}" if edge_cert.error_detail else ""
                    )
                    raise VerificationError(
                        "Gcore 边缘在 "
                        f"{edge_wait.attempts} 次轮询（已等待 "
                        f"{edge_wait.elapsed_seconds:.0f}s）后仍未就绪"
                        f"（resource={edge_wait.resource_status}, "
                        f"cert={edge_wait.cert_status}, cert_id={edge_wait.cert_id}）{detail}"
                        "；云端已收敛，请数分钟后重跑 sudo easy_x apply-cloud 复验"
                    )
        if spec.cdn_provider not in {"cloudfront", "gcore"}:
            if spec.cdn_provider == "cloudflare":
                if state.cf_node_domain is None:
                    raise StateError(f"{state.protocol.value} 缺少 CDN 节点域名")
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=state.cf_node_domain,
                    content=state.vps_public_ipv4,
                    proxied=True,
                    confirm_takeover=confirm_takeover,
                )
            elif state.subscription_domain is not None:
                container.cloudflare.upsert_dns_record(
                    token,
                    zone_id,
                    record_type="A",
                    name=state.subscription_domain,
                    content=state.vps_public_ipv4,
                    proxied=False,
                    confirm_takeover=confirm_takeover,
                )
        if (
            spec.direct_reality
            and state.direct_domain is not None
            and state.direct_domain != state.cf_origin_domain
        ):
            container.cloudflare.upsert_dns_record(
                token,
                zone_id,
                record_type="A",
                name=state.direct_domain,
                content=state.vps_public_ipv4,
                proxied=False,
                confirm_takeover=confirm_takeover,
            )
        if spec.cf_rule_kind == "transform_rule_header":
            secret = state.origin_header_secret
            if secret is None:
                raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
            if state.cf_node_domain is None:
                raise StateError(f"{state.protocol.value} 缺少 CDN 节点域名")
            ruleset_id, rule_id = container.cloudflare.ensure_transform_rule_header(
                token, zone_id, state.cf_node_domain, secret
            )
            state = replace(
                state,
                cloudflare_transform_ruleset_id=ruleset_id,
                cloudflare_transform_rule_id=rule_id,
            )
        store.save_state(state)
        try:
            verify_public_deployment(
                container,
                state,
                cf_token=token,
                gcore_api_token=gcore_api_token,
            )
        except VerificationError as exc:
            raise VerificationError(
                f"{exc}；云端已收敛，本机服务未就绪时先执行 sudo easy_x apply 再重跑 apply-cloud"
            ) from None
        return state


def edit_subscription(
    container: ServiceContainer,
    raw: Mapping[str, object],
    *,
    sub_download_name: str | None = None,
) -> SubscriptionPublishResult:
    """Validate a new subscription document and publish it under the write lock."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        if not state.deploy_subscription:
            raise ConfigError("本机未部署订阅：需重新安装并选择部署订阅后才能编辑订阅")
        local_names = tuple(
            name for name in (state.cf_node_prefix, state.direct_node_name) if name is not None
        )
        spec = get_topology(state.protocol)
        if spec.cdn_provider == "gcore" and state.cf_node_prefix is not None:
            # 模式 4 另外渲染 6 个 CDN<运营商><槽位> 节点：同名外部节点会让 Mihomo 直接报重名。
            local_names = (*local_names, *gcore_node_names(state.cf_node_prefix))
        config = validate_subscription_config(raw, local_node_names=local_names)
        updated = replace(
            state,
            subscription_config=config,
            sub_download_name=(
                state.sub_download_name
                if sub_download_name is None
                else validate_sub_download_name(sub_download_name)
            ),
        )
        usage = read_traffic_usage(container) if spec.traffic_guard else None
        if usage is not None and not usage.enforced:
            _, result = apply_cdn_traffic_state(
                container, updated, usage, blocked=usage.blocked, verify=True
            )
        else:
            result = publish_subscription_transaction(
                container,
                updated,
                blocked=bool(usage is not None and usage.blocked),
                verify=True,
            )
        store.save_state(updated)
        return result


def renew_certificates(
    container: ServiceContainer, *, cf_token: SecretStr | None = None
) -> tuple[str, ...]:
    """Renew or rotate every certificate this topology owns and reload Caddy."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        token = _cloudflare_token(store, cf_token)
        spec = get_topology(state.protocol)
        lineages: dict[str, tuple[str, ...]] = {}
        if spec.cert_topology == "single_le":
            lineages[CERTBOT_LINEAGE_DIRECT] = direct_lineage_domains(
                state.protocol, state.direct_domain, state.cf_origin_domain
            )
        else:
            if state.direct_domain is None:
                raise ConfigError(f"{state.protocol.value} 缺少直连域名")
            lineages[CERTBOT_LINEAGE_DIRECT] = (state.direct_domain,)
            second_domain = (
                state.cf_node_domain
                if spec.cdn_provider == "cloudflare"
                else state.subscription_domain
            )
            if second_domain is not None:
                lineages[CERTBOT_LINEAGE_CDN] = (second_domain,)
            elif state.deploy_subscription:
                raise ConfigError(f"{state.protocol.value} 缺少第二张证书的域名")
        renewed: list[str] = []
        for lineage, domains in lineages.items():
            container.certbot.issue_or_renew_dns_cf(lineage, domains, cf_token=token)
            renewed.append(lineage)
        reload_caddy(container)
        return tuple(renewed)


def _cloudflare_token(store: StateStore, explicit: SecretStr | None) -> SecretStr:
    """The explicit token for this run, or the one persisted at install time."""
    token = explicit if explicit is not None else store.load_cf_token()
    if token is None:
        raise StateError("缺少 Cloudflare API Token")
    return token


def update_cores(container: ServiceContainer, *, arch: str = "amd64") -> tuple[str, ...]:
    """Install the pinned Caddy release and the topology's proxy core, then restart both."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        state = StateStore(container.fs, container.paths).load_state()
        versions = [container.core_installer.install_caddy(arch=arch).version]
        versions.append(container.core_installer.install_xray(arch=arch).version)
        # 两个单元都没有 ExecReload，所以这里真的是重启：新二进制的字节才会被进程加载。
        container.systemd.reload_or_restart(container.proxy_unit(state))
        container.systemd.reload_or_restart(CADDY_UNIT)
        return tuple(versions)


def get_status(container: ServiceContainer) -> StatusSummary:
    """Report service health and the masked persisted state without taking the write lock."""
    state = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(state.protocol)
    return StatusSummary(
        protocol=state.protocol,
        proxy_service_active=container.systemd.is_active(container.proxy_unit(state)),
        caddy_service_active=container.systemd.is_active(CADDY_UNIT),
        traffic_usage=read_traffic_usage(container) if spec.traffic_guard else None,
        masked_state=state.to_json_dict(include_secrets=False),
        skyline_status=(
            container.skyline.status() if state.tcp_acceleration == "skyline" else None
        ),
    )


def get_show_info(container: ServiceContainer) -> ShowSummary:
    """Return the subscription endpoints and local node URIs for this deployment."""
    state = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(state.protocol)
    urls: dict[str, str] = {}
    if state.deploy_subscription:
        host = (
            state.cf_node_domain
            if spec.cdn_provider == "cloudflare"
            else state.subscription_domain
        )
        if host is None:
            raise ConfigError(f"{state.protocol.value} 缺少订阅域名")
        urls = {
            username: f"https://{host}/subscribe?token={secret.reveal()}"
            for username, secret in sorted(state.subscription_config.allowed_tokens.items())
        }
    uris: list[str] = []
    if spec.direct_reality:
        uris.append(build_xray_reality_uri(state))
    if spec.cdn_provider == "gcore":
        endpoints = load_gcore_cdn_endpoints(container, state)
        if endpoints:
            uris.extend(
                build_xray_cdn_uri(state, server_override=ip, name_override=name)
                for name, ip in endpoints
            )
        else:
            uris.append(build_xray_cdn_uri(state))
    elif spec.cdn_provider != "none":
        uris.append(build_xray_cdn_uri(state))
    return ShowSummary(protocol=state.protocol, subscription_urls=urls, node_uris=tuple(uris))
