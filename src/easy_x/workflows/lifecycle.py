"""Local and cloud apply, subscription edits, certificate renewal and read-only status."""

import platform
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from easy_x.adapters.core_installer import normalize_xray_version, resolve_local_arch
from easy_x.domain.cdn_edges import fixed_cdn_endpoints
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_CDN,
    CERTBOT_LINEAGE_DIRECT,
    DEFAULT_CDN_TRAFFIC_PROTECTION_GB,
    ORIGIN_KEY_HEADER,
)
from easy_x.domain.errors import (
    ConfigError,
    StateError,
    UserInputError,
    ValidationError,
    VerificationError,
)
from easy_x.domain.models import SecretStr, State
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.domain.validators import (
    validate_local_node_conflict,
    validate_local_node_name,
    validate_sub_download_name,
    validate_subscription_config,
    validate_subscription_domain_conflict,
)
from easy_x.ports.cloud import DnsRecord
from easy_x.renderers import (
    build_xray_cdn_uri,
    build_xray_reality_uri,
    resolved_xray_clients,
)
from easy_x.workflows._common import (
    converge_cloudfront_distribution,
    converge_public_https_firewall,
    ensure_probe_log_ready,
    reload_caddy,
    require_ssl_strict,
    rollback_proxy_config_on_error,
)
from easy_x.workflows.container import (
    CADDY_UNIT,
    ServiceContainer,
    ensure_core_service_units,
    install_skyline_setup_unit,
    remove_skyline_setup_unit,
)
from easy_x.workflows.install import direct_lineage_domains
from easy_x.workflows.rulesets import ensure_rule_set_refresh_units, refresh_rule_sets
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
from easy_x.workflows.user_traffic import (
    ensure_user_traffic_units,
    flush_user_traffic_best_effort,
    read_user_traffic,
    reconcile_user_vless_uuids,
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
    traffic_usage_corrupt: bool = False
    user_traffic_corrupt: bool = False
    traffic_limit_bytes: int | None = None


@dataclass(frozen=True)
class ShowSummary:
    """Subscription endpoints and per-user local node URIs for sharing."""

    protocol: ProtocolId
    subscription_urls: Mapping[str, str]
    node_uris: Mapping[str, tuple[str, ...]]
    pending_migration: bool = False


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
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        # 硬切迁移：后续渲染/发布/检查一律用 reconcile 后的 state，成功验收后才落盘。
        reconciled = reconcile_user_vless_uuids(state)
        spec = get_topology(state.protocol)
        if (blocked or unblock) and not spec.traffic_guard:
            raise ConfigError(f"{state.protocol.value} 不使用 CDN 流量保护")
        # 存量节点升级后由 apply 收敛单元文件，自动补上 LimitNOFILE 等加固指令。
        ensure_core_service_units(container, state)
        if state.deploy_subscription:
            ensure_rule_set_refresh_units(container)
            refreshed = refresh_rule_sets(container)
            if refreshed.failed:
                notify(
                    f"警告：Mihomo 规则集镜像刷新失败 {len(refreshed.failed)} 个，"
                    "已保留旧文件，将由定时任务重试"
                )
            else:
                notify("已完成：Mihomo 规则集镜像刷新")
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
                usage is not None and usage.period == current_period and usage.used_bytes >= limit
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
                # 检查点可能停在"已超额但 blocked 还没翻转"的中间态：这里按超额挡住，
                # 不先放行一次等 cdn-traffic-sync 来补。
                exhausted_now = usage.blocked or exhausted
                effective_blocked = exhausted_now
                if not usage.enforced or exhausted_now != usage.blocked:
                    # 目标态与检查点不一致也要重写一次：apply 返回后 status 的 blocked
                    # 必须已经是 true，不能留 15 秒由 cdn-traffic-sync 去翻。
                    checkpoint = replace(usage, blocked=exhausted_now, enforced=False)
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
            # 幂等补齐采样单元与 userinfo 文件，避免手工误删后本机熔断静默失效。
            ensure_sampling_units(container)
            seed_userinfo(container, state)
            if not counters_ready:
                container.mangle.ensure_rules()
            notify("已完成：流量计数规则")
        # 按用户计量与拓扑无关：全拓扑都幂等补齐 60s 同步单元，漏装等于账本静默停摆。
        ensure_user_traffic_units(container)
        converge_public_https_firewall(
            container, state.protocol, public_ipv4=state.vps_public_ipv4, on_step=on_step
        )
        if spec.probe_log:
            # 在 UFW 变更之后补齐：ufw 每次改动都会重建规则链。
            ensure_probe_log_ready(container)
            notify("已完成：GFW 探针日志规则")
        if checkpoint is not None:
            # Every checkpoint direction refreshes userinfo and re-publishes once.
            # 传原始 state（不是 reconcile 后的）：apply_cdn_traffic_state 内部自己
            # reconcile，并在 `reconciled is not state` 时把迁移结果落盘；传已 reconcile
            # 的 state 会命中幂等快速路径返回同一对象，导致 Xray/订阅已换新 UUID 而
            # state.json 仍停在 pending v2。预刷盘同理要拿到未迁移的原始 state。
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
        flush_user_traffic_best_effort(container, state)
        # Xray 配置、重启与订阅发布是一笔事务：任一步失败都还原 config.json 并重启，
        # 且不落盘 state.json，保持 pending 供下一轮 apply 重试。
        with rollback_proxy_config_on_error(container, reconciled):
            container.write_proxy_config(reconciled, blocked=effective_blocked)
            notify("已完成：重建代理配置")
            container.systemd.reload_or_restart(container.proxy_unit(reconciled))
            notify(f"已完成：重启 {container.proxy_unit(reconciled)}")
            published = publish_subscription_transaction(
                container, reconciled, blocked=effective_blocked, verify=True
            )
        if reconciled is not state:
            store.save_state(reconciled)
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


def resume_skyline_after_reboot(container: ServiceContainer, *, arch: str = "amd64") -> str:
    """Finish the deferred Skyline install once the host runs the upgraded kernel."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        marker = StateStore(container.fs, container.paths).load_host_init_marker()
        if marker is None:
            path = container.paths.host_init_marker_file
            raise StateError(f"未完成服务器初始化：缺少 {path}；请先执行 sudo easy_x init")
        if marker.tcp_acceleration != "skyline" or not container.fs.exists(
            container.paths.kernel_reboot_marker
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
    confirm_takeover: Callable[[DnsRecord, str], bool] | None = None,
    retry_zone_setting: Callable[[str], None] | None = None,
    on_step: Callable[[str], None] | None = None,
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
            container.cloudfront.ensure_cli_version(follow_latest=True, on_step=on_step)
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
            protection_gb = state.cdn_traffic_protection_gb
            if protection_gb is None or protection_gb > DEFAULT_CDN_TRAFFIC_PROTECTION_GB:
                protection_gb = DEFAULT_CDN_TRAFFIC_PROTECTION_GB
            state = replace(
                state,
                aws_acm_certificate_arn=cert_arn,
                aws_cloudfront_distribution_id=distribution.distribution_id,
                aws_cloudfront_domain=distribution.domain_name,
                cdn_traffic_protection_gb=protection_gb,
            )
            # 先落盘再等部署：900s 超时或后续 DNS/规则失败时，state 仍指向本次收敛的分发。
            store.save_state(state)
            container.cloudfront.wait_distribution_deployed(
                key_id, aws_secret_access_key, distribution.distribution_id
            )
            container.cloudfront.ensure_free_plan_subscription(
                key_id,
                aws_secret_access_key,
                distribution_arn=distribution.arn,
                web_acl_arn=distribution.web_acl_arn,
            )
        if spec.cdn_provider != "cloudfront":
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
            verify_public_deployment(container, state)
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
    direct_node_name: str | None = None,
    cf_node_prefix: str | None = None,
) -> SubscriptionPublishResult:
    """Validate a new subscription document and publish it under the write lock."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        store = StateStore(container.fs, container.paths)
        state = store.load_state()
        if not state.deploy_subscription:
            raise ConfigError("本机未部署订阅：需重新安装并选择部署订阅后才能编辑订阅")
        spec = get_topology(state.protocol)
        if direct_node_name is not None:
            if not spec.direct_reality:
                raise ValidationError(f"{state.protocol.value} 不支持直连节点名称")
            effective_direct_node_name: str | None = validate_local_node_name(
                direct_node_name, field_name="direct_node_name"
            )
        else:
            effective_direct_node_name = state.direct_node_name
        if cf_node_prefix is not None:
            if spec.cdn_provider == "none":
                raise ValidationError(f"{state.protocol.value} 不使用 CDN 节点名称")
            effective_cf_node_prefix: str | None = validate_local_node_name(
                cf_node_prefix, field_name="cf_node_prefix"
            )
        else:
            effective_cf_node_prefix = state.cf_node_prefix
        # 派生组名取决于文档里的 cdnGroupName：交给紧接其后的
        # validate_subscription_config 按最终基名判定（它同时还查外部节点与组名冲突），
        # 这里只查前缀与固定边缘域的不变量。
        validate_local_node_conflict(
            direct_node_name=effective_direct_node_name,
            cf_node_prefix=effective_cf_node_prefix,
            cdn_provider=spec.cdn_provider,
            check_group_names=False,
        )
        local_names = tuple(
            name
            for name in (effective_cf_node_prefix, effective_direct_node_name)
            if name is not None
        )
        forbidden_group_names = tuple(
            name for name in (effective_direct_node_name,) if name is not None
        )
        if spec.cdn_provider != "none" and effective_cf_node_prefix is not None:
            # 模式 2/3/4 另渲染 <prefix>-<边缘域>：同名外部节点会让 Mihomo 报重名。
            fixed = tuple(
                name
                for name, _domain in fixed_cdn_endpoints(
                    effective_cf_node_prefix, spec.cdn_provider
                )
            )
            local_names = (*local_names, *fixed)
            forbidden_group_names = (*forbidden_group_names, *fixed)
        config = validate_subscription_config(
            raw,
            local_node_names=local_names,
            cdn_group_forbidden_names=forbidden_group_names,
            cdn_node_prefix=effective_cf_node_prefix,
        )
        updated = reconcile_user_vless_uuids(
            replace(
                state,
                subscription_config=config,
                sub_download_name=(
                    state.sub_download_name
                    if sub_download_name is None
                    else validate_sub_download_name(sub_download_name)
                ),
                direct_node_name=effective_direct_node_name,
                cf_node_prefix=effective_cf_node_prefix,
            )
        )
        try:
            usage = read_traffic_usage(container) if spec.traffic_guard else None
        except StateError:
            # 与 apply_local 对齐：损坏的检查点先隔离，本次按熔断态发布。
            quarantine_traffic_usage(container)
            usage = TrafficUsage(
                1, container.clock.now_utc().strftime("%Y-%m"), 0, 0, 0, True, False
            )
        if usage is not None and not usage.enforced:
            _, result = apply_cdn_traffic_state(
                container, updated, usage, blocked=usage.blocked, verify=True
            )
        else:
            effective_blocked = bool(usage is not None and usage.blocked)
            # 传入旧 state：被删除的用户要在 Xray 重启前把最后的流量入账。
            flush_user_traffic_best_effort(container, state)
            with rollback_proxy_config_on_error(container, updated):
                container.write_proxy_config(updated, blocked=effective_blocked)
                container.systemd.reload_or_restart(container.proxy_unit(updated))
                result = publish_subscription_transaction(
                    container, updated, blocked=effective_blocked, verify=True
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
                state.protocol,
                state.direct_domain,
                state.cf_origin_domain,
                cf_node_domain=state.cf_node_domain,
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


def update_cores(
    container: ServiceContainer,
    *,
    arch: str = "amd64",
    xray_version: str | None = None,
) -> tuple[str, ...]:
    """Install the pinned Caddy release and the latest stable Xray, then restart both."""
    with container.lock.acquire(container.paths.runtime_write_lock):
        state = StateStore(container.fs, container.paths).load_state()
        requested_tag: str | None = None
        if xray_version is not None:
            # 版本格式在建任何文件之前校验：输错版本不应先付一次 Caddy 下载安装。
            requested_tag = normalize_xray_version(xray_version)
        versions = [
            container.core_installer.install_caddy(arch=arch).version,
            container.core_installer.install_xray(arch=arch, version=requested_tag).version,
        ]
        # 非受管重启会换掉 InvocationID：重启前先 best-effort 预刷盘，避免重启后
        # 计数器归零时丢掉重启前那一段还没入账的流量。
        flush_user_traffic_best_effort(container, state)
        # 两个单元都没有 ExecReload，所以这里真的是重启：新二进制的字节才会被进程加载。
        container.systemd.reload_or_restart(container.proxy_unit(state))
        container.systemd.reload_or_restart(CADDY_UNIT)
        return tuple(versions)


def get_status(container: ServiceContainer) -> StatusSummary:
    """Report service health and the masked persisted state without taking the write lock."""
    state = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(state.protocol)
    traffic_usage: TrafficUsage | None = None
    traffic_corrupt = False
    traffic_limit_bytes: int | None = None
    if spec.traffic_guard:
        traffic_limit_bytes = limit_bytes_for(state)
        try:
            traffic_usage = read_traffic_usage(container)
        except StateError:
            # 只读路径不写盘：只标记损坏，隔离与熔断留给 apply / cdn-traffic-sync。
            traffic_corrupt = True
    user_traffic_corrupt = False
    try:
        read_user_traffic(container)
    except StateError:
        # 同口径：只读路径不隔离，重建留给 user-traffic-sync 或 apply。
        user_traffic_corrupt = True
    return StatusSummary(
        protocol=state.protocol,
        proxy_service_active=container.systemd.is_active(container.proxy_unit(state)),
        caddy_service_active=container.systemd.is_active(CADDY_UNIT),
        traffic_usage=traffic_usage,
        masked_state=state.to_json_dict(include_secrets=False),
        skyline_status=(
            container.skyline.status() if state.tcp_acceleration == "skyline" else None
        ),
        traffic_usage_corrupt=traffic_corrupt,
        user_traffic_corrupt=user_traffic_corrupt,
        traffic_limit_bytes=traffic_limit_bytes,
    )


def get_show_info(container: ServiceContainer) -> ShowSummary:
    """Return the subscription endpoints and per-user local node URIs for this deployment."""
    state = StateStore(container.fs, container.paths).load_state()
    spec = get_topology(state.protocol)
    urls: dict[str, str] = {}
    if state.deploy_subscription:
        host = (
            state.cf_node_domain if spec.cdn_provider == "cloudflare" else state.subscription_domain
        )
        if host is None:
            raise ConfigError(f"{state.protocol.value} 缺少订阅域名")
        urls = {
            username: f"https://{host}/subscribe?token={secret.reveal()}"
            for username, secret in sorted(state.subscription_config.allowed_tokens.items())
        }
    if state.user_vless_uuids:
        clients = resolved_xray_clients(state)
    else:
        # pending 迁移态：本机 Xray 仍在用旧的共享 UUID，show 必须与它自洽而不是谎报。
        legacy_uuid = state.vless_uuid
        clients = tuple(
            (username, legacy_uuid) for username in sorted(state.subscription_config.allowed_tokens)
        )
    node_uris: dict[str, tuple[str, ...]] = {}
    for username, node_uuid in clients:
        uris: list[str] = []
        if spec.direct_reality:
            uris.append(build_xray_reality_uri(state, uuid=node_uuid))
        if spec.cdn_provider != "none":
            uris.append(build_xray_cdn_uri(state, uuid=node_uuid))
            if state.deploy_subscription and state.cf_node_prefix is not None:
                uris.extend(
                    build_xray_cdn_uri(
                        state, uuid=node_uuid, server_override=domain, name_override=name
                    )
                    for name, domain in fixed_cdn_endpoints(state.cf_node_prefix, spec.cdn_provider)
                )
        node_uris[username] = tuple(uris)
    return ShowSummary(
        protocol=state.protocol,
        subscription_urls=urls,
        node_uris=node_uris,
        pending_migration=not state.user_vless_uuids,
    )
