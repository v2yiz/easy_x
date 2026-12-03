"""Subscription publish transaction: snapshot, render, validate, publish, reload, verify."""

import contextlib
from dataclasses import dataclass
from pathlib import Path

from easy_x.domain.errors import EasyXError
from easy_x.domain.models import State
from easy_x.domain.topology import get_topology
from easy_x.renderers import (
    SubscriptionBundle,
    render_caddyfile,
    render_subscription_bundle,
    validate_caddyfile,
)
from easy_x.workflows._common import reload_caddy
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.gcore_ips import load_gcore_cdn_endpoints
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.verification import verify_local_deployment

_SUBSCRIPTION_FILES: tuple[str, ...] = (
    "base64.txt",
    "base64-all.txt",
    "mihomo.yaml",
    "mihomo-all.yaml",
)


@dataclass(frozen=True)
class SubscriptionPublishResult:
    """Published subscription products."""

    written_files: tuple[str, ...]


def publish_subscription_transaction(
    container: ServiceContainer,
    state: State,
    *,
    blocked: bool = False,
    subscription_ok: bool = True,
    verify: bool = True,
    reload_caddyfile: bool = True,
) -> SubscriptionPublishResult:
    """Publish every subscription product and the Caddyfile as one reversible transaction.

    ``state.deploy_subscription=False`` 的节点不发布任何订阅产物，只重建 Caddyfile，
    并清掉上一次留下的订阅文件。
    """
    paths = container.paths
    fs = container.fs
    subscription_dir = paths.subscription_dir
    caddy_snapshot = fs.read_bytes(paths.caddy_config) if fs.exists(paths.caddy_config) else None
    stale: dict[str, bytes | None] = {
        name: fs.read_bytes(subscription_dir / name) if fs.exists(subscription_dir / name) else None
        for name in _SUBSCRIPTION_FILES
    }
    bundle = SubscriptionBundle(files={})
    if state.deploy_subscription:
        store = StateStore(container.fs, container.paths)
        mihomo_template = store.load_template_text(container.templates_dir, "mihomo.yaml")
        cdn_endpoints: tuple[tuple[str, str], ...] = ()
        if get_topology(state.protocol).cdn_provider == "gcore":
            cdn_endpoints = load_gcore_cdn_endpoints(container, state)
        bundle = render_subscription_bundle(
            state, mihomo_template=mihomo_template, cdn_endpoints=cdn_endpoints
        )
    caddyfile = render_caddyfile(
        state, container.caddy_paths(state), blocked=blocked, subscription_ok=subscription_ok
    )
    validate_caddyfile(caddyfile, state=state, blocked=blocked, subscription_ok=subscription_ok)
    try:
        for name in _SUBSCRIPTION_FILES:
            content = bundle.files.get(name)
            target = subscription_dir / name
            if content is None:
                fs.remove(target)
            else:
                fs.write_atomic(target, content, mode=0o600)
        fs.write_atomic(paths.caddy_config, caddyfile.encode("utf-8"), mode=0o600)
        if reload_caddyfile:
            reload_caddy(container)
        if verify:
            verify_local_deployment(container, state, blocked=blocked)
    except BaseException:
        _restore(container, paths.caddy_config, caddy_snapshot)
        for name, snapshot in stale.items():
            _restore(container, subscription_dir / name, snapshot)
        with contextlib.suppress(EasyXError):
            reload_caddy(container)
        raise
    return SubscriptionPublishResult(written_files=tuple(sorted(bundle.files)))


def republish_gcore_subscription(
    container: ServiceContainer,
    state: State,
    *,
    has_entries: bool,
    blocked: bool = False,
    verify: bool = True,
    reload_caddyfile: bool = True,
) -> tuple[str, ...]:
    """Re-render subscription products after the Gcore preferred-IP cache changed.

    ``blocked`` 必须由调用方按流量检查点传入：熔断期间重发订阅不能把 Caddy 改回放行。
    """
    if not state.deploy_subscription or not has_entries:
        return ()
    return publish_subscription_transaction(
        container, state, blocked=blocked, verify=verify, reload_caddyfile=reload_caddyfile
    ).written_files


def _restore(container: ServiceContainer, path: Path, snapshot: bytes | None) -> None:
    if snapshot is None:
        container.fs.remove(path)
    else:
        container.fs.write_atomic(path, snapshot, mode=0o600)
