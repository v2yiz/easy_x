"""Subscription publish transaction: snapshot, render, validate, publish, reload, verify."""

import contextlib
from dataclasses import dataclass
from pathlib import Path

from easy_x.domain.errors import EasyXError
from easy_x.domain.models import State
from easy_x.renderers import (
    SubscriptionBundle,
    render_caddyfile,
    render_subscription_bundle,
    validate_caddyfile,
)
from easy_x.workflows._common import reload_caddy
from easy_x.workflows.container import ServiceContainer
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.verification import verify_local_deployment

_SUBSCRIPTION_FILES: tuple[str, ...] = (
    "base64.txt",
    "base64-all.txt",
    "mihomo.yaml",
    "mihomo-all.yaml",
)
# sing-box 订阅已下线：这两个文件只会在旧版本机残留里存在，发布验收成功后删掉。
_LEGACY_FILES: tuple[str, ...] = ("singbox.json", "singbox-all.json")


@dataclass(frozen=True)
class SubscriptionPublishResult:
    """Published subscription products and non-fatal rendering warnings."""

    written_files: tuple[str, ...]
    warnings: tuple[str, ...] = ()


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
        bundle = render_subscription_bundle(state, mihomo_template=mihomo_template)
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
        # 只有真的热加载过才需要撤销热加载。`reload_caddyfile=False` 的调用方（install
        # 首次发布）此刻还没启动过 Caddy：`reload_caddy` 会把 not active 的 Caddy
        # `enable --now` 起来，等于把一次回滚变成“启动一个跑旧配置的服务”。
        if reload_caddyfile:
            with contextlib.suppress(EasyXError):
                reload_caddy(container)
        raise
    # 收尾删除放在事务区外：删除旧文件失败不得回滚已经验收通过的新配置，
    # 且这些文件不在 stale 快照里，回滚也无法把它们还原。
    # 遗留文件不进快照/回滚集合：删它们不是事务的一部分，回滚不应让它们复活。
    for name in _LEGACY_FILES:
        fs.remove(subscription_dir / name)
    return SubscriptionPublishResult(written_files=tuple(sorted(bundle.files)))


def _restore(container: ServiceContainer, path: Path, snapshot: bytes | None) -> None:
    if snapshot is None:
        container.fs.remove(path)
    else:
        container.fs.write_atomic(path, snapshot, mode=0o600)
