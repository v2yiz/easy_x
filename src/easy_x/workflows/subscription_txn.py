"""Subscription publish transaction: snapshot, render, validate, publish, reload, verify."""

import contextlib
from dataclasses import dataclass
from pathlib import Path

from easy_x.domain.errors import EasyXError
from easy_x.domain.models import State
from easy_x.renderers import render_caddyfile, render_subscription_bundle, validate_caddyfile
from easy_x.workflows.container import CADDY_UNIT, ServiceContainer
from easy_x.workflows.state_store import StateStore
from easy_x.workflows.verification import verify_local_deployment

_SUBSCRIPTION_FILES: tuple[str, ...] = (
    "base64.txt",
    "base64-all.txt",
    "mihomo.yaml",
    "mihomo-all.yaml",
    "mihomo-ios.yaml",
    "mihomo-ios-all.yaml",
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
    reload_caddy: bool = True,
) -> SubscriptionPublishResult:
    """Publish every subscription product and the Caddyfile as one reversible transaction."""
    paths = container.paths
    fs = container.fs
    subscription_dir = paths.subscription_dir
    caddy_snapshot = fs.read_bytes(paths.caddy_config) if fs.exists(paths.caddy_config) else None
    stale: dict[str, bytes | None] = {
        name: fs.read_bytes(subscription_dir / name) if fs.exists(subscription_dir / name) else None
        for name in _SUBSCRIPTION_FILES
    }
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
        if reload_caddy:
            container.systemd.reload_or_restart(CADDY_UNIT)
        if verify:
            verify_local_deployment(container, state, blocked=blocked)
    except BaseException:
        _restore(container, paths.caddy_config, caddy_snapshot)
        for name, snapshot in stale.items():
            _restore(container, subscription_dir / name, snapshot)
        with contextlib.suppress(EasyXError):
            container.systemd.reload_or_restart(CADDY_UNIT)
        raise
    return SubscriptionPublishResult(written_files=tuple(sorted(bundle.files)))


def _restore(container: ServiceContainer, path: Path, snapshot: bytes | None) -> None:
    if snapshot is None:
        container.fs.remove(path)
    else:
        container.fs.write_atomic(path, snapshot, mode=0o600)
