"""Gcore origin allowlist refresh: fetch the official CIDRs and reload the nftables set.

The persisted JSON and the kernel set are only replaced after a complete, validated
download; any failure keeps both the previous snapshot and the live set untouched.
"""

import ipaddress
import json
from collections.abc import Mapping

from easy_x.domain.constants import (
    GCORE_ORIGIN_NFT_SET,
    GCORE_ORIGIN_NFT_TABLE,
    GCORE_PUBLIC_NET_LIST_URL,
)
from easy_x.domain.errors import EasyXError
from easy_x.workflows.container import ServiceContainer

_ORIGIN_SCHEMA_VERSION = 1


def read_gcore_origin_cidrs(container: ServiceContainer) -> tuple[str, ...]:
    """Read the persisted origin CIDR list, or an empty tuple when it is unusable."""
    path = container.paths.gcore_origin_ips_file
    if not container.fs.exists(path):
        return ()
    try:
        document: object = json.loads(container.fs.read_text(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return ()
    raw = document.get("ipv4_cidrs") if isinstance(document, Mapping) else None
    if not isinstance(raw, list):
        return ()
    cidrs: list[str] = []
    for entry in raw:
        try:
            cidrs.append(str(ipaddress.IPv4Network(str(entry), strict=False)))
        except ValueError:
            continue
    return tuple(cidrs)


def refresh_gcore_origin_cidrs(container: ServiceContainer) -> tuple[str, ...]:
    """Fetch, validate and atomically load the origin allowlist, then persist it.

    The JSON snapshot is written only after ``nft`` accepted the whole ruleset, so a
    failed fetch, an empty list or a rejected script never clears the live set.
    """
    try:
        snapshot = container.gcore.fetch_origin_ip_list()
        cidrs = tuple(snapshot.ipv4_cidrs)
        container.origin_ip_set.apply_origin_cidrs(
            GCORE_ORIGIN_NFT_TABLE, GCORE_ORIGIN_NFT_SET, cidrs
        )
    except (EasyXError, OSError) as exc:
        existing = read_gcore_origin_cidrs(container)
        return (
            f"刷新 Gcore 回源 IP 清单失败（{exc}），已保留现有 {len(existing)} 条 CIDR 集合",
        )
    payload = json.dumps(
        {
            "schema_version": _ORIGIN_SCHEMA_VERSION,
            "updated_at_utc": snapshot.fetched_at_utc,
            "source_url": GCORE_PUBLIC_NET_LIST_URL,
            "ipv4_cidrs": list(cidrs),
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    container.fs.write_atomic(
        container.paths.gcore_origin_ips_file, (payload + "\n").encode("utf-8"), mode=0o600
    )
    return ()


def apply_gcore_origin_snapshot(container: ServiceContainer) -> None:
    """Reload the last good nftables ruleset; used by the boot-time oneshot unit."""
    container.origin_ip_set.apply_snapshot_file(container.paths.gcore_origin_nft_file)
