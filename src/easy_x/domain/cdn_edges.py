"""The fixed CDN edge domains modes 2, 3 and 4 bake into every subscription product."""

from easy_x.domain.constants import (
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFRONT_FIXED_EDGE_ENDPOINTS,
)
from easy_x.domain.errors import ConfigError
from easy_x.domain.topology import CdnProvider


def fixed_cdn_endpoints(prefix: str, provider: CdnProvider) -> tuple[tuple[str, str], ...]:
    """The fixed ``(node_name, domain)`` CDN edge endpoints baked into CDN modes."""
    if provider == "cloudflare":
        endpoints = CLOUDFLARE_FIXED_EDGE_ENDPOINTS
    elif provider == "cloudfront":
        endpoints = CLOUDFRONT_FIXED_EDGE_ENDPOINTS
    else:
        raise ConfigError(f"不支持固定边缘域池的 CDN 提供方：{provider}")
    return tuple((f"{prefix}-{suffix}", domain) for suffix, domain in endpoints)


# 两个代理组的组名都是 `<CDN 名称>-<类型>`；自定义 cdnGroupName 里若已带类型关键词，
# 先剥掉再拼标准后缀，免得出现「均载-负载均衡」这种双重命名。
_CDN_GROUP_TYPE_KEYWORDS = ("负载均衡", "自动选优", "负载", "均载", "自动", "auto")


def cdn_group_names(prefix: str, custom: str | None) -> tuple[str, str]:
    """``(负载均衡组, 自动选优组)`` — both inherit the CDN name."""
    fallback = prefix.strip() or prefix
    base = (custom or "").strip() or fallback
    seen: set[str] = set()
    while True:
        trimmed = base.rstrip(" -_·|/") or fallback
        if trimmed in seen:
            # 多关键词基名互剥会回到已处理过的状态：立即收手，不再循环。
            return f"{trimmed}-负载均衡", f"{trimmed}-自动选优"
        seen.add(trimmed)
        lowered = trimmed.lower()
        for keyword in _CDN_GROUP_TYPE_KEYWORDS:
            if not lowered.endswith(keyword):
                continue
            head = trimmed[: len(trimmed) - len(keyword)]
            # 英文关键词要求前置分隔符，避免把 MyAuto 截成 My。
            if keyword.isascii() and head and head[-1] not in " -_·|/":
                continue
            break
        else:
            return f"{trimmed}-负载均衡", f"{trimmed}-自动选优"
        candidate = head.rstrip(" -_·|/") or fallback
        if candidate == base:
            # 基名就是个纯关键词（如前缀叫「均载」）：不再剥，直接用它。
            return f"{trimmed}-负载均衡", f"{trimmed}-自动选优"
        base = candidate
