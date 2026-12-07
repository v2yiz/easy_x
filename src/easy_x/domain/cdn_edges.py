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
