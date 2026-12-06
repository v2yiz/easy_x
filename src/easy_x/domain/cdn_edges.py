"""The fixed Cloudflare edge domains mode 3 bakes into every subscription product."""

from easy_x.domain.constants import CLOUDFLARE_FIXED_EDGE_ENDPOINTS


def fixed_cdn_endpoints(prefix: str) -> tuple[tuple[str, str], ...]:
    """The fixed ``(node_name, domain)`` Cloudflare edge endpoints baked into mode 3."""
    return tuple(
        (f"{prefix}-{suffix}", domain) for suffix, domain in CLOUDFLARE_FIXED_EDGE_ENDPOINTS
    )
