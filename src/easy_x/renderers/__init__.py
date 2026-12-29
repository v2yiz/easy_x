"""Pure rendering core: server configs, subscription products and camouflage sites."""

from easy_x.renderers.caddy import CaddyPaths, render_caddyfile, validate_caddyfile
from easy_x.renderers.camouflage import (
    CamouflageArchetype,
    CamouflageSiteBundle,
    render_camouflage_site,
)
from easy_x.renderers.subscription import (
    SubscriptionBundle,
    render_subscription_bundle,
    render_user_subscription_bundles,
)
from easy_x.renderers.xray_server import (
    RealityKeypair,
    build_mihomo_xray_cdn_yaml,
    build_mihomo_xray_reality_yaml,
    build_xray_cdn_uri,
    build_xray_reality_uri,
    parse_xray_x25519_output,
    render_xray_server_config,
    resolved_xray_clients,
    validate_xray_server_config,
)

__all__ = [
    "CaddyPaths",
    "CamouflageArchetype",
    "CamouflageSiteBundle",
    "RealityKeypair",
    "SubscriptionBundle",
    "build_mihomo_xray_cdn_yaml",
    "build_mihomo_xray_reality_yaml",
    "build_xray_cdn_uri",
    "build_xray_reality_uri",
    "parse_xray_x25519_output",
    "render_caddyfile",
    "render_camouflage_site",
    "render_subscription_bundle",
    "render_user_subscription_bundles",
    "render_xray_server_config",
    "resolved_xray_clients",
    "validate_caddyfile",
    "validate_xray_server_config",
]
