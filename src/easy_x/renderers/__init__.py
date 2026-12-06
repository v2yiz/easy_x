"""Pure rendering core: server configs, subscription products and camouflage sites."""

from easy_x.renderers.caddy import CaddyPaths, render_caddyfile, validate_caddyfile
from easy_x.renderers.camouflage import (
    CamouflageArchetype,
    CamouflageSiteBundle,
    render_camouflage_site,
)
from easy_x.renderers.singbox_server import (
    SUPPORTED_SINGBOX_FINGERPRINTS,
    build_mihomo_singbox_cdn_yaml,
    build_mihomo_singbox_reality_yaml,
    build_singbox_cdn_uri,
    build_singbox_client_cdn_outbound,
    build_singbox_client_reality_outbound,
    build_singbox_external_reality_outbound,
    build_singbox_reality_uri,
    parse_singbox_reality_keypair_output,
    partition_singbox_external_nodes,
    render_singbox_server_config,
    validate_singbox_client_config,
    validate_singbox_server_config,
)
from easy_x.renderers.subscription import (
    SubscriptionBundle,
    render_subscription_bundle,
)
from easy_x.renderers.xray_server import (
    RealityKeypair,
    build_mihomo_xray_cdn_yaml,
    build_mihomo_xray_reality_yaml,
    build_xray_cdn_uri,
    build_xray_reality_uri,
    parse_xray_x25519_output,
    render_xray_server_config,
    validate_xray_server_config,
)

__all__ = [
    "CaddyPaths",
    "CamouflageArchetype",
    "CamouflageSiteBundle",
    "RealityKeypair",
    "SUPPORTED_SINGBOX_FINGERPRINTS",
    "SubscriptionBundle",
    "build_mihomo_singbox_cdn_yaml",
    "build_mihomo_singbox_reality_yaml",
    "build_mihomo_xray_cdn_yaml",
    "build_mihomo_xray_reality_yaml",
    "build_singbox_cdn_uri",
    "build_singbox_client_cdn_outbound",
    "build_singbox_client_reality_outbound",
    "build_singbox_external_reality_outbound",
    "build_singbox_reality_uri",
    "build_xray_cdn_uri",
    "build_xray_reality_uri",
    "parse_singbox_reality_keypair_output",
    "parse_xray_x25519_output",
    "partition_singbox_external_nodes",
    "render_caddyfile",
    "render_camouflage_site",
    "render_singbox_server_config",
    "render_subscription_bundle",
    "render_xray_server_config",
    "validate_caddyfile",
    "validate_singbox_client_config",
    "validate_singbox_server_config",
    "validate_xray_server_config",
]
