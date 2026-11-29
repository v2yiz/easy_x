"""Single source of truth for security constants, ports and pinned core releases."""

import re
from collections.abc import Mapping

STATE_SCHEMA_VERSION = 2
INSTALL_PROGRESS_SCHEMA_VERSION = 1

ORIGIN_KEY_HEADER = "X-Easy-X-Origin-Key"
CF_MANAGED_COMMENT = "easy_x-managed"
CF_MANAGED_TAG_VALUE = "true"

CERTBOT_LINEAGE_DIRECT = "easy_x"
CERTBOT_LINEAGE_CDN = "easy_x-cdn"

PORT_PUBLIC_HTTPS = 443
PORT_LOCAL_CDN_BACKEND = 10086
PORT_LOCAL_REALITY_CAMOUFLAGE = 9443
DEFAULT_SSH_PORT = 22222

DEFAULT_CDN_TRAFFIC_PROTECTION_GB = 985

PRIVATE_IPV4_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "192.88.99.0/24",
)

RESERVED_NODE_NAMES: frozenset[str] = frozenset(
    {"AUTO", "CDN-AUTO", "CDN-FALLBACK", "PROXY", "GLOBAL", "DIRECT", "REJECT", "PASS"}
)

CF_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,512}\Z")
CERTBOT_LINEAGE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
TOKEN_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._~-]{7,127}\Z")
UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\Z")
VLESS_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]\Z")
REALITY_SHORT_ID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){1,8}\Z")
SUB_DOWNLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
MIERU_USERNAME_RE = re.compile(r"^[A-Za-z0-9._~-]{1,64}\Z")
MIERU_PASSWORD_RE = re.compile(r"^[A-Za-z0-9._~-]{8,64}\Z")
MIERU_PORT_RANGE_RE = re.compile(r"^([0-9]+)-([0-9]+)\Z")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}\Z")
REALITY_PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}=?\Z")

XRAY_RELEASE_BASE = "https://github.com/XTLS/Xray-core/releases/download"
XRAY_LATEST_RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/latest"

CADDY_RELEASE_BASE = "https://github.com/caddyserver/caddy/releases/download"
CADDY_VERSION = "2.11.9"
CADDY_SHA512: Mapping[str, str] = {
    "amd64": (
        "0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58a"
        "e60b6b12e44327705287059c775bca5782e8ee85ea7edd75"
    ),
    "arm64": (
        "9e5e76d7888542924de2c25353ae87c5f77e2a22c5b1198633cae13688922282e05383d142599205"
        "c88d8d80eee5e967d291214d7abce4835329a191b20dd6e0"
    ),
}

ZABBLY_KEY_URL = "https://pkgs.zabbly.com/key.asc"
ZABBLY_KEY_FINGERPRINT = "4EFC590696CB15B87C73A3AD82CC8797C838DCFD"
ZABBLY_REPOSITORY_URL = "https://pkgs.zabbly.com/kernel/stable"
ZABBLY_SUPPORTED_CODENAMES: frozenset[str] = frozenset(
    {"bookworm", "trixie", "jammy", "noble", "resolute"}
)

SKYLINE_VERSION = "v0.5.1"
SKYLINE_COMMIT = "3b371629831da9823503ef303ba2028b40ba208a"
SKYLINE_SOURCE_SHA256 = "7ae2a724f802e35dced7e61f0f51aa2449944fff8955222e02971e4b21174d44"
SKYLINE_ARTIFACT_SHA256 = "7bf33c0a814ad6a7e40b11fe5819cd822db10fad1f882587c6da5023ac678858"
SKYLINE_MINIMUM_KERNEL_VERSION = "6.12"
SKYLINE_SOURCE_URL = (
    f"https://codeload.github.com/CYBERVERSE-Research/skyline-speeder/tar.gz/{SKYLINE_COMMIT}"
)
SKYLINE_PREBUILT_URL = (
    f"https://github.com/CYBERVERSE-Research/skyline-speeder/releases/download/"
    f"{SKYLINE_VERSION}/skyline-speeder-{SKYLINE_VERSION}-x86_64.tar.gz"
)
SKYLINE_CONGESTION_CONTROL = "skyline_cc"
