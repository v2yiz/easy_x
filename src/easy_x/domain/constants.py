"""Single source of truth for security constants, ports and pinned core releases."""

import re
from collections.abc import Mapping

STATE_SCHEMA_VERSION = 2
INSTALL_PROGRESS_SCHEMA_VERSION = 1
HOST_INIT_SCHEMA_VERSION = 1
TCP_ACCELERATION_MODES = ("skyline", "bbr", "default")

ORIGIN_KEY_HEADER = "X-Easy-X-Origin-Key"
CF_MANAGED_COMMENT = "easy_x-managed"
CF_MANAGED_TAG_VALUE = "true"
CF_OWNED_COMMENT_PREFIX = "easy_x"

CERTBOT_LINEAGE_DIRECT = "easy_x"
CERTBOT_LINEAGE_CDN = "easy_x-cdn"

PORT_PUBLIC_HTTPS = 443
PORT_LOCAL_CDN_BACKEND = 10086
PORT_LOCAL_REALITY_CAMOUFLAGE = 9443

DEFAULT_CDN_TRAFFIC_PROTECTION_GB = 985
# Gcore 的 1 GB = 10^9 字节，免费 1 TB = 10^12 字节 ≈ 931.3 GiB；911 GiB 约占 97.8%。
DEFAULT_GCORE_TRAFFIC_PROTECTION_GB = 911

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
REALITY_PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}=?\Z")

_ASCII_TOKEN_PATTERN = r"[!-~]{16,512}"
GCORE_TOKEN_RE = re.compile(_ASCII_TOKEN_PATTERN)
GLOBALPING_TOKEN_RE = re.compile(_ASCII_TOKEN_PATTERN)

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

GCORE_API_BASE_URL = "https://api.gcore.com"
GCORE_PUBLIC_NET_LIST_URL = f"{GCORE_API_BASE_URL}/cdn/public-net-list"
GCORE_PUBLIC_IP_LIST_URL = f"{GCORE_API_BASE_URL}/cdn/public-ip-list"
GCORE_GEOFEED_URL = "https://geofeed.gcore.lu/IP-Range.csv"
GCORE_ACME_NS_RECORDS: tuple[str, ...] = ("ns1.gcorelabs.net", "ns2.gcdn.services")
# purge-cloud 靠这些后缀判定“这个 Zone 曾被 Gcore 托管”；账号可能有其它 NS 组合。
GCORE_NS_DOMAIN_SUFFIXES: tuple[str, ...] = ("gcorelabs.net", "gcdn.services", "gcore.com")
GCORE_PROPAGATION_MAX_ATTEMPTS = 180
# 进度回调节流：每 30 秒一条（10s 轮询 × 3），避免 30 分钟刷出 180 行
GCORE_PROPAGATION_PROGRESS_INTERVAL_SECONDS = 30.0
GCORE_PROPAGATION_INTERVAL_SECONDS = 10.0
GCORE_EDGE_CERT_REISSUE_LIMIT = 1

# 东亚 5 POP：刻意不含新加坡，优选只从中国大陆三网探针可达的东亚边缘取点。
GCORE_OPTIMIZER_POPS: frozenset[str] = frozenset({"ICN", "HK", "TYO", "OSA", "SEL"})
GCORE_OPTIMIZER_PROBE_COUNTRY = "CN"
# 固定优先级顺序：电信 CT、联通 CU、移动 CM。
GCORE_OPTIMIZER_CARRIER_ASNS: tuple[int, ...] = (4134, 4837, 9808)
GCORE_OPTIMIZER_PROBES_PER_CARRIER = 2
GCORE_OPTIMIZER_TCP_PACKETS = 5
GCORE_OPTIMIZER_TARGET_PORT = 443
GCORE_OPTIMIZER_MAX_LOSS_RATIO = 20.0
GCORE_OPTIMIZER_PER_CARRIER_LIMIT = 2
GCORE_OPTIMIZER_DEFAULT_MAX_CANDIDATES = 24
GCORE_OPTIMIZER_MIN_SLICED_CANDIDATES = 6
GCORE_IP_CACHE_TTL_SECONDS = 24 * 3600

GLOBALPING_API_BASE_URL = "https://api.globalping.io/v1"
GLOBALPING_HOURLY_CREDIT_LIMIT = 500
GLOBALPING_MAX_PROBES_PER_MEASUREMENT = 500

SKYLINE_REPO_URL = "https://github.com/CYBERVERSE-Research/skyline-speeder"
SKYLINE_LATEST_RELEASE_URL = f"{SKYLINE_REPO_URL}/releases/latest"
SKYLINE_RELEASE_BASE = f"{SKYLINE_REPO_URL}/releases/download"
SKYLINE_MINIMUM_KERNEL_VERSION = "6.12"
# 预编译包在 AlmaLinux 9 上构建（glibc 2.34），低于此版本的主机改从源码编译。
SKYLINE_MINIMUM_GLIBC = (2, 34)
SKYLINE_CONGESTION_CONTROL = "skyline_cc"
