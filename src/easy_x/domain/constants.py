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

CDN_BACKUP_AUTO_GROUP = "备用-CDN-AUTO"
CDN_BACKUP_AUTO_BALANCE_GROUP = "备用-CDN-AUTO-均衡"
CDN_BACKUP_FIXED_GROUP = "备用-CDN-固定"
CDN_BACKUP_BALANCE_GROUP = "备用-CDN-均衡"

RESERVED_NODE_NAMES: frozenset[str] = frozenset(
    {
        "AUTO",
        CDN_BACKUP_AUTO_GROUP,
        CDN_BACKUP_AUTO_BALANCE_GROUP,
        CDN_BACKUP_FIXED_GROUP,
        CDN_BACKUP_BALANCE_GROUP,
        "CDN-FALLBACK",
        "PROXY",
        "GLOBAL",
        "DIRECT",
        "REJECT",
        "PASS",
    }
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


CDN_OPTIMIZER_PROBE_COUNTRY = "CN"
# 固定优先级顺序：电信 CT、联通 CU、移动 CM。
CDN_OPTIMIZER_CARRIER_ASNS: tuple[int, ...] = (4134, 4837, 9808)
CDN_OPTIMIZER_PROBES_PER_CARRIER = 2
# Globalping 按“探针执行次数”计费，与包数无关，上限 16：一探针 16 包不额外消耗额度，
# 但丢包分辨率从 20% 粒度降到 6.25%，p90/抖动的估计方差也降约 3 倍。
CDN_OPTIMIZER_TCP_PACKETS = 16
CDN_OPTIMIZER_TARGET_PORT = 443
CDN_OPTIMIZER_MAX_LOSS_RATIO = 20.0
CDN_OPTIMIZER_PER_CARRIER_LIMIT = 2
CDN_OPTIMIZER_MIN_SLICED_CANDIDATES = 6
CDN_IP_CACHE_TTL_SECONDS = 24 * 3600
# 以下两项带宽常量为预留槽位：当前 Globalping 适配器不产出实测带宽（bandwidth_mbps=None），
# 实际按纯 Globalping 三维权重（稳定性 0.50 / 延迟 0.35 / TTFB 0.15）计分；后续在适配器层
# 接入实测带宽采集并写入 HttpProbeSample.bandwidth_mbps 后才切换到四维权重
# （0.45/0.30/0.10/0.15）。
CDN_OPTIMIZER_MIN_BANDWIDTH_MBPS = 5.0
CDN_OPTIMIZER_BANDWIDTH_CAP_MBPS = 80.0
CDN_OPTIMIZER_HTTP_PROBE_PATH = "/__easy_x_404_check__"

CLOUDFLARE_IPS_API_URL = "https://api.cloudflare.com/client/v4/ips"
CLOUDFLARE_IPS_V4_TEXT_URL = "https://www.cloudflare.com/ips-v4"
# 每候选 IP 合并跑 TCP Ping（6 额度）+ HTTPS GET（6 额度）= 12 额度：
# 冷启动 30 候选 = 360 额度；常规每轮 24 候选 = 288 额度，3 小时一轮，均稳在 500/小时免费上限内。
CLOUDFLARE_OPTIMIZER_INITIAL_CANDIDATES = 30
CLOUDFLARE_OPTIMIZER_REGULAR_CANDIDATES = 24
CLOUDFLARE_OPTIMIZER_INITIAL_PRECHECK = 45
CLOUDFLARE_OPTIMIZER_REGULAR_PRECHECK = 36
# 只排 162.158.0.0/16 这一半：官方列表里它与另一半同属一个 /15，而另一半含着
# T3 种子段（合法入站边缘），跟着排掉会误杀；这个 /16 主要用于回源 egress。
CLOUDFLARE_EXCLUDED_EGRESS_CIDRS: tuple[str, ...] = ("162.158.0.0/16",)
# 三档已知优选种子段（均须与官方 /client/v4/ips 求交集后才参与抽样）：
# T1 小而精经典段，T2 主力入站大段，T3 补充探索段（经本机 TLS+H2 预检后才送测）。
CLOUDFLARE_PREFERRED_CIDRS: tuple[tuple[str, str], ...] = (
    ("103.21.244.0/22", "T1"),
    ("103.22.200.0/22", "T1"),
    ("103.31.4.0/22", "T1"),
    ("188.114.96.0/20", "T1"),
    ("190.93.240.0/20", "T1"),
    ("173.245.48.0/20", "T1"),
    ("131.0.72.0/22", "T1"),
    ("197.234.240.0/22", "T1"),
    ("104.16.0.0/16", "T2"),
    ("104.17.0.0/16", "T2"),
    ("104.18.0.0/16", "T2"),
    ("104.19.0.0/16", "T2"),
    ("104.20.0.0/16", "T2"),
    ("104.21.0.0/16", "T2"),
    ("104.22.0.0/16", "T2"),
    ("104.24.0.0/16", "T2"),
    ("104.25.0.0/16", "T2"),
    ("104.26.0.0/16", "T2"),
    ("104.27.0.0/16", "T2"),
    ("172.64.0.0/16", "T2"),
    ("172.67.0.0/16", "T2"),
    ("162.159.128.0/17", "T3"),
    ("108.162.192.0/18", "T3"),
    ("141.101.64.0/18", "T3"),
    ("198.41.128.0/17", "T3"),
)
# 模式 3 固化的 6 个大厂 Cloudflare 边缘接入域（零 Globalping 额度，不参与官方段交集，放进独立手动组
# 备用-CDN-固定）：涵盖 2 个独立企业/BYOIP 段（23.227.38.x、208.103.161.x，不在公开 ips-v4 内）与
# 4 组互不重叠的官方边缘段（104.18 / 104.16 / 104.19，以及 time.is 同时解析的 104.26 与 172.67）。
CLOUDFLARE_FIXED_EDGE_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("Shopify", "shops.myshopify.com"),
    ("Notion", "www.notion.so"),
    ("Visa-SG", "www.visa.com.sg"),
    ("Canva", "www.canva.com"),
    ("DigitalOcean", "www.digitalocean.com"),
    ("TimeIS", "time.is"),
)

GLOBALPING_API_BASE_URL = "https://api.globalping.io/v1"
GLOBALPING_MAX_PROBES_PER_MEASUREMENT = 500

SKYLINE_REPO_URL = "https://github.com/CYBERVERSE-Research/skyline-speeder"
SKYLINE_LATEST_RELEASE_URL = f"{SKYLINE_REPO_URL}/releases/latest"
SKYLINE_RELEASE_BASE = f"{SKYLINE_REPO_URL}/releases/download"
SKYLINE_MINIMUM_KERNEL_VERSION = "6.12"
# 预编译包在 AlmaLinux 9 上构建（glibc 2.34），低于此版本的主机改从源码编译。
SKYLINE_MINIMUM_GLIBC = (2, 34)
SKYLINE_CONGESTION_CONTROL = "skyline_cc"
