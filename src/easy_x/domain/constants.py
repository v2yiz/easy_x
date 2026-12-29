"""Single source of truth for security constants, ports and pinned core releases."""

import re
from collections.abc import Mapping

STATE_SCHEMA_VERSION = 3
INSTALL_PROGRESS_SCHEMA_VERSION = 1
HOST_INIT_SCHEMA_VERSION = 1
USER_TRAFFIC_SCHEMA_VERSION = 1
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
PORT_LOCAL_XRAY_API = 10085

# 对应 CloudFront Flat-Rate Free 套餐（每月 100 GB 基准流量、无超额计费）；
# 100 GiB（约 107.4 GB）作为本机月度下行字节软上限保护。
DEFAULT_CDN_TRAFFIC_PROTECTION_GB = 100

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

# IPv6 侧同名单（4 条）：`::/128` 未指定地址、`::1/128` 回环、`fc00::/7` ULA、
# `fe80::/10` 链路本地。
# 刻意不含 IPv4-mapped（4-in-6）段：Xray 会把 4-in-6 字面量先解映射成 IPv4，再按
# IPv4 的 /32 上限解析（`common/net/address.go` 的 `IPAddress()` 把 family 改成 IPv4、
# `maxPrefix=32`，`common/geodata/rule_parser.go` 的 `parseCIDR` 随后报
# `CIDR prefix length 96 exceeds max 32`）。把该段写进 `routing.rules[].ip` 会让
# `xray run -test` 拒绝整份配置，所有模式的启动校验一并失败。
# 不写该段也不留 SSRF 缺口：IPv6 里内嵌 IPv4 的映射字面量（例如链路本地元数据地址
# 169.254.169.254 的 4-in-6 写法）在解析阶段就变成 `169.254.169.254`，已被
# `PRIVATE_IPV4_CIDRS` 的 `169.254.0.0/16` 覆盖。
# `100::/64`（discard-only）、`2001:db8::/32`（文档段）、`ff00::/8`（多播）不入表：
# 三者都不可能被 freedom 出站以 TCP 拨通，列进去只增加配置噪声。
PRIVATE_IPV6_CIDRS: tuple[str, ...] = (
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

RESERVED_NODE_NAMES: frozenset[str] = frozenset(
    {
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
NODE_FP_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
REALITY_SHORT_ID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){1,8}\Z")
SUB_DOWNLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
REALITY_PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}=?\Z")

XRAY_RELEASE_BASE = "https://github.com/XTLS/Xray-core/releases/download"
XRAY_RELEASE_API_BASE = "https://api.github.com/repos/XTLS/Xray-core/releases"
XRAY_LATEST_RELEASE_API_URL = f"{XRAY_RELEASE_API_BASE}/latest"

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

# 模式 3 自动安装官方 AWS CLI v2：脚本与其签名同源，公钥钉死在仓库内嵌的 armored 公钥上。
AWS_CLI_MIN_VERSION = (2, 36, 12)
AWS_CLI_INSTALL_SCRIPT_URL = "https://awscli.amazonaws.com/v2/install.sh"
AWS_CLI_INSTALL_SCRIPT_SIG_URL = f"{AWS_CLI_INSTALL_SCRIPT_URL}.sig"
# 带空格写入：运行时去掉空格再与 gpg 报告的指纹比较，连续十六进制串在日志里会被改写。
AWS_CLI_PGP_FINGERPRINT = "FB5D B77F D5C1 18B8 0511 ADA8 A631 0ACC 4672 475C"

ZABBLY_KEY_URL = "https://pkgs.zabbly.com/key.asc"
ZABBLY_KEY_FINGERPRINT = "4EFC590696CB15B87C73A3AD82CC8797C838DCFD"
ZABBLY_REPOSITORY_URL = "https://pkgs.zabbly.com/kernel/stable"
ZABBLY_SUPPORTED_CODENAMES: frozenset[str] = frozenset(
    {"bookworm", "trixie", "jammy", "noble", "resolute"}
)

# 模式 2 / 模式 4 固化的 6 个大厂 Cloudflare 边缘接入域（不参与官方段交集）：
# 收进隐藏组 `<cf_node_prefix>-自动选优`（url-test 自动选最快），由 cdnGroupName 定基名。
# 涵盖 2 个独立企业/BYOIP 段（23.227.38.x、208.103.161.x，不在公开 ips-v4 内）与
# 4 组互不重叠的官方边缘段（104.18 / 104.16 / 104.19，以及 time.is 同时解析的 104.26 与 172.67）。
CLOUDFLARE_FIXED_EDGE_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("Shopify", "shops.myshopify.com"),
    ("Notion", "www.notion.so"),
    ("Visa-SG", "www.visa.com.sg"),
    ("Canva", "www.canva.com"),
    ("DigitalOcean", "www.digitalocean.com"),
    ("TimeIS", "time.is"),
)

# 模式 2（cloudflare）源站 443 仅放行 Cloudflare 官方回源 IPv4 段（15 条，口径：
# https://www.cloudflare.com/ips-v4）。
# 收敛顺序固定为“先加后删”：ufw allow from <cidr> to any port 443 命中已有规则时打印
# `Skipping inserting existing rule` 并返回 0（幂等不堆叠），因此切勿“优化”成先删后加，
# 否则在中途失败或并发请求窗口内会把 443 彻底断流。
CLOUDFLARE_ORIGIN_IPV4_CIDRS: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

# 模式 3 固化的 6 个 AWS 官方 CloudFront 边缘接入域：
# 收进隐藏组 `<cf_node_prefix>-自动选优`（url-test 自动选最快），与模式 2/4 一致，
# 由 cdnGroupName 定基名。
# 标签与模式 2/4 的 Cloudflare 池一致，只写域名语义，不再重复厂商标记
# （节点名是 `<cf_node_prefix>-<标签>`，前缀本身常已带 🇺🇸AWS 这类标记）。
# 全部为 AWS 自有基础设施域名；2026-12 人工核对 A 记录均落入 AWS 官方 ip-ranges.json
# （service=CLOUDFRONT）前缀内且 6 域间不共享 /16（GeoDNS 解析结果会随调度变化，非长期不变量）。
CLOUDFRONT_FIXED_EDGE_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("Static", "d1.awsstatic.com"),
    ("Assets", "d0.awsstatic.com"),
    ("Edge", "l0.awsstatic.com"),
    ("Docs", "docs.aws.amazon.com"),
    ("CLI", "awscli.amazonaws.com"),
    ("IP-Ranges", "d7uri8nf7uskq.cloudfront.net"),
)

SKYLINE_REPO_URL = "https://github.com/CYBERVERSE-Research/skyline-speeder"
SKYLINE_LATEST_RELEASE_URL = f"{SKYLINE_REPO_URL}/releases/latest"
SKYLINE_RELEASE_BASE = f"{SKYLINE_REPO_URL}/releases/download"
SKYLINE_MINIMUM_KERNEL_VERSION = "6.12"
# 预编译包在 AlmaLinux 9 上构建（glibc 2.34），低于此版本的主机改从源码编译。
SKYLINE_MINIMUM_GLIBC = (2, 34)
SKYLINE_CONGESTION_CONTROL = "skyline_cc"
