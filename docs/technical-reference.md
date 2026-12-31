# 系统架构与技术参考

本文档说明 `easy_x` 的四模式网络拓扑、安全边界、订阅事务、主机初始化生命周期、流量保护、用户级流量计量与代码分层。

## 1. 四模式拓扑总览

`easy_x` 由单一能力矩阵 `TOPOLOGIES`（[topology.py](../src/easy_x/domain/topology.py)）驱动四种部署模式，全模式统一采用最新稳定版 Xray-Core 作为代理核心，共用同一套安装状态机、订阅事务引擎与回滚框架。

| 特性 | 模式 1 (`reality`) | 模式 2 (`cloudflare`) | 模式 3 (`reality-cloudfront`) | 模式 4 (`reality-cloudflare`) |
| :--- | :--- | :--- | :--- | :--- |
| **代理核心** | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） |
| **CDN 提供方** | — | Cloudflare 橙云 | AWS CloudFront | Cloudflare 橙云 |
| **直连 Reality** | TCP `443` | — | TCP `443` | TCP `443` |
| **CDN 传输协议** | — | VLESS XHTTP | VLESS WebSocket | VLESS XHTTP |
| **本机监听端口** | `443`、`127.0.0.1:9443`、`127.0.0.1:10085` | `443`、`127.0.0.1:10086`、`127.0.0.1:10085` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086`、`127.0.0.1:10085` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086`、`127.0.0.1:10085` |
| **源站守卫** | 订阅路径 Token 鉴权 | `X-Easy-X-Origin-Key`（Transform Rule）+ UFW `443` 仅放行 15 条 CF IPv4 回源段 | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Transform Rule） |
| **证书拓扑** | 双 lineage (`split_le`；单节点模式仅 `easy_x`) | 单 lineage (`single_le`) | 单 lineage (`single_le`) + ACM | 双 lineage (`split_le`) |
| **本机流量熔断** | — | — | `100 GiB`（约 `107.4 GB`；Flat-Rate Free 固定 `$0/月`，含 100 GB / 100 万次请求） | — |
| **客户端优选** | — | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 AWS 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） |
| **443 探测日志** | 启用 | 启用 | 启用 | 启用 |

### 流量分流链路

- **模式 1（纯 Reality）**：Xray-Core 监听 `443`，合法 Reality 握手走直连（`flow: xtls-rprx-vision`）；其余流量回落 `127.0.0.1:9443` 的 Caddy，按 SNI 分流伪装站（`easy_x` 证书）与订阅站（`easy_x-cdn` 证书）。
- **模式 2（纯 CloudFlare）**：Caddy 以 `bind 0.0.0.0` 仅在 IPv4 监听公网 `443`（与 `IPV6=no` 的 UFW 基线对齐）并以 `easy_x` 证书终结 Cloudflare `Full (strict)` 回源 TLS；UFW 在 `443` 端口仅放行 15 条官方 Cloudflare IPv4 回源段（`CLOUDFLARE_ORIGIN_IPV4_CIDRS`），与 `X-Easy-X-Origin-Key` 形成源站纵深防护（收敛源站 IP 的 `443` 暴露面并拦截绕过 CDN 的直连流量）；校验源站头后以 `h2c://127.0.0.1:10086`（HTTP/2 prior-knowledge，满足 XHTTP 上行 H2 要求）反代至 XHTTP 入站（`xhttpSettings = {path, mode: "auto"}`、`security: "none"`），并设 `flush_interval -1` 关闭 Caddy 响应缓冲以保障流式下行实时转发，同时承载订阅路由，其余流量展示伪装站。客户端侧 XHTTP 固定 `mode: packet-up`（服务端 `auto` 随时可切回 `stream-up`）；并开启动态 ECH：外层 SNI 统一为 `cloudflare-ech.com`，Base64 下发 `ech=cloudflare-ech.com+https://223.5.5.5/dns-query`，Mihomo 下发 `ech-opts`（`query-server-name: "cloudflare-ech.com"`，经模板 `dns.proxy-server-nameserver` 的国内 DoH 查 HTTPS(65) 记录），按 Cloudflare 轮换的公钥动态取 ECHConfigList；模式 3（CloudFront WebSocket）与外部聚合节点不启用 ECH。
- **模式 3（Reality + CloudFront）**：Xray-Core 监听 `443`，其余流量回落 `127.0.0.1:9443` 的 Caddy；校验 `X-Easy-X-Origin-Key` 后以 HTTP/1.1 反代至 `127.0.0.1:10086` 的 WebSocket 入站（`adapters/aws_cloudfront.py` 用 `AllViewerExceptHostHeader` 透传 RFC 6455 握手头），其余流量展示伪装站。内置 6 个 AWS 边缘域：`d1.awsstatic.com`、`d0.awsstatic.com`、`l0.awsstatic.com`、`docs.aws.amazon.com`、`awscli.amazonaws.com`、`d7uri8nf7uskq.cloudfront.net`。
- **模式 4（Reality + CloudFlare）**：单 `443` + 双证书 + Transform Rule 架构，Caddy 校验源站头后以 `h2c://127.0.0.1:10086` + `flush_interval -1` 反代至 XHTTP 入站（`Full (strict)`）。内置 6 个 Cloudflare 边缘域：`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`。
- **Reality 密钥族（模式 1 / 3 / 4）**：`xray x25519` 自 25.x 起生成 X25519MLKEM768 密钥（输出标签为 `Password (PublicKey)` 并附带 `Hash32`），因此订阅里的 Mihomo 直连节点固定下发 `support-x25519mlkem768: true`，确保客户端完成对应密钥族握手。
- **CDN 客户端优选（模式 2 / 3 / 4 共用）**：Mihomo 将 6 个固定边缘域收进一个隐藏组——`<CDN 名称>-自动选优`（`url-test`、`hidden: true`、`interval: 300`、`tolerance: 30`、`lazy: true`），以隐藏组形式挂入 `PROXY`；Base64 平铺单 CDN 与 6 个边缘域（`cdnEdgeAddress` 在任意 CDN 模式可设，仅替换该单 CDN 节点的拨号地址）。
- **DNS 分层解耦（全模式）**：服务端（`xray_server.py`）用单源 `8.8.8.8` + `queryStrategy: UseIPv4`（仅发 A 查询），freedom 出站设 `sockopt.domainStrategy: ForceIPv4`（解析失败即拒连）；客户端 Mihomo 模板以纯 IP `default-nameserver`（`223.5.5.5` / `119.29.29.29`）引导解析、`direct-nameserver` 走国内 DoH（`https://223.5.5.5/dns-query`、`https://doh.pub/dns-query`），Fake-IP 段 `198.18.0.1/16` 与 TUN 网段 `198.19.0.1/30` 隔离。`geoip-cn` 仍带 `no-resolve`（不给未收录境外域额外增加一次走 `PROXY` 的 DoH 往返）；未命中的国内域名靠 `geosite-cn` 与内联集合 `direct-services` 覆盖，`geoip-cn` 数据缺口的 CN 段再以 `IP-CIDR` 内联补齐（如 APNIC 的 `116.213.64.0/18`）。

## 2. 安全边界与资源归属

- **SSRF 防护**：服务端路由首条 field 规则引用 `domain/constants.py` 中 12 条 `PRIVATE_IPV4_CIDRS`（回环、私网、CGNAT、链路本地、多播与保留段）与 4 条 `PRIVATE_IPV6_CIDRS`（`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`）并指向 blackhole 出站，`routing.domainStrategy` 为 `IPIfNonMatch`；freedom 出站 `sockopt.domainStrategy: ForceIPv4` 在解析失败时直接拒连；外部聚合节点的 IPv4 字面量执行同一 CIDR 校验；IPv4-mapped 字面量由 Xray 解映射后交由 IPv4 私网段规则统一拦截。
- **密钥隔离**：内存密钥统一封装为 `SecretStr`；`easy_x status --json` 自动脱敏所有密钥、UUID 与路径，其中每用户 UUID 映射 `user_vless_uuids` 输出为 `{用户名: "***"}`（个人 UUID 一律不外露）；`install-identity.json` 仅存身份信息。Cloudflare Token 以 `0600` 存盘，AWS 密钥仅存于进程内存。
- **Xray 统计 API（已知取舍）**：按用户计量依赖 Xray 简易模式 `api`，监听 `127.0.0.1:10085` 且只挂只读 `StatsService`（`api` 块闭集锁死为 `tag`/`listen`/`services` 三键，`services` 逐字 `["StatsService"]`，未开放 `HandlerService`/`RoutingService`/`LoggerService`）。该端口无认证、本机任意 uid 可读，能读到各 `email`（即用户名）的累计上下行字节，但不能改写路由、增删用户或断开连接；只绑回环，不随端口转发暴露公网。字段闭集断言见 §7.2。
- **二进制校验**：Caddy 锁定 `2.11.9` 并校验内置 SHA-512；Xray 获取官方最新稳定版并核对同名 `.dgst` 里的 `SHA2-256` 摘要，再以 `xray version` 自检；模式 3 的官方 AWS CLI v2 安装脚本下载后先用内嵌 AWS 公钥（固定指纹）验签再执行。
- **云资源归属**：Cloudflare DNS 记录以 `easy_x` 注释前缀标识归属（与 CNAME 互斥的跨类型同名记录也走接管确认），CloudFront 分发以 `Comment=easy_x-managed` 标识，ACM 证书与受管 AWS WAF Web ACL 均以 `easy_x-managed=true` 标签标识，确保管理、Flat-Rate Free 套餐绑定与清理仅作用于受管资源。
- **模式 2 源站 `443` 白名单**：`install` 与 `apply` 均按「先检未受管放行 → 仅补缺口（先加后删、稳态 0 次写入）→ 清理多余受管 `443` 规则（含遗留受管 `DENY`）→ 回读校验」收敛 15 条 Cloudflare IPv4 回源段，并在其后重建 `GFW_CHK:` `LOG` 规则；Caddy 强制 `bind 0.0.0.0`。白名单仅以全局放行规则为准（对 `on eth1` 或 `to <ip>` 限定规则，来源在回源段内时补写全局规则并保留原规则，来源在白名单外时按冲突报错）；覆盖整段回源段的超网 `DENY` 报冲突，单 IP 封禁（fail2ban）保持兼容；删规则前逐条重读编号，避开 fail2ban `ufw insert 1` 的编号漂移。
- **原子锁与回滚**：写操作通过 `/var/lib/easy_x/runtime-write.lock`（`flock`）串行化；安装进度记录于 `/var/lib/easy_x/install-progress.json`，异常时按步骤逆序回滚本机改动。
- **探测持久化**：`easy_x-probe-log.service`（`After=ufw.service`）在开机时自动重建 `GFW_CHK:` iptables `LOG` 规则，限速按 `srcip` 分桶（每源 `10/min`、突发 20），各来源独立享有日志配额。

## 3. 订阅事务与分发

订阅发布由 `workflows/subscription_txn.py` 执行「快照 → 纯函数渲染 → 配置校验 → 原子写入 → 重载 → 验收」事务（配置校验由渲染器内的纯 Python 断言 `validate_caddyfile` 完成）：

- **服务端配置干跑**：`xray run -test -c <临时文件>` 位于 `workflows/container.py` 的 `write_proxy_config` 中，由 `install`、`apply` 与模式 3 流量状态切换调用。
- **热重载**：Caddy 通过 `unix//run/easy_x-caddy/admin.sock` 执行 `caddy reload --force` 就地换配置，保持长连接在线。
- **格式自适应**：按 `User-Agent` 或 `&flag=clash|mihomo|meta|stash|yaml` 下发统一低内存 Mihomo YAML；默认及 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表；`&node=all` 合并可选节点。
- **订阅开关**：`state.json` 的 `deploy_subscription` 控制是否渲染 `/subscribe` / `/sub` 路由与每用户订阅产物；下载名取 `sub_download_name`（默认 `EASY-X`）。
- **按户产物布局**：每个用户在 `/var/lib/easy_x/subscriptions/users/<username_lower>/` 下拥有自己的 4 份产物（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`，`0600`），本机节点全部使用该用户独立的 VLESS UUID（外部聚合节点仍沿用各自的 `node.uuid`）；规则集镜像 `ruleset/` 原位不动。渲染期 `render_user_subscription_bundles` 对每份产物（`base64*.txt` 同时扫原文与 `base64.b64decode` 明文）断言「本用户 UUID 必须出现」且「不得出现任何其他用户的 UUID」，跨户串号直接 fail-closed。发布验收成功后清理已不在白名单里的用户目录、`subscription_dir` 顶层旧的平铺 4 份产物与旧版遗留的 `singbox*.json`；`deploy_subscription=false` 时整棵 `users/` 一并删除，不留旧订阅面。
- **按 Token 静态分发**：`handle @easy_x_sub { route { … } }` 内在 403 与方法限制之后，渲染全文件唯一的一份 `map {query.token} {easy_x_sub_user}`（逐行 `<token> <username_lower>`，末尾 `default @invalid`）与唯一一行 `root * /var/lib/easy_x/subscriptions/users/{easy_x_sub_user}`：同一个订阅 URL 按 Token 直接落到各自的用户目录，未命中的 Token 已被上面的 403 拦掉，`default` 再兜一层避免落到订阅根目录。订阅不可用态（`subscription_ok=false`）不渲染 `map` 与 `root`，保持 `respond 503`。规则集镜像与伪装站各自的 `root` 不受影响。
- **规则集镜像**：Mihomo 模板的 7 个远端 rule-provider（`geosite-private` / `geosite-apple-cn` / `geosite-cn` / `geosite-ai` / `geosite-google` / `geoip-cn` / `ads-antiad`）在渲染时把 URL 改为同订阅域名的 `/ruleset/<segment>/<name>.mrs`；`<segment>` 由部署 `owner_token` 派生（增删 `allowedTokens` 不会换段），避免 Mode 1 的固定路径探测指纹。镜像文件缓存在 `/var/lib/easy_x/subscriptions/ruleset/`，`install` / `apply` 与每日 `easy_x-ruleset-refresh.timer`（`easy_x refresh-rulesets`）刷新；单个规则集失败时保留旧文件（非 200、过短、超 `size-limit`、非法 zstd 魔数都不会覆盖）。Caddy 镜像 handle 在模式 2/3/4 随订阅落在源站头守卫作用域内（模式 1 无守卫，靠不可预测路径段）；`uri strip_prefix /ruleset/<segment>` 把请求映射到 `root * .../subscriptions/ruleset/` 下同名文件，file_server 的根目录隔离在 `ruleset/` 内。路由只允许 GET/HEAD（405 拒绝其余方法），并带 `X-Robots-Tag` / `X-Content-Type-Options` / `Cache-Control: no-store` 响应头。`geosite-cn` 不再用 `payload` 兜底（跨内核版本不保证且 MRS 加载后会整体替换），漏网域名统一放进内联 `direct-services`。`ads-antiad` 来自 anti-AD 官方 `mihomo.mrs`；模板在 `captive-portal` 与 QUIC 前置拒绝之后、`proxy-services` 等域名分流之前引用它并 `REJECT`，因此优先级高于后续所有代理与直连域名集合；内联 `direct-services` / `wechat-services` 中已被广告集覆盖的域名已删除。`proxy-services` 的 `+.gvt2.com` 同样会被 anti-AD 覆盖，模板在其前用 `DOMAIN-SUFFIX,gvt2.com,PROXY` 保留 Google Play 连通性监测/诊断的原有分流。FlClash 的 Concord 内核把 `size-limit` 同时用作 MRS 的 zstd 解压窗口上限（不只是下载体积）：`ads-antiad` 上游帧窗口为 8 MiB，因此与 `geosite-cn` 一样取 8 MiB，不能按压缩后的 0.85 MiB 收紧到 2 MiB（否则报 `length limit exceeded`）。

**渲染产物校验范围**：`validate_caddyfile` 在写盘与重载之前对内存中的渲染产物执行 fail-closed 断言，覆盖本仓产出的 Caddyfile 子集：行序与缩进由 `tests/snapshots/` 的 24 份金快照（`caddy/` 16 份 + `xray/` 8 份）锁定，断言本身校验 `handle` 多重集合、顶层站点集合与 `bind` 地址集合三组既有安全语义闭集，以及按用户分发新增的 `map`/`root` 闭集——订阅 route 里 `map {query.token} {easy_x_sub_user}` 全文件唯一且是直接子节点、映射行逐字等于渲染期的 `(Token, 用户名小写)` 清单加 `default @invalid`；`root` 全文件唯一且为直接子节点并指向 `subscriptions/users/{easy_x_sub_user}`；四者严格保序 `denied < map < root < file_server`；不可用态与非部署态 `map`/`root` 一律 0 条。`_parse_caddyfile` 未改（天然吃下多参开块与路径内占位符）；`validate_caddyfile` 新增可选关键字参数 `paths`：`subscription_txn.py` 传入时逐字比对 per-user `root` 的绝对路径，既有不带 `paths` 的调用不用改签、仍断言路径以 `/users/{easy_x_sub_user}` 结尾。新增指令或块时须联动更新三处：`renderers/caddy.py` 的 `_parse_caddyfile`、同文件 `validate_caddyfile` 的闭集常量（`_CAMOUFLAGE_HANDLES` / `_SUBSCRIPTION_HANDLES`）与断言，以及 `tests/test_renderers.py::test_caddyfile_parse_matrix` 的 32 组矩阵用例（协议 × 阻断 × 是否部署订阅 × 订阅是否可用）。`validate_caddyfile` 只消费内存产物、只做渲染回归的 fail-closed，**不是**防手工改配置的边界，也不校验 Caddy 语法：`map {query.token}` 与 per-user `root` 的组合在 `handle @easy_x_sub → route` 内的 `caddy validate` 与实机命中尚未在仓内执行，首台实机部署时复核。

## 4. 主机初始化与应用生命周期

主机基线与节点应用在状态归属与回滚边界上相互独立：

| 阶段 | 入口 | 产物 | 回滚语义 |
| :--- | :--- | :--- | :--- |
| **主机初始化** | 首次 `easy_x install` / `easy_x init` | 基础 apt 包、时区与 NTP、Swap、`/etc/sysctl.d/99-easy_x.conf`、TCP 加速、SSH drop-in、Fail2ban、UFW 基线、`/var/lib/easy_x/host-init.json` | 持久保留，幂等收敛 |
| **应用部署** | `easy_x install` | Xray-Core 与 Caddy 二进制及单元、证书、订阅产物、伪装站、定时器、mangle、probe-log、`443` 规则、`state.json` | 按 `APPLICATION_STEP_ORDER` 逆序回滚 |

`/var/lib/easy_x/host-init.json`（`0600`）作为主机基线真源，记录 `schema_version`、`tcp_acceleration` 与 `ssh_port`。`init` 与 `install` 执行前均校验该标记与运行态不变量；`tcp-resume` 只要求该标记存在（且 `tcp_acceleration` 为 `skyline`、`/var/lib/easy_x/kernel-reboot-required` 标记已落盘）并复核重启后的内核版本（`apply` 仅读取 `state.json`）。

## 5. `apply-cloud` 收敛顺序

1. 校验 Cloudflare Token 与目标 Zone。
2. 模式 3 自动安装或跟随最新 AWS CLI v2（下限 `2.36.12`），随后收敛 ACM 证书（并同步校验 `CNAME`）、专属受管 AWS WAF Web ACL、CloudFront 分发（新建分发使用 `PriceClass_All`，收敛时保留现有 `PriceClass` 与已绑定的 `WebACLId`）以及回源 `A` 记录与订阅 `CNAME`，立即落盘 `state.json`（同时将存量高于 `100 GiB` 的流量保护阈值收敛至 `100 GiB`）。待分发关联 Web ACL 并达到 `Status=Deployed`（上限 900 秒）后，幂等绑定 CloudFront Flat-Rate Free 套餐。
3. 同步其余模式 DNS 记录（以及模式 3 不同于回源域名的直连 `A` 记录）与模式 2/4 的 Transform Rule，落盘 `state.json`。
4. 执行公网入口探活验收。

瞬时错误最多 3 次尝试（首次 + 2 次重试，重试前分别退避 2s、4s）：AWS 限流错误与只读 `5xx`、Cloudflare `429` 与 `GET` 请求的 `5xx`/网络异常自动重试。

## 6. CDN 流量计量与熔断（模式 3）

- **计量与周期**：`adapters/mangle.py` 读取 `127.0.0.1:10086` 下行字节计数，按 UTC 月份 `YYYY-MM` 写入 `/var/lib/easy_x/cdn-traffic.json`，并同步 `/etc/easy_x/caddy/subscription-userinfo`（原始字节直接写入 `download`/`total`，与二进制 GiB 熔断阈值同口径；`expire` 为下月 1 日 00:00 UTC）。
- **采样失败**：读不到 `mangle` 计数器时先就地重试（共 3 次、间隔 2 秒，`ensure_rules` 幂等重跑能修好被并发 reload 冲掉的规则）；仍失败才落阻断态并退出非零，等人工 `apply --unblock` 确认。
- **检查点先行**：切换阻断或解封前先持久化目标状态（`enforced=false`），待订阅头、Xray-Core 与 Caddy 全部落地后置 `enforced=true`；未收敛状态由下次 `cdn-traffic-sync`、`apply` 或 `edit-sub` 自动补齐。
- **跨月重置**：进入新 UTC 月份时自动清零用量并解除阻断。
- **跨卸载续算**：`uninstall` 保留 `cdn-traffic.json`，同月重装按该检查点的 `blocked` 状态渲染配置与订阅头（熔断态验收跳过 `10086`），跨月旧检查点自动失效；未收敛态由 `cdn-traffic-sync` 补齐。
- **检查点损坏**：`cdn-traffic.json` 不可读时，`install`、`apply`、`edit-sub` 与 `cdn-traffic-sync` 都先隔离为 `cdn-traffic.json.invalid` 并直接落阻断态（fail-closed）；`status` 只读不写盘，输出 `traffic_usage_corrupt: true`。

## 7. 用户级流量计量

四种拓扑都按 `allowedTokens` 用户名累计流量：Xray 原生用户统计器按 `email`（即用户名）记账，60 秒定时采样折算进本机账本；订阅 URL、Token 与客户端 App 都不变。

### 7.1 每用户身份与硬切语义

- **每用户独立 UUID**：`state.user_vless_uuids` 保存 `用户名 → VLESS UUID`（用户名与 `allowedTokens` 同一字符集（`TOKEN_USERNAME_RE`）、大小写不敏感唯一、非 `.`/`..`，UUID 规范小写且两两互异；键集必须逐字等于 `allowedTokens`）。Xray 两个入站的 `clients[]` 各自列出全部用户，`email` 逐字等于用户名（不强制 `@` 邮箱形态）。
- **硬切（无过渡桶）**：`apply` 或重建型 `edit-sub` 成功重载 Xray 的瞬间就是切换点——旧共享 UUID 在 VLESS 鉴权阶段直接被拒，不产生任何计入用户计数器的代理流量，账本里也不会出现「未知桶」；CDN 模式下被拒握手字节仍会计入 §6 的 iptables mangle 熔断口径。不保留 `@legacy` 过渡桶、过渡开关或 `--retire-legacy-uuid`。
- **不轮换的例外**：单用户节点（含 `deploy_subscription=false` 的单 `owner`）复用 `state.vless_uuid`，`apply` 后用户无感；多用户（≥ 2）节点的 `apply` 是全员换新 UUID。
- **`edit-sub` 的增删改名**：会重建 Xray 配置并重启（现有连接短暂断开后自动重连，通常 < 1s）。同名用户保号（仅大小写改名沿用旧 UUID 与账本记录），新增用户发新 UUID，删除用户立即失效（其账本条目保留到本月底并标 `active=false`）；其它改名或删除后再同名重建视为删旧建新，账本按新 UUID 覆盖清零。
- **订阅分发不变**：订阅 URL、Token 与客户端都不变，同一 URL 由 Caddy 的 `map` + per-user `root` 按 Token 落到各自目录（见 §3）。

### 7.2 Xray 服务端配置与断言

`renderers/xray_server.py::render_xray_server_config` 的顶层键顺序固定为 `log`、`dns`、`stats`、`policy`、`api`、`inbounds`、`outbounds`、`routing`：

- `"stats": {}`；
- `"policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}}}`（入站不设 `level`，默认 level 0 才套得上用户计数开关）；
- `"api": {"tag": "api", "listen": "127.0.0.1:10085", "services": ["StatsService"]}`（简易模式 API，只挂只读统计服务；不启用 `HandlerService`/`RoutingService`/`LoggerService`，也不加 `inboundTag: ["api"]` 路由规则）；
- Reality 入站 `clients`：`[{"id": uid, "flow": "xtls-rprx-vision", "email": username}, …]`；CDN 入站 `clients`：`[{"id": uid, "email": username}, …]`（无 `flow`、无 `level`）。

`validate_xray_server_config` 除了既有断言（`log == {"loglevel": "warning"}`、`dns`、出站恰 2 条 `freedom` + `blackhole`、`routing.rules` 恰 1 条私网黑洞、入站闭集与入站对象键集）全部保持不变外，新增：顶层键集逐字闭集（拒收 `reverse` 等未评审顶层块）、`stats` 必须为空对象、`policy`/`policy.levels`/`level 0` 逐键闭集且两值为严格布尔 `True`、`api` 三键逐字闭集、两个入站 `clients[]` 逐项等于每用户清单并显式断言 `id` 与 `email`（小写）两两互异且均无 `level` 键。`blocked=True` 只摘掉 `vless-cdn-in` 入站，`stats`/`policy`/`api` 照常渲染，`127.0.0.1:10085` 在阻断态也必须监听（`verify_local_deployment` 在 `blocked=True` 时只跳 `10086`，不跳 `10085`）。

### 7.3 State v2 → v3 与事务一致性

- `STATE_SCHEMA_VERSION = 3`，`State` 新增 `user_vless_uuids: Mapping[str, str]`（默认空 `MappingProxyType`）。加载边界一次解析：raw `schema_version` 接受 `2` 或 `3`、构造结果恒为 `3`；v2 缺 `user_vless_uuids` 按 pending 空映射加载，v3 缺字段直接 `StateError`；映射非空时键集必须逐字等于 `allowedTokens`，值为规范小写 UUID 且两两互异（`validators.validate_user_vless_uuids`）。`InstallIdentity` 不变（仍只有单 `vless_uuid`）。
- **pending 语义**：空映射 = 尚未迁移。渲染入口 `resolved_xray_clients` 对 pending 一律 fail-closed 抛 `ConfigError("用户流量计量尚未迁移：请先执行 sudo easy_x apply")`；读路径绝不生成随机 UUID。`reconcile_user_vless_uuids` 只在 `/var/lib/easy_x/runtime-write.lock` 内调用且幂等（映射已匹配时返回同一 `State` 对象）。
- **成功才落盘**：`apply` 与 `edit-sub` 在发布与验收全部成功后才 `save_state(reconciled)`；任一步失败保持 pending 供重试。`install` 直接在 state payload 写 `user_vless_uuids`（单用户复用 `vless_uuid`，多用户每人 `uuid4`）。
- **失败还原**：`workflows/_common.py::rollback_proxy_config_on_error` 进入时快照 `/etc/easy_x/xray/config.json`，`apply`、`edit-sub` 与模式 3 的配置切换都套在该上下文里——渲染、重启或订阅发布任一失败即还原 Xray 配置并（存在旧快照时）重启回滚 Xray，Caddyfile 与每用户订阅产物由订阅事务一并还原，`state.json` 不落盘。
- **模式 3 的特殊收紧**：15 秒的 `cdn-traffic-sync` 在无切换的常规采样期间不把 pending `state.json` 覆写为 v3（否则磁盘与仍在跑的旧 Xray/Caddy 漂移，`show` 会谎报新 UUID）；只有真正进入配置切换（检查点损坏、采样失败、超额熔断、月翻解封）并完成 Xray + Caddy + 订阅重建且验收成功后，才把 reconcile 出来的 v3 状态落盘。
- **脱敏**：`to_json_dict(include_secrets=False)` 把 `user_vless_uuids` 输出为普通 `dict` 的 `{用户名: "***"}`（`MappingProxyType` 也绝不直接进 `json.dumps`），`easy_x status --json` 因此不泄露任何个人 UUID。

### 7.4 采样、账本与状态机

- **单元**：`easy_x-user-traffic-sync.timer`（`OnBootSec=30s`、`OnUnitActiveSec=60s`、`AccuracySec=5s`）触发 `easy_x-user-traffic-sync.service`（`Type=oneshot`、`Restart=no`、`ExecStart=<easy_x 命令路径> user-traffic-sync`）。四种拓扑的 `install` 与 `apply` 都会安装并启用；`uninstall` 经回滚日志清理这两个单元，但保留账本。
- **采样**：`adapters/xray_stats.py::XrayStatsReader` 用非复位查询 `xray api statsquery --server=127.0.0.1:10085 -pattern user>>>`，把每条 `user>>><email>>>>traffic>>>(uplink|downlink)` 归到对应 `email`；一次采样的读取顺序固定为**先** `systemctl show -p InvocationID --value easy_x-xray.service`、**再**读 counters，两者一起构成冻结快照。
- **账本**：`/var/lib/easy_x/user-traffic.json`（`0600`，`indent=2, sort_keys=True`），只保存当前 UTC 自然月：

```json
{
  "period": "YYYY-MM",
  "schema_version": 1,
  "updated_at": "YYYY-MM-DDTHH:MM:SSZ",
  "users": {
    "alice": {
      "active": true,
      "downlink_bytes": 0,
      "last_downlink": 0,
      "last_uplink": 0,
      "uplink_bytes": 0,
      "uuid": "..."
    }
  },
  "xray_invocation_id": "..."
}
```

- **差分状态机**（`workflows/user_traffic.py::sync_user_traffic`，全程持写锁并在锁内重载 `state.json` 决定目标用户表）：
  - 同月同 UUID：只把增量 `cur - last` 累进累计值；`InvocationID` 变化（Xray 重启）时以当前读数当增量续算；`cur < last`（外部手工 `reset`）按「只计当前读数」处理。
  - UTC 月翻：累计归零并把当前读数锚定为 `last`（跨月 ≤ 60s 的尾差记入旧月、略低估，绝不把上月累计灌进新月），同时丢弃上月已删用户条目。
  - 同名删建（账本记录的 UUID 与当前不同）：覆盖清零，按当前读数起算。
  - 仅大小写改名：同月按 UUID 认领旧键的累计值并沿用，不重复入账也不清零。
  - 已删用户：同月保留累计值并置 `active=false`，跨月清除。
  - 干净首次采样：直接以当前读数起算（不会丢弃前 60 秒流量）；损坏隔离后的重建按归零锚定。
  - 内容无变化（比较时忽略 `updated_at`）不写盘。
- **损坏 fail-open**：`user-traffic.json` 不可读、JSON 非法、`schema_version != 1`、字段类型或非负约束不满足时，采样先把它备份为 `user-traffic.json.invalid`（`0600`）再删除并按零重建，绝不阻断代理；只读路径（`status`、`users-traffic`）只报 `corrupt`、不写盘。
- **受管重启前预刷盘**：`apply`、`edit-sub`、`update-core` 与模式 3 的配置切换在重启 Xray 前 best-effort 采样一次，把重启前还没入账的那一段先落账（失败不阻断主流程）；`edit-sub` 传旧 `state`，以便被删用户在重启前落最后一笔。非受管重启（计划重启、`upgrade` 后的重启）由 `InvocationID` 变化自动检测、无损续算。
- **验收**：`verify_local_deployment` 在订阅已部署且已迁移时，用首个合法 Token 实探 `GET /subscribe?token=<secret>`，断言 `200` 且响应原文或 Base64 解码明文含该用户的专属 UUID（检查项 `subscribe_user_uuid`；报告只回状态码，不回显 Token 或 UUID）。

### 7.5 口径与已知取舍

- **计量口径**：账本记的是 Xray 用户统计器里的 VLESS 内层载荷上下行字节，不含 VLESS 头、TLS、WebSocket/XHTTP 分块与 TCP/IP 开销，也不是 mangle 口径。它与 §6 的 `cdn-traffic.json`（模式 3 全节点 CloudFront 下行熔断口径）是两套独立口径，**不可相加或互相核对**；`Subscription-Userinfo` 仍是全节点单值（模式 3 的 CloudFront 共享配额），不做 per-user 流量头。
- **已知取舍**：
  - 60 秒粒度：Xray 异常崩溃或主机断电时最坏丢失最近 60 秒尚未入账的流量（正常受管重启有预刷盘与 `InvocationID` 续算）。
  - UTC 月界 ≤ 60 秒的尾差记入旧月，新月略低估。
  - 先读 `InvocationID`、后读 counters 的两读之间恰逢 Xray 重启时，最坏把 ≤ 一个采样间隔的流量重复计入，下一轮按新 `InvocationID` 收敛；`cur < last` 且 `InvocationID` 未变时按手工 reset 语义只计 `cur`。
  - `systemctl show -p InvocationID` 在非 systemd 环境取不到值时（空串或非零退出）：空串判定后本次采样跳过并抛 `ExternalCommandError`（不写账本、不改 `last`）；非零退出同样报错。
  - `subscriptions/users/` 下手工放置的顶层杂散文件属 out-of-spec：清理只覆盖目录项。
- **刻意不做**：按用户配额/限速/熔断、per-user `Subscription-Userinfo`、跨月历史归档、SQLite 账本、Prometheus 导出、`rotate-uuid` 子命令与动态订阅 HTTP 服务。

### 7.6 CLI 与对外 `--json` 契约

- `easy_x users-traffic [--json]`：只读汇总（需 `root`）。按 `(-total_bytes, username)` 排序，列出 `allowedTokens` 全部用户（尚无账本记录按 0 展示、`active: true`）与账本中已不在白名单的历史条目（`active: false`）；绝不输出 UUID。文本模式输出周期、更新时间、损坏告警与逐用户行，逐用户行把字节换算为 GB（`字节数 / 1024³`，保留两位小数，不足 1 GB 也用小数如 `0.15 GB`）；账本与 `--json` 仍是原始字节。尚无账本时 `period: null`、`updated_at: null`、`corrupt: false`。
- `easy_x user-traffic-sync [--json]`：立即采样并累计（定时器调用的同一入口）。迁移前调用会因 pending 报 `ConfigError`（退出码 `4`）。
- 两个命令的 `--json` 形状相同：

```json
{
  "period": "YYYY-MM",
  "updated_at": "YYYY-MM-DDTHH:MM:SSZ",
  "corrupt": false,
  "users": [
    {"username": "alice", "uplink_bytes": 0, "downlink_bytes": 0, "total_bytes": 0, "active": true}
  ]
}
```

- `easy_x show --json`：`{"protocol", "subscription_urls", "node_uris", "pending_migration"}`；`node_uris` 为 `{用户名: [uri, …]}`，`pending_migration: true` 表示尚未 `apply`（此时节点仍是旧共享 UUID，文本模式末尾追加提示行）。文本模式保留 `订阅（{username}）：{url}`，节点行改为 `节点（{username}）：{uri}`。
- `easy_x install --json`：`node_uris` 同步改为同形 `{用户名: [uri, …]}` 映射。
- `easy_x status --json`：新增 `user_traffic_corrupt`（账本损坏时为 `true`，只读不写盘）；`state.user_vless_uuids` 脱敏为 `{用户名: "***"}`。文本模式的本行标签为 `本月 CDN 流量：<已用> GB / <上限> GB`（如 `1.50 GB / 100 GB`），未采样或非模式 3 拓扑显示 `未采样`。
- **统一展示口径**：所有文本流量数字按二进制 GB（1024³）显示——用量保留两位小数（不足 1 GB 也用小数，如 `0.15 GB`），上限/阈值用整数 GB（如 `100 GB`）；覆盖 `users-traffic` / `user-traffic-sync` 逐用户行、`status` 的 `本月 CDN 流量`、`cdn-traffic-sync` 的 `已用流量` 与 `install` 的熔断提示。换算集中在 `domain/units.py`（`BYTES_PER_GB` / `format_gb` / `format_gb_whole`）。账本、state、`--json` 字段（`*_bytes`）与 `Subscription-Userinfo` 响应头仍是原始字节；阈值 `cdn_traffic_protection_gb` 仍按 GiB（1024³）存整数（默认 `100`），不随显示口径改动。
- **对外 `--json` 契约破坏性变更**：`easy_x show --json` 与 `easy_x install --json` 的 `node_uris` 由 `[uri, …]` 数组改为 `{用户名: [uri, …]}` 映射（按用户分发后每个用户的 UUID 各自不同，单一数组无法表达归属），依赖旧数组形状的脚本需按用户名取值。

## 8. TCP 加速（Skyline Speeder / Zabbly / `fq`）

- **统一 sysctl**：所有加速模式共用 `/etc/sysctl.d/99-easy_x.conf`。
- **内核与队列**：运行内核低于 6.12 时自动安装 Zabbly 6.12+ LTS 内核并登记 `easy_x-skyline-setup.service` 供重启后续装；默认出口网卡根队列备份后切换为 `fq`。
- **版本跟随**：Skyline Speeder 解析上游 `releases/latest` 标签并校验 `.sha256` 与二进制版本，`amd64` + glibc ≥ 2.34 使用预编译包，其余走源码编译；解包前清空目标目录并拒收符号链接/硬链接成员。
- **状态报告**：`easy_x status --json` 输出 `skyline_status`（`active` / `pending_reboot` / `pending_activation` / `degraded`）。

## 9. 代码分层与架构门禁

源码位于 `src/easy_x/`，由 [test_architecture.py](../tests/test_architecture.py) 通过 AST 门禁保证单向依赖 DAG、Python 3.10+ 兼容（禁 `tomllib` / `StrEnum` / `Self` / `datetime.UTC` / `except*`）、零第三方依赖、无单用 helper（函数至少在本模块被调 2 次，或被跨模块/测试引用）及控制流嵌套深度 ≤ 4：

```text
easy_x/
├── bootstrap.sh          # 自举安装与启动器更新
├── pyproject.toml        # 包元数据与 ruff/mypy/pytest 配置
├── src/easy_x/
│   ├── __main__.py       # python3 -m easy_x 入口
│   ├── paths.py          # 运行时路径布局
│   ├── templates/        # 静态模板（mihomo.yaml、伪装页、聚合节点示例）
│   ├── domain/           # 纯领域层（constants, topology, models, validators, errors, cdn_edges）
│   ├── ports/            # 抽象端口协议（system, cloud）
│   ├── renderers/        # 纯函数渲染器（xray_server, caddy, subscription, camouflage；只允许依赖 domain/renderers，禁 subprocess/urllib/socket）
│   ├── adapters/         # 外部系统与云端适配器（含 xray_stats.py：StatsService/InvocationID 读取；aws_cli*.py：AWS CLI v2 自动安装与验签；禁依赖 workflows/cli）
│   ├── workflows/        # 用例编排与事务状态机（含 user_traffic.py：每用户 UUID 迁移、账本读写与差分状态机、60s 单元；禁依赖 cli 与 subprocess/urllib）
│   └── cli/              # CLI 命令与交互提示
└── tests/                # 架构门禁、契约测试与工作流端到端测试
    ├── test_snapshots.py # Caddyfile / Xray 服务端配置的金快照（仅 EASY_X_UPDATE_SNAPSHOTS=1 时写盘）
    └── snapshots/        # 快照基准：caddy/ 16 份 Caddyfile、xray/ 8 份服务端配置
```
