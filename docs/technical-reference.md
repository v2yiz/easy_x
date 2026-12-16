# 系统架构与技术参考

本文档说明 `easy_x` 的四模式网络拓扑、安全边界、订阅事务、主机初始化生命周期、流量保护与代码分层。

## 1. 四模式拓扑总览

`easy_x` 由单一能力矩阵 `TOPOLOGIES`（[topology.py](../src/easy_x/domain/topology.py)）驱动四种部署模式，全模式统一采用最新稳定版 Xray-Core 作为代理核心，共用同一套安装状态机、订阅事务引擎与回滚框架。

| 特性 | 模式 1 (`reality`) | 模式 2 (`cloudflare`) | 模式 3 (`reality-cloudfront`) | 模式 4 (`reality-cloudflare`) |
| :--- | :--- | :--- | :--- | :--- |
| **代理核心** | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） | Xray-Core（最新稳定版） |
| **CDN 提供方** | — | Cloudflare 橙云 | AWS CloudFront | Cloudflare 橙云 |
| **直连 Reality** | TCP `443` | — | TCP `443` | TCP `443` |
| **CDN 传输协议** | — | VLESS XHTTP | VLESS WebSocket | VLESS XHTTP |
| **本机监听端口** | `443`、`127.0.0.1:9443` | `443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` |
| **源站守卫** | 订阅路径 Token 鉴权 | `X-Easy-X-Origin-Key`（Transform Rule）+ UFW `443` 仅放行 15 条 CF IPv4 回源段 | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Transform Rule） |
| **证书拓扑** | 双 lineage (`split_le`；单节点模式仅 `easy_x`) | 单 lineage (`single_le`) | 单 lineage (`single_le`) + ACM | 双 lineage (`split_le`) |
| **本机流量熔断** | — | — | `100 GiB`（约 `107.4 GB`；Flat-Rate Free 固定 `$0/月`，含 100 GB / 100 万次请求） | — |
| **客户端优选** | — | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 AWS 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） |
| **443 探测日志** | 启用 | 启用 | 启用 | 启用 |

### 流量分流链路

- **模式 1（纯 Reality）**：Xray-Core 监听 `443`，合法 Reality 握手走直连（`flow: xtls-rprx-vision`）；其余流量回落 `127.0.0.1:9443` 的 Caddy，按 SNI 分流伪装站（`easy_x` 证书）与订阅站（`easy_x-cdn` 证书）。
- **模式 2（纯 CloudFlare）**：Caddy 以 `bind 0.0.0.0` 仅在 IPv4 监听公网 `443`（与 `IPV6=no` 的 UFW 基线对齐）并以 `easy_x` 证书终结 Cloudflare `Full (strict)` 回源 TLS；UFW 在 `443` 端口仅放行 15 条官方 Cloudflare IPv4 回源段（`CLOUDFLARE_ORIGIN_IPV4_CIDRS`），与 `X-Easy-X-Origin-Key` 形成源站纵深防护（收敛源站 IP 的 `443` 暴露面并拦截绕过 CDN 的直连流量）；校验源站头后以 `h2c://127.0.0.1:10086`（HTTP/2 prior-knowledge，满足 `stream-up` 上行 H2 要求）反代至 XHTTP 入站（`xhttpSettings = {path, mode: "auto"}`、`security: "none"`），并设 `flush_interval -1` 关闭 Caddy 响应缓冲以保障流式下行实时转发，同时承载订阅路由，其余流量展示伪装站。
- **模式 3（Reality + CloudFront）**：Xray-Core 监听 `443`，其余流量回落 `127.0.0.1:9443` 的 Caddy；校验 `X-Easy-X-Origin-Key` 后以 HTTP/1.1 反代至 `127.0.0.1:10086` 的 WebSocket 入站（`adapters/aws_cloudfront.py` 用 `AllViewerExceptHostHeader` 透传 RFC 6455 握手头），其余流量展示伪装站。内置 6 个 AWS 边缘域：`d1.awsstatic.com`、`d0.awsstatic.com`、`l0.awsstatic.com`、`docs.aws.amazon.com`、`awscli.amazonaws.com`、`d7uri8nf7uskq.cloudfront.net`。
- **模式 4（Reality + CloudFlare）**：单 `443` + 双证书 + Transform Rule 架构，Caddy 校验源站头后以 `h2c://127.0.0.1:10086` + `flush_interval -1` 反代至 XHTTP 入站（`Full (strict)`）。内置 6 个 Cloudflare 边缘域：`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`。
- **Reality 密钥族（模式 1 / 3 / 4）**：`xray x25519` 自 25.x 起生成 X25519MLKEM768 密钥（输出标签为 `Password (PublicKey)` 并附带 `Hash32`），因此订阅里的 Mihomo 直连节点固定下发 `support-x25519mlkem768: true`，确保客户端完成对应密钥族握手。
- **CDN 客户端优选（模式 2 / 3 / 4 共用）**：Mihomo 将 6 个固定边缘域收进一个隐藏组——`<CDN 名称>-自动选优`（`url-test`、`hidden: true`、`interval: 300`、`tolerance: 30`、`lazy: true`），以隐藏组形式挂入 `PROXY`；Base64 平铺单 CDN 与 6 个边缘域（`cdnEdgeAddress` 在任意 CDN 模式可设，仅替换该单 CDN 节点的拨号地址）。
- **DNS 分层解耦（全模式）**：服务端（`xray_server.py`）用单源 `8.8.8.8` + `queryStrategy: UseIPv4`（仅发 A 查询），freedom 出站设 `sockopt.domainStrategy: ForceIPv4`（解析失败即拒连）；客户端 Mihomo 模板以纯 IP `default-nameserver`（`223.5.5.5` / `119.29.29.29`）引导解析、`direct-nameserver` 走国内 DoH（`https://223.5.5.5/dns-query`、`https://doh.pub/dns-query`），Fake-IP 段 `198.18.0.1/16` 与 TUN 网段 `198.19.0.1/30` 隔离。`geoip-cn` 仍带 `no-resolve`（不给未收录境外域额外增加一次走 `PROXY` 的 DoH 往返）；未命中的国内域名靠 `geosite-cn` 与内联集合 `direct-services` 覆盖，`geoip-cn` 数据缺口的 CN 段再以 `IP-CIDR` 内联补齐（如 APNIC 的 `116.213.64.0/18`）。

## 2. 安全边界与资源归属

- **SSRF 防护**：服务端路由首条 field 规则引用 `domain/constants.py` 中 12 条 `PRIVATE_IPV4_CIDRS`（回环、私网、CGNAT、链路本地、多播与保留段）与 4 条 `PRIVATE_IPV6_CIDRS`（`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`）并指向 blackhole 出站，`routing.domainStrategy` 为 `IPIfNonMatch`；freedom 出站 `sockopt.domainStrategy: ForceIPv4` 在解析失败时直接拒连；外部聚合节点的 IPv4 字面量执行同一 CIDR 校验；IPv4-mapped 字面量由 Xray 解映射后交由 IPv4 私网段规则统一拦截。
- **密钥隔离**：内存密钥统一封装为 `SecretStr`；`easy_x status --json` 自动脱敏所有密钥、UUID 与路径；`install-identity.json` 仅存身份信息。Cloudflare Token 以 `0600` 存盘，AWS 密钥仅存于进程内存。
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
- **订阅开关**：`state.json` 的 `deploy_subscription` 控制是否渲染 `/subscribe` / `/sub` 路由及 4 份订阅产物（`base64{,-all}.txt`、`mihomo{,-all}.yaml`）；下载名取 `sub_download_name`（默认 `EASY-X`）；发布验收成功后同步清理旧版本遗留的订阅 JSON 文件。
- **规则集镜像**：Mihomo 模板的 7 个远端 rule-provider（`geosite-private` / `geosite-apple-cn` / `geosite-cn` / `geosite-ai` / `geosite-google` / `geoip-cn` / `ads-antiad`）在渲染时把 URL 改为同订阅域名的 `/ruleset/<segment>/<name>.mrs`；`<segment>` 由部署 `owner_token` 派生（增删 `allowedTokens` 不会换段），避免 Mode 1 的固定路径探测指纹。镜像文件缓存在 `/var/lib/easy_x/subscriptions/ruleset/`，`install` / `apply` 与每日 `easy_x-ruleset-refresh.timer`（`easy_x refresh-rulesets`）刷新；单个规则集失败时保留旧文件（非 200、过短、超 `size-limit`、非法 zstd 魔数都不会覆盖）。Caddy 镜像 handle 在模式 2/3/4 随订阅落在源站头守卫作用域内（模式 1 无守卫，靠不可预测路径段）；`uri strip_prefix /ruleset/<segment>` 把请求映射到 `root * .../subscriptions/ruleset/` 下同名文件，file_server 的根目录隔离在 `ruleset/` 内。路由只允许 GET/HEAD（405 拒绝其余方法），并带 `X-Robots-Tag` / `X-Content-Type-Options` / `Cache-Control: no-store` 响应头。`geosite-cn` 不再用 `payload` 兜底（跨内核版本不保证且 MRS 加载后会整体替换），漏网域名统一放进内联 `direct-services`。`ads-antiad` 来自 anti-AD 官方 `mihomo.mrs`；模板在 `captive-portal` 与 QUIC 前置拒绝之后、`proxy-services` 等域名分流之前引用它并 `REJECT`，因此优先级高于后续所有代理与直连域名集合；内联 `direct-services` / `wechat-services` 中已被广告集覆盖的域名已删除。`proxy-services` 的 `+.gvt2.com` 同样会被 anti-AD 覆盖，模板在其前用 `DOMAIN-SUFFIX,gvt2.com,PROXY` 保留 Google Play 连通性监测/诊断的原有分流。FlClash 的 Concord 内核把 `size-limit` 同时用作 MRS 的 zstd 解压窗口上限（不只是下载体积）：`ads-antiad` 上游帧窗口为 8 MiB，因此与 `geosite-cn` 一样取 8 MiB，不能按压缩后的 0.85 MiB 收紧到 2 MiB（否则报 `length limit exceeded`）。

**渲染产物校验范围**：`validate_caddyfile` 在写盘与重载之前对内存中的渲染产物执行 fail-closed 断言，覆盖本仓产出的 Caddyfile 子集：行序与缩进由 `tests/snapshots/` 的 24 份金快照锁定，断言本身校验 `handle` 多重集合、顶层站点集合与 `bind` 地址集合三组安全语义闭集。新增指令或块时须联动更新三处：`renderers/caddy.py` 的 `_parse_caddyfile`、同文件 `validate_caddyfile` 的闭集常量（`_CAMOUFLAGE_HANDLES` / `_SUBSCRIPTION_HANDLES`）与断言，以及 `tests/test_renderers.py::test_caddyfile_parse_matrix` 的 32 组矩阵用例（协议 × 阻断 × 是否部署订阅 × 订阅是否可用）。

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

## 7. TCP 加速（Skyline Speeder / Zabbly / `fq`）

- **统一 sysctl**：所有加速模式共用 `/etc/sysctl.d/99-easy_x.conf`。
- **内核与队列**：运行内核低于 6.12 时自动安装 Zabbly 6.12+ LTS 内核并登记 `easy_x-skyline-setup.service` 供重启后续装；默认出口网卡根队列备份后切换为 `fq`。
- **版本跟随**：Skyline Speeder 解析上游 `releases/latest` 标签并校验 `.sha256` 与二进制版本，`amd64` + glibc ≥ 2.34 使用预编译包，其余走源码编译；解包前清空目标目录并拒收符号链接/硬链接成员。
- **状态报告**：`easy_x status --json` 输出 `skyline_status`（`active` / `pending_reboot` / `pending_activation` / `degraded`）。

## 8. 代码分层与架构门禁

源码位于 `src/easy_x/`，由 [test_architecture.py](../tests/test_architecture.py) 通过 AST 门禁保证单向依赖 DAG、Python 3.10+ 兼容、零第三方依赖及控制流嵌套深度 ≤ 4：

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
│   ├── renderers/        # 纯函数渲染器（xray_server, caddy, subscription, camouflage）
│   ├── adapters/         # 外部系统与云端适配器（含 aws_cli*.py：AWS CLI v2 自动安装与验签）
│   ├── workflows/        # 用例编排与事务状态机
│   └── cli/              # CLI 命令与交互提示
└── tests/                # 架构门禁、契约测试与工作流端到端测试
    ├── test_snapshots.py # Caddyfile / Xray 服务端配置的金快照（仅 EASY_X_UPDATE_SNAPSHOTS=1 时写盘）
    └── snapshots/        # 快照基准：caddy/ 16 份 Caddyfile、xray/ 8 份服务端配置
```
