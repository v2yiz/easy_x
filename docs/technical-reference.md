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
| **源站守卫** | —（无 CDN 回源；订阅路径 Token 鉴权） | `X-Easy-X-Origin-Key`（Transform Rule）+ UFW `443` 仅放行 15 条 CF IPv4 回源段 | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Transform Rule） |
| **证书拓扑** | 双 lineage (`split_le`；不部署订阅时仅 `easy_x`) | 单 lineage (`single_le`) | 单 lineage (`single_le`) + ACM | 双 lineage (`split_le`) |
| **本机流量熔断** | — | — | `100 GiB`（约 `107.4 GB`；Flat-Rate Free 基准 100 GB / 100 万次请求、无超额费） | — |
| **客户端优选** | — | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 AWS 边缘域（Mihomo 隐藏组 / Base64 平铺） | 6 个 Cloudflare 边缘域（Mihomo 隐藏组 / Base64 平铺） |
| **443 探测日志** | 启用 | 启用 | 启用 | 启用 |

### 流量分流链路

- **模式 1（纯 Reality）**：Xray-Core 监听 `443`，合法 Reality 握手走直连（`flow: xtls-rprx-vision`）；其余流量回落 `127.0.0.1:9443` 的 Caddy，按 SNI 分流伪装站（`easy_x` 证书）与订阅站（`easy_x-cdn` 证书）。
- **模式 2（纯 CloudFlare）**：Caddy 以 `bind 0.0.0.0` 仅在 IPv4 监听公网 `443`（避免在 `IPV6=no` 的 UFW 基线下通过 IPv6 绕过白名单）并以 `easy_x` 证书终结 Cloudflare `Full (strict)` 回源 TLS；UFW 在 `443` 端口仅放行 15 条官方 Cloudflare IPv4 回源段（`CLOUDFLARE_ORIGIN_IPV4_CIDRS`），与 `X-Easy-X-Origin-Key` 形成源站纵深防护（该措施收敛源站 IP 的 `443` 暴露面、拦截绕过 CDN 直连源站的流量，但不阻止第三方将该橙云域名填入其 Reality `dest` / `serverName`）；校验源站头后以 `h2c://127.0.0.1:10086`（HTTP/2 prior-knowledge；`stream-up` 上行需要 H2，HTTP/1.1 回源会截断它）反代至 XHTTP 入站（`xhttpSettings = {path, mode: "auto"}`、`security: "none"`），并设 `flush_interval -1` 关掉 Caddy 对响应的缓冲（与 `h2c://` 无关，两者各管一头），同时承载订阅路由，其余流量展示伪装站。
- **模式 3（Reality + CloudFront）**：Xray-Core 监听 `443`，其余流量回落 `127.0.0.1:9443` 的 Caddy；校验 `X-Easy-X-Origin-Key` 后以 HTTP/1.1 反代至 `127.0.0.1:10086` 的 WebSocket 入站（`adapters/aws_cloudfront.py` 用 `AllViewerExceptHostHeader` 透传 RFC 6455 握手头），其余流量展示伪装站。内置 6 个 AWS 边缘域：`d1.awsstatic.com`、`d0.awsstatic.com`、`l0.awsstatic.com`、`docs.aws.amazon.com`、`awscli.amazonaws.com`、`d7uri8nf7uskq.cloudfront.net`。
- **模式 4（Reality + CloudFlare）**：单 `443` + 双证书 + Transform Rule 架构，Caddy 校验源站头后以 `h2c://127.0.0.1:10086` + `flush_interval -1` 反代至 XHTTP 入站（`Full (strict)`）。内置 6 个 Cloudflare 边缘域：`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`。
- **Reality 密钥族（模式 1 / 3 / 4）**：`xray x25519` 自 25.x 起生成的是 X25519MLKEM768 可用密钥（输出标签变为 `Password (PublicKey)` 并附带 `Hash32`），因此订阅里的 Mihomo 直连节点固定下发 `support-x25519mlkem768: true`；缺少该开关时客户端只做经典 X25519 握手，与这种密钥族协商不上，表现为握手失败（客户端报「证书可疑 / 连接被拦截」），而 CDN 节点不受影响。
- **CDN 客户端优选（模式 2 / 3 / 4 共用）**：Mihomo 将 6 个固定边缘域收进一个隐藏组——`<CDN 名称>-自动选优`（`url-test`、`hidden: true`、`interval: 300`、`tolerance: 30`、`lazy: true`），直接挂入 `PROXY` 而不单独展开；Base64 平铺单 CDN 与 6 个边缘域（`cdnEdgeAddress` 在任意 CDN 模式可设，仅替换该单 CDN 节点的拨号地址）。
- **DNS 分层解耦（全模式）**：服务端（`xray_server.py`）用单源 `8.8.8.8` + `queryStrategy: UseIPv4`（仅发 A 查询），freedom 出站设 `sockopt.domainStrategy: ForceIPv4`（解析失败即拒连）；客户端 Mihomo 模板以纯 IP `default-nameserver`（`223.5.5.5` / `119.29.29.29`）引导解析、`direct-nameserver` 走国内 DoH（`https://223.5.5.5/dns-query`、`https://doh.pub/dns-query`），Fake-IP 段 `198.18.0.1/16` 与 TUN 网段 `198.19.0.1/30` 隔离。

## 2. 安全边界与资源归属

- **SSRF 防护**：服务端路由首条 field 规则引用 `domain/constants.py` 中 12 条 `PRIVATE_IPV4_CIDRS`（回环、私网、CGNAT、链路本地、多播与保留段）与 4 条 `PRIVATE_IPV6_CIDRS`（`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`）并指向 blackhole 出站，`routing.domainStrategy` 为 `IPIfNonMatch`；freedom 出站 `sockopt.domainStrategy: ForceIPv4` 保证解析失败即拒连、不回落系统解析器；外部聚合节点的 IPv4 字面量执行同一 CIDR 校验。IPv4-mapped 字面量由 Xray 解映射后交由 IPv4 私网段拦截；刻意不写 4-in-6 的 /96，否则 Xray 会因为 IPv4 前缀上限 32 拒绝整份配置。
- **密钥隔离**：内存密钥统一封装为 `SecretStr`；`easy_x status --json` 自动脱敏所有密钥、UUID 与路径；`install-identity.json` 仅存身份信息。Cloudflare Token 以 `0600` 存盘，AWS 密钥仅存于进程内存。
- **二进制校验**：Caddy 锁定 `2.11.9` 并校验内置 SHA-512；Xray 获取官方最新稳定版并核对同名 `.dgst` 里的 `SHA2-256` 摘要，再以 `xray version` 自检；模式 3 的官方 AWS CLI v2 安装脚本下载后先用内嵌 AWS 公钥（固定指纹）验签再执行。
- **云资源归属**：Cloudflare DNS 记录以 `easy_x` 注释前缀标识归属，CloudFront 分发以 `Comment=easy_x-managed` 标识，ACM 证书与受管 AWS WAF Web ACL 均以 `easy_x-managed=true` 标签标识，确保管理、Flat-Rate Free 套餐绑定与清理仅作用于受管资源。
- **模式 2 源站 `443` 白名单**：`install` 与 `apply` 均按「先检未受管放行 → 仅补缺口（先加后删、稳态 0 次写入）→ 清理多余受管 `443` 规则（含遗留受管 `DENY`）→ 回读校验」收敛 15 条 Cloudflare IPv4 回源段，并在其后重建 `GFW_CHK:` `LOG` 规则；Caddy 强制 `bind 0.0.0.0`。只有未限定网卡/目标地址的全局放行才算白名单满足（`on eth1` 与 `to <ip>` 限定规则不再充当证据：来源在回源段内时只补写全局规则，来源在白名单外时按冲突报错）；覆盖整段回源段的超网 `DENY` 报冲突，单 IP 封禁（fail2ban）不误报；删规则前逐条重读编号，避开 fail2ban `ufw insert 1` 的编号漂移。
- **原子锁与回滚**：写操作通过 `/var/lib/easy_x/runtime-write.lock`（`flock`）串行化；安装进度记录于 `/var/lib/easy_x/install-progress.json`，异常时按步骤逆序回滚本机改动。
- **探测持久化**：`easy_x-probe-log.service`（`After=ufw.service`）在开机时自动重建 `GFW_CHK:` iptables `LOG` 规则，限速按 `srcip` 分桶（每源 `10/min`、突发 20），避免公网扫描打空全局令牌桶后丢掉真实回源 SYN。

## 3. 订阅事务与分发

订阅发布由 `workflows/subscription_txn.py` 执行「快照 → 纯函数渲染 → 配置校验 → 原子写入 → 重载 → 验收」事务（配置校验是渲染器里的纯 Python 断言 `validate_caddyfile`，不调用外部二进制）：

- **服务端配置干跑**：`xray run -test -c <临时文件>` 位于 `workflows/container.py` 的 `write_proxy_config` 中，由 `install`、`apply` 与模式 3 流量状态切换调用（正常 `edit-sub` 不触发）。
- **热重载**：Caddy 通过 `unix//run/easy_x-caddy/admin.sock` 执行 `caddy reload --force` 就地换配置，保持长连接在线。
- **格式自适应**：按 `User-Agent` 或 `&flag=clash|mihomo|meta|stash|yaml` 下发统一低内存 Mihomo YAML；默认及 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表；`&node=all` 合并可选节点。
- **订阅开关**：`state.json` 的 `deploy_subscription` 控制是否渲染 `/subscribe` / `/sub` 路由及 4 份订阅产物（`base64{,-all}.txt`、`mihomo{,-all}.yaml`）；下载名取 `sub_download_name`（默认 `EASY-X`）；发布验收成功后会顺手删除旧版本遗留的两份订阅 JSON（本版本只产出上述 4 份，旧格式不再生成）。

**渲染产物校验的边界**：`validate_caddyfile` 只消费本仓渲染器在内存里的产物，唯一职责是渲染器自身回归时在写盘与重载之前 fail-closed；它**不是**防“手工改 `/etc/easy_x/caddy/Caddyfile`”的安全边界——能改这份文件的人已经是 root，改完直接 `caddy reload` 即可，Python 侧任何断言都拦不住。因此它刻意不做成通用 Caddyfile 解析器，只覆盖本仓产出的那个子集：行序与缩进由 `tests/snapshots/` 的金快照锁定，函数本身只表达安全语义（`handle` 多重集合、顶层站点集合、`bind` 地址集合三个小闭集）。已知不覆盖：站点块内、任何 `handle` 之外的插入（如站点级 `file_server` / `respond` / `root`）；行内 `#` 注释伪装的极端组合；守卫定义绑定到具体站点（多站点拓扑）。新增指令或块须联动三处：`renderers/caddy.py` 的 `_parse_caddyfile`（引入新块形态时扩解析器）、同文件 `validate_caddyfile` 的断言（含 `handle` 闭集常量 `_CAMOUFLAGE_HANDLES` / `_SUBSCRIPTION_HANDLES`）、以及 `tests/test_renderers.py::test_caddyfile_parse_matrix` 的 32 组合（协议 × 阻断 × 是否部署订阅 × 订阅是否可用）。`tests/test_snapshots.py` 的 24 份金快照锁的是布局，路径与行序一变它们就红，但换快照不算登记新形状。审计若再次提出同类构造，以本条为准。

## 4. 主机初始化与应用生命周期

主机基线与节点应用在状态归属与回滚边界上相互独立：

| 阶段 | 入口 | 产物 | 回滚语义 |
| :--- | :--- | :--- | :--- |
| **主机初始化** | 首次 `easy_x install` / `easy_x init` | 基础 apt 包、时区与 NTP、Swap、`/etc/sysctl.d/99-easy_x.conf`、TCP 加速、SSH drop-in、Fail2ban、UFW 基线、`/var/lib/easy_x/host-init.json` | 持久保留，幂等收敛 |
| **应用部署** | `easy_x install` | Xray-Core 与 Caddy 二进制及单元、证书、订阅产物、伪装站、定时器、mangle、probe-log、`443` 规则、`state.json` | 按 `APPLICATION_STEP_ORDER` 逆序回滚 |

`/var/lib/easy_x/host-init.json`（`0600`）作为主机基线真源，记录 `schema_version`、`tcp_acceleration` 与 `ssh_port`。`init` 与 `install` 执行前均校验该标记与运行态不变量；`tcp-resume` 只要求该标记存在（且 `tcp_acceleration` 为 `skyline`、`/var/lib/easy_x/kernel-reboot-required` 标记已落盘）并复核重启后的内核版本（`apply` 仅读取 `state.json`）。

## 5. `apply-cloud` 收敛顺序

1. 校验 Cloudflare Token 与目标 Zone。
2. 模式 3 自动安装或跟随最新 AWS CLI v2（下限 `2.36.12`），随后收敛 ACM 证书（并同步校验 `CNAME`）、专属受管 AWS WAF Web ACL、CloudFront 分发（新建分发使用 `PriceClass_All`，收敛时不改动现有 `PriceClass` 并保留已绑定的 `WebACLId`）以及回源 `A` 记录与订阅 `CNAME`，立即落盘 `state.json`（同时将存量高于 `100 GiB` 的流量保护阈值收敛至 `100 GiB`）。待分发关联 Web ACL 并达到 `Status=Deployed`（上限 900 秒）后，幂等绑定 CloudFront Flat-Rate Free 套餐。
3. 同步其余模式 DNS 记录（以及模式 3 不同于回源域名的直连 `A` 记录）与模式 2/4 的 Transform Rule，落盘 `state.json`。
4. 执行公网入口探活验收。

瞬时错误最多 3 次尝试（首次 + 2 次重试，重试前分别退避 2s、4s）：AWS 限流错误与只读 `5xx`、Cloudflare `429` 与 `GET` 请求的 `5xx`/网络异常自动重试。

## 6. CDN 流量计量与熔断（模式 3）

- **计量与周期**：`adapters/mangle.py` 读取 `127.0.0.1:10086` 下行字节计数，按 UTC 月份 `YYYY-MM` 写入 `/var/lib/easy_x/cdn-traffic.json`，并同步 `/etc/easy_x/caddy/subscription-userinfo`（`expire` 为下月 1 日 00:00 UTC）。
- **采样失败**：读不到 `mangle` 计数器时先就地重试（共 3 次、间隔 2 秒，`ensure_rules` 幂等重跑能修好被并发 reload 冲掉的规则）；仍失败才落阻断态并退出非零，等人工 `apply --unblock` 确认。
- **检查点先行**：切换阻断或解封前先持久化目标状态（`enforced=false`），待订阅头、Xray-Core 与 Caddy 全部落地后置 `enforced=true`；未收敛状态由下次 `cdn-traffic-sync`、`apply` 或 `edit-sub` 自动补齐。
- **跨月重置**：进入新 UTC 月份时自动清零用量并解除阻断。
- **跨卸载续算**：`cdn-traffic.json` 不随 `uninstall` 删除，同月重装按该检查点的 `blocked` 状态渲染配置与订阅头（熔断态验收跳过 `10086`），跨月旧检查点自动失效；未收敛态由 `cdn-traffic-sync` 补齐。

## 7. TCP 加速（Skyline Speeder / Zabbly / `fq`）

- **统一 sysctl**：所有加速模式共用 `/etc/sysctl.d/99-easy_x.conf`。
- **内核与队列**：运行内核低于 6.12 时自动安装 Zabbly 6.12+ LTS 内核并登记 `easy_x-skyline-setup.service` 供重启后续装；默认出口网卡根队列备份后切换为 `fq`。
- **版本跟随**：Skyline Speeder 解析上游 `releases/latest` 标签并校验 `.sha256` 与二进制版本，`amd64` + glibc ≥ 2.34 使用预编译包，其余走源码编译。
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
