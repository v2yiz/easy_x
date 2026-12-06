# 系统架构与技术参考

本文档说明 `easy_x` 的三模式网络拓扑、安全边界、订阅事务、主机初始化生命周期、流量保护与代码分层。

## 1. 三模式拓扑总览

`easy_x` 由单一能力矩阵 `TOPOLOGIES`（[topology.py](../src/easy_x/domain/topology.py)）驱动三种部署模式，共用同一套安装状态机、订阅事务引擎与回滚框架。

| 特性 | 模式 1 (`reality`) | 模式 2 (`reality-cloudfront`) | 模式 3 (`reality-cloudflare`) |
| :--- | :--- | :--- | :--- |
| **代理核心** | Xray Core（最新 Release） | Xray Core（最新 Release） | Xray Core（最新 Release） |
| **CDN 提供方** | — | AWS CloudFront | Cloudflare 橙云 |
| **直连 Reality** | TCP `443` | TCP `443` | TCP `443` |
| **CDN 传输协议** | — | VLESS WebSocket | VLESS XHTTP |
| **本机监听端口** | `443`、`127.0.0.1:9443` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` |
| **源站守卫** | Token 鉴权 | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Transform Rule） |
| **证书拓扑** | 双 lineage (`split_le`) | 单 lineage (`single_le`) + ACM | 双 lineage (`split_le`) |
| **本机流量熔断** | — | 985 GiB | — |
| **客户端优选** | — | `cdnEdgeAddress` | Mihomo 保留直连 + 固定大厂域隐藏均载组（`round-robin`，默认沿用 `cf_node_prefix`，可由 `cdnGroupName` 自定义，外加外部聚合节点）；Base64 另含 Globalping 三网优选节点（可选） |
| **443 探测日志** | 启用 | 启用 | 启用 |

### 流量分流链路

- **模式 1（纯 Reality）**：Xray 监听 `443`，合法 Reality 握手走直连；其余流量回落 `127.0.0.1:9443` 的 Caddy，按 SNI 分流伪装站（`easy_x` 证书）与订阅站（`easy_x-cdn` 证书）。
- **模式 2（Reality + CloudFront）**：Xray 监听 `443`，非 Reality 握手回落 `127.0.0.1:9443` 的 Caddy；校验 `X-Easy-X-Origin-Key` 后反代至 `127.0.0.1:10086` 的 VLESS WS 入站，其余流量展示伪装站。
- **模式 3（Reality + CloudFlare）**：同单 `443` 回落架构，Caddy 双证书隔离直连与橙云节点域名，校验 Transform Rule 注入的 `X-Easy-X-Origin-Key` 后经 `h2c` 反代至 `127.0.0.1:10086` 的 VLESS XHTTP 入站（服务端保持 `mode: auto` 兼容，客户端固定下发 `mode: stream-up` 以避免 mihomo 把非 Reality 的 `auto` 降级为 `packet-up` 而导致 `scStreamUpServerSecs` 保活失效）。Cloudflare 控制台需设为 `Full (strict)` 并开启 **Network → gRPC**（公网验收通过不带源站头的 HTTP/2 gRPC 探活同时验证 gRPC 放行与 Transform Rule 注入）。配置 Globalping Token 且部署订阅后，从 Cloudflare 官方 IPv4 段（`/client/v4/ips`，兜底 `ips-v4`）与三档已知优选段求交集并排除回源段 `162.158.0.0/16`，本机并发预检 `SNI + ALPN h2`（冷启动预检 45 个、日常 36 个，各保留 30/24 个送测），由 `easy_x-cloudflare-ip-refresh.timer` 每 3 小时从大陆三网（`AS4134/AS4837/AS9808`）合并探测 TCP Ping（每运营商 2 探针 × 16 包，额度与包数无关）与 HTTPS GET，剔除丢包 >20% 或 HTTPS 不可用的候选后按稳定性（分段丢包曲线 + 抖动惩罚，样本不足 12 个 RTT 时不启用）`0.50` + 延迟 `0.35` + HTTPS TTFB（每运营商取最快探针）`0.15` 综合分（`0–100`，越高越好；另预留 `bandwidth_mbps` 槽位供后续接入实测带宽）各取前 2，写入 `/var/lib/easy_x/cloudflare-cdn-ips.json`（24h TTL）供 Base64 订阅输出；Mihomo 订阅 `PROXY` 组仅保留直连与隐藏均载组（`round-robin`，组名默认沿用 `cf_node_prefix` 并可由 `cdnGroupName` 自定义，聚合 6 个固定大厂 Cloudflare 边缘接入域 `shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`，零额度、冷启动即用；另保留已配置的外部聚合节点）。

## 2. 安全边界与资源归属

- **SSRF 防护**：服务端路由统一引用 `domain/constants.py` 中的 12 条 `PRIVATE_IPV4_CIDRS`（回环、私网、CGNAT、链路本地、多播与保留段）与 `::/0` 进行出口阻断；外部聚合节点的 IPv4 字面量执行同一 CIDR 校验。
- **密钥隔离**：内存密钥统一封装为 `SecretStr`；`easy_x status` 自动脱敏所有密钥、UUID 与路径；`install-identity.json` 仅存身份信息。Cloudflare Token 以 `0600` 存盘，AWS 密钥仅存于进程内存；模式 3 部署订阅时 Globalping Token 同样以 `0600` 存于 `/etc/easy_x/globalping.token`。
- **二进制校验**：Caddy 锁定 `2.11.9` 并校验内置 SHA-512；Xray Core 获取官方最新 Release 并校验随附 `.dgst` SHA-256 及版本自检。
- **云资源归属**：Cloudflare DNS 记录以 `easy_x` 注释前缀标识归属，CloudFront 分发以 `Comment=easy_x-managed` 标识，ACM 证书以 `easy_x-managed=true` 标签标识，确保管理与清理仅作用于受管资源。
- **原子锁与回滚**：写操作通过 `/var/lib/easy_x/runtime-write.lock`（`flock`）串行化；模式 3 的优选刷新另持 `/var/lib/easy_x/preferred-ip-refresh.lock` 防定时器与手动 `refresh-ips` 撞车（探测期不持写锁，只在发布订阅时进入写锁）；安装进度记录于 `/var/lib/easy_x/install-progress.json`，异常时按步骤逆序回滚本机改动。
- **探测持久化**：`easy_x-probe-log.service`（`After=ufw.service`）在开机时自动重建 `GFW_CHK:` iptables `LOG` 规则。

## 3. 订阅事务与分发

订阅发布由 `workflows/subscription_txn.py` 执行「快照 → 纯函数渲染 → 配置校验 → 原子写入 → 重载 → 验收」事务：

- **热重载**：Caddy 通过 `unix//run/easy_x-caddy/admin.sock` 执行 `caddy reload --force` 就地换配置，保持长连接在线。
- **格式自适应**：按 `User-Agent` 或 `&flag=clash|mihomo|meta|stash|yaml` 下发统一低内存 Mihomo YAML，默认及 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表；`&node=all` 合并可选节点。
- **订阅开关**：`state.json` 的 `deploy_subscription` 控制是否渲染 `/subscribe` / `/sub` 路由及 4 份订阅产物；下载名取 `sub_download_name`（默认 `EASY-X`）。

## 4. 主机初始化与应用生命周期

主机基线与节点应用在状态归属与回滚边界上相互独立：

| 阶段 | 入口 | 产物 | 回滚语义 |
| :--- | :--- | :--- | :--- |
| **主机初始化** | 首次 `easy_x install` / `easy_x init` | 基础 apt 包、时区与 NTP、Swap、`/etc/sysctl.d/99-easy_x.conf`、TCP 加速、SSH drop-in、Fail2ban、UFW 基线、`/var/lib/easy_x/host-init.json` | 持久保留，幂等收敛 |
| **应用部署** | `easy_x install` | Xray/Caddy 二进制与单元、证书、订阅产物、伪装站、定时器、mangle、probe-log、`443` 规则、`state.json` | 按 `APPLICATION_STEP_ORDER` 逆序回滚 |

`/var/lib/easy_x/host-init.json`（`0600`）作为主机基线真源，记录 `schema_version`、`tcp_acceleration` 与 `ssh_port`。`install` 与 `apply` 执行前均校验该标记与运行态不变量。

## 5. `apply-cloud` 收敛顺序

1. 校验 Cloudflare Token 与目标 Zone。
2. 模式 2 以云端现状收敛 ACM 证书与 CloudFront 分发，立即落盘 `state.json` 并等待 `Status=Deployed`（上限 900 秒）。
3. 同步各模式 DNS 记录与模式 3 的 Transform Rule，落盘 `state.json`。
4. 执行公网入口探活验收。

瞬时错误重试（最多 3 次，退避 2s/4s）：AWS 限流错误与只读 `5xx`、Cloudflare `429` 与 `GET` 请求的 `5xx`/网络异常自动重试。

## 6. CDN 流量计量与熔断（模式 2）

- **计量与周期**：`adapters/mangle.py` 读取 `127.0.0.1:10086` 下行字节计数，按 UTC 月份 `YYYY-MM` 写入 `/var/lib/easy_x/cdn-traffic.json`，并同步 `/etc/easy_x/caddy/subscription-userinfo`（`expire` 为下月 1 日 00:00 UTC）。
- **检查点先行**：切换阻断或解封前先持久化目标状态（`enforced=false`），待订阅头、Xray 与 Caddy 全部落地后置 `enforced=true`；未收敛状态由下次 `cdn-traffic-sync`、`apply` 或 `edit-sub` 自动补齐。
- **跨月重置**：进入新 UTC 月份时自动清零用量并解除阻断。

## 7. TCP 加速（Skyline Speeder / Zabbly / `fq`）

- **统一 sysctl**：所有加速模式共用 `/etc/sysctl.d/99-easy_x.conf`。
- **内核与队列**：运行内核低于 6.12 时自动安装 Zabbly 6.12+ LTS 内核并登记 `easy_x-skyline-setup.service` 供重启后续装；默认出口网卡根队列备份后切换为 `fq`。
- **版本跟随**：Skyline Speeder 解析上游 `releases/latest` 标签并校验 `.sha256` 与二进制版本，`amd64` + glibc ≥ 2.34 使用预编译包，其余走源码编译。
- **状态报告**：`easy_x status` 输出 `skyline_status`（`active` / `pending_reboot` / `pending_activation` / `degraded`）。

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
│   ├── domain/           # 纯领域层（constants, topology, models, validators, errors, cdn_ip_pool）
│   ├── ports/            # 抽象端口协议（system, cloud, probe）
│   ├── renderers/        # 纯函数渲染器（xray_server, caddy, subscription, camouflage）
│   ├── adapters/         # 外部系统与云端适配器
│   ├── workflows/        # 用例编排与事务状态机
│   └── cli/              # CLI 命令与交互提示
└── tests/                # 架构门禁、单元测试与端到端契约测试
```
