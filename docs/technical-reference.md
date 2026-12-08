# 系统架构与技术参考

本文档说明 `easy_x` 的四模式网络拓扑、安全边界、订阅事务、主机初始化生命周期、流量保护与代码分层。

## 1. 四模式拓扑总览

`easy_x` 由单一能力矩阵 `TOPOLOGIES`（[topology.py](../src/easy_x/domain/topology.py)）驱动四种部署模式，全模式统一采用最新稳定版 `sing-box` 作为代理核心，共用同一套安装状态机、订阅事务引擎与回滚框架。

| 特性 | 模式 1 (`reality`) | 模式 2 (`cloudflare`) | 模式 3 (`reality-cloudfront`) | 模式 4 (`reality-cloudflare`) |
| :--- | :--- | :--- | :--- | :--- |
| **代理核心** | sing-box（最新稳定版） | sing-box（最新稳定版） | sing-box（最新稳定版） | sing-box（最新稳定版） |
| **CDN 提供方** | — | Cloudflare 橙云 | AWS CloudFront | Cloudflare 橙云 |
| **直连 Reality** | TCP `443` | — | TCP `443` | TCP `443` |
| **CDN 传输协议** | — | VLESS HTTPUpgrade | VLESS WebSocket | VLESS HTTPUpgrade |
| **本机监听端口** | `443`、`127.0.0.1:9443` | `443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` |
| **源站守卫** | Token 鉴权 | `X-Easy-X-Origin-Key`（Transform Rule） | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Transform Rule） |
| **证书拓扑** | 双 lineage (`split_le`) | 单 lineage (`single_le`) | 单 lineage (`single_le`) + ACM | 双 lineage (`split_le`) |
| **本机流量熔断** | — | — | 100 GiB（约 107 GB；Flat-Rate Free 基准 100 GB / 100 万次请求、无超额费） | — |
| **客户端优选** | — | 6 固定大厂域：Mihomo 两个隐藏组 `<前缀>-负载均衡`（`round-robin` / `hidden: true` / `lazy: true`）与 `<前缀>-自动选优`（`url-test` / `hidden: true` / `lazy: true`），sing-box 只有一个 `urltest`（tag 同自动选优组名） | 同模式 2 结构（6 固定 AWS 域，Mihomo 两个隐藏组 `<前缀>-负载均衡` / `lazy: true` 与 `<前缀>-自动选优` / `lazy: true`，sing-box `urltest` tag 同自动选优组名） | 同模式 2 结构（6 固定大厂域）；sing-box JSON 内置 6 域 `urltest` 组（`5m` / `30ms` 容差 / `14m` 空闲超时）；Base64 平铺（单 CDN 节点亦支持 `cdnEdgeAddress`） |
| **443 探测日志** | 启用 | 启用 | 启用 | 启用 |

### 流量分流链路

- **模式 1（纯 Reality）**：sing-box 监听 `443`，合法 Reality 握手走直连；其余流量回落 `127.0.0.1:9443` 的 Caddy，按 SNI 分流伪装站（`easy_x` 证书）与订阅站（`easy_x-cdn` 证书）。
- **模式 2（纯 CloudFlare）**：Caddy 直接监听公网 `443` 并以单张 `easy_x` 证书终结 Cloudflare `Full (strict)` 回源 TLS；校验 `X-Easy-X-Origin-Key` 后反代至 `127.0.0.1:10086` 的 VLESS HTTPUpgrade 入站并提供订阅路由，其余探测流量展示伪装站。客户端订阅结构复用模式 4 的 6 个固定大厂边缘域：Mihomo 两个隐藏的 6 域组：`<CDN 名称>-负载均衡`（`hidden: true` / `lazy: true`）与 `<CDN 名称>-自动选优` `url-test` 组（`hidden: true` / `interval 300` / `tolerance 30` / `lazy: true`，两者都挂在 `PROXY` 里，面板不单独展开），sing-box 只有一个 `urltest` 组（无 `hidden` 概念，tag 同为 `<CDN 名称>-自动选优`），Base64 平铺输出。
- **模式 3（Reality + CloudFront）**：sing-box 监听 `443`，其余流量回落 `127.0.0.1:9443` 的 Caddy；校验 `X-Easy-X-Origin-Key` 后以标准 HTTP/1.1 反代至 `127.0.0.1:10086` 的 VLESS WebSocket 入站（`adapters/aws_cloudfront.py` 使用 `AllViewerExceptHostHeader` 透传 RFC 6455 握手头），其余流量展示伪装站。内置 6 个固定 AWS CloudFront 边缘接入域（`d1.awsstatic.com`、`d0.awsstatic.com`、`l0.awsstatic.com`、`docs.aws.amazon.com`、`awscli.amazonaws.com`、`d7uri8nf7uskq.cloudfront.net`），Mihomo 收进隐藏的 `<CDN 名称>-负载均衡` 组（`hidden: true` / `lazy: true`），另设隐藏的 `<CDN 名称>-自动选优` 组（`url-test` / `hidden: true` / `interval 300` / `tolerance 30` / `lazy: true`）从 6 域里自动选最快，两组都挂在 `PROXY` 里，sing-box JSON 同样只聚合进一个 `urltest` 组（tag 同名），Base64 平铺输出。
- **模式 4（Reality + CloudFlare）**：单 `443` + 双证书 + Transform Rule 架构，Caddy 校验源站头后以标准 HTTP/1.1 反代至 `127.0.0.1:10086` 的 VLESS HTTPUpgrade 入站，Zone 设为 Cloudflare `Full (strict)`。内置 6 个固定大厂 Cloudflare 边缘接入域（`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`），Mihomo 收进隐藏的 `<CDN 名称>-负载均衡` 组（`hidden: true` / `lazy: true`），另设隐藏的 `<CDN 名称>-自动选优` 组（`url-test` / `hidden: true` / `interval 300` / `tolerance 30` / `lazy: true`）从 6 域里自动选最快，两组都挂在 `PROXY` 里，sing-box JSON 同样只聚合进一个 `urltest` 组（tag 同名），Base64 平铺输出。
- **DNS 分层解耦（全模式）**：服务端（`singbox_server.py`）使用单源 `udp/8.8.8.8`（海外出口解析与 ECS 就近调度），客户端 `route.default_domain_resolver` 使用 `dns-cn`（阿里纯 IP DoH `https://223.5.5.5`，保障国内引导解析可达），Fake-IP 段 `198.19.128.0/17` 与 TUN 网段隔离。

## 2. 安全边界与资源归属

- **SSRF 防护**：服务端路由统一引用 `domain/constants.py` 中的 12 条 `PRIVATE_IPV4_CIDRS`（回环、私网、CGNAT、链路本地、多播与保留段）及 `ip_is_private` 进行出口阻断；外部聚合节点的 IPv4 字面量执行同一 CIDR 校验。
- **密钥隔离**：内存密钥统一封装为 `SecretStr`；`easy_x status` 自动脱敏所有密钥、UUID 与路径；`install-identity.json` 仅存身份信息。Cloudflare Token 以 `0600` 存盘，AWS 密钥仅存于进程内存。
- **二进制校验**：Caddy 锁定 `2.11.9` 并校验内置 SHA-512；sing-box 获取官方最新稳定版并校验 GitHub Release 资产 SHA-256 及 `sing-box version` 自检；模式 3 的官方 AWS CLI v2 安装脚本下载后先用内嵌 AWS 公钥（固定指纹）验签再执行。
- **云资源归属**：Cloudflare DNS 记录以 `easy_x` 注释前缀标识归属，CloudFront 分发以 `Comment=easy_x-managed` 标识，ACM 证书与受管 AWS WAF Web ACL 均以 `easy_x-managed=true` 标签标识，确保管理、Flat-Rate Free 套餐绑定与清理仅作用于受管资源。
- **原子锁与回滚**：写操作通过 `/var/lib/easy_x/runtime-write.lock`（`flock`）串行化；安装进度记录于 `/var/lib/easy_x/install-progress.json`，异常时按步骤逆序回滚本机改动。
- **探测持久化**：`easy_x-probe-log.service`（`After=ufw.service`）在开机时自动重建 `GFW_CHK:` iptables `LOG` 规则。

## 3. 订阅事务与分发

订阅发布由 `workflows/subscription_txn.py` 执行「快照 → 纯函数渲染 → 配置校验（含 `sing-box check -c`）→ 原子写入 → 重载 → 验收」事务：

- **热重载**：Caddy 通过 `unix//run/easy_x-caddy/admin.sock` 执行 `caddy reload --force` 就地换配置，保持长连接在线。
- **格式自适应**：全模式均支持按 `&flag=singbox|sing-box` 或官方客户端 `User-Agent` 前缀（`SFA` / `SFI` / `SFM` / `SFT` / `SFW` / `SFL (sing-box ...)`）下发完整 sing-box JSON；按 `User-Agent` 或 `&flag=clash|mihomo|meta|stash|yaml` 下发统一低内存 Mihomo YAML；默认及 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表；`&node=all` 合并可选节点。
- **订阅开关**：`state.json` 的 `deploy_subscription` 控制是否渲染 `/subscribe` / `/sub` 路由及 6 份订阅产物（`base64{,-all}.txt`、`mihomo{,-all}.yaml`、`singbox{,-all}.json`）；下载名取 `sub_download_name`（默认 `EASY-X`）。

## 4. 主机初始化与应用生命周期

主机基线与节点应用在状态归属与回滚边界上相互独立：

| 阶段 | 入口 | 产物 | 回滚语义 |
| :--- | :--- | :--- | :--- |
| **主机初始化** | 首次 `easy_x install` / `easy_x init` | 基础 apt 包、时区与 NTP、Swap、`/etc/sysctl.d/99-easy_x.conf`、TCP 加速、SSH drop-in、Fail2ban、UFW 基线、`/var/lib/easy_x/host-init.json` | 持久保留，幂等收敛 |
| **应用部署** | `easy_x install` | sing-box 与 Caddy 二进制及单元、证书、订阅产物、伪装站、定时器、mangle、probe-log、`443` 规则、`state.json` | 按 `APPLICATION_STEP_ORDER` 逆序回滚 |

`/var/lib/easy_x/host-init.json`（`0600`）作为主机基线真源，记录 `schema_version`、`tcp_acceleration` 与 `ssh_port`。`install` 与 `apply` 执行前均校验该标记与运行态不变量。

## 5. `apply-cloud` 收敛顺序

1. 校验 Cloudflare Token 与目标 Zone。
2. 模式 3 自动安装或跟随最新 AWS CLI v2（下限 `2.36.12`），随后以云端现状收敛 ACM 证书、专属受管 AWS WAF Web ACL 与 CloudFront 分发（新建分发使用 `PriceClass_All`，收敛时不改动现有 `PriceClass` 并保留已绑定的 `WebACLId`），立即落盘 `state.json`（同时将存量高于 `100 GiB` 的流量保护阈值收敛至 `100 GiB`）。因 AWS 要求分发先关联 Web ACL 并达到 `Status=Deployed` 才允许绑定 Flat-Rate 套餐，流程会先等待部署完成（上限 900 秒），再幂等绑定 CloudFront Flat-Rate Free 套餐。
3. 同步各模式 DNS 记录与模式 2/4 的 Transform Rule，落盘 `state.json`。
4. 执行公网入口探活验收。

瞬时错误重试（最多 3 次，退避 2s/4s）：AWS 限流错误与只读 `5xx`、Cloudflare `429` 与 `GET` 请求的 `5xx`/网络异常自动重试。

## 6. CDN 流量计量与熔断（模式 3）

- **计量与周期**：`adapters/mangle.py` 读取 `127.0.0.1:10086` 下行字节计数，按 UTC 月份 `YYYY-MM` 写入 `/var/lib/easy_x/cdn-traffic.json`，并同步 `/etc/easy_x/caddy/subscription-userinfo`（`expire` 为下月 1 日 00:00 UTC）。
- **采样失败**：读不到 `mangle` 计数器时先就地重试（共 3 次、间隔 2 秒，`ensure_rules` 幂等重跑能修好被并发 reload 冲掉的规则）；仍失败才落阻断态并退出非零，等人工 `apply --unblock` 确认。
- **检查点先行**：切换阻断或解封前先持久化目标状态（`enforced=false`），待订阅头、sing-box 与 Caddy 全部落地后置 `enforced=true`；未收敛状态由下次 `cdn-traffic-sync`、`apply` 或 `edit-sub` 自动补齐。
- **跨月重置**：进入新 UTC 月份时自动清零用量并解除阻断。
- **跨卸载续算**：`cdn-traffic.json` 不随 `uninstall` 删除，同月重装按该检查点的 `blocked` 状态渲染配置与订阅头（熔断态验收跳过 `10086`），跨月旧检查点自动失效；未收敛态由 `cdn-traffic-sync` 补齐。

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
│   ├── templates/        # 静态模板（mihomo.yaml、singbox.json、伪装页、聚合节点示例）
│   ├── domain/           # 纯领域层（constants, topology, models, validators, errors, cdn_edges）
│   ├── ports/            # 抽象端口协议（system, cloud）
│   ├── renderers/        # 纯函数渲染器（singbox_server, caddy, subscription, camouflage）
│   ├── adapters/         # 外部系统与云端适配器（含 aws_cli*.py：AWS CLI v2 自动安装与验签）
│   ├── workflows/        # 用例编排与事务状态机
│   └── cli/              # CLI 命令与交互提示
└── tests/                # 架构门禁、单元测试与端到端契约测试
```
