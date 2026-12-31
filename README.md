# easy_x

面向全新 **Debian 12/13** 与 **Ubuntu 22.04/24.04/26.04 LTS**（amd64 / arm64，IPv4）的单节点代理部署与运维工具。基于 Python 3.10+ 标准库，统一编排 Xray-Core、Caddy、UFW、Fail2ban 与 TCP 加速。

## 详细文档

- [前置准备手册](docs/preparation-guide.md)：域名规划、Cloudflare Token 与 AWS 密钥
- [客户端使用指南](docs/client-guide.md)：客户端推荐、订阅导入与常见排查
- [运维与排障指南](docs/operations-guide.md)：日常维护、证书续期、流量保护、卸载与排查
- [系统架构与技术参考](docs/technical-reference.md)：架构设计、四模式拓扑与安全边界

## 开始前准备

- **主机环境**：全新 Debian 12/13 或 Ubuntu 22.04/24.04/26.04 LTS，具备公网 IPv4 与 `root` 权限；云安全组放行 SSH 与 TCP `443`。
- **域名**：1 个托管于 Cloudflare 的根域名，部署时使用其一级子域名（模式 2 需 1 个，模式 1/3/4 需 2 个；模式 1 仅输出节点时也只需 1 个）。
- **云端凭据**：Cloudflare API Token（全模式）；AWS IAM 密钥（模式 3）。权限明细见 [前置准备手册](docs/preparation-guide.md)。

## SSH 连接保活（建议）

将以下内容追加到本地 SSH 配置文件末尾（macOS/Linux：`~/.ssh/config`；Windows：`C:\Users\<用户名>\.ssh\config`）：

```sshconfig
Host *
    ServerAliveInterval 30
    ServerAliveCountMax 10
    TCPKeepAlive yes
```

## 模式选择

全模式统一使用最新稳定版 Xray-Core 并共用单 `443` 端口，均提供 Base64 与 Mihomo YAML 两种格式共 4 份订阅产物（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`）。模式 1 提供纯 VLESS Reality 直连，模式 2 提供纯 Cloudflare CDN 链路，模式 3/4 提供 Reality 直连 + CDN 备选双链路：

| 模式 | 选项 | 核心与链路协议 | 所需凭据 |
| :--- | :--- | :--- | :--- |
| **1. 纯 Reality** | `1` | Xray · VLESS Reality + Vision | Cloudflare Token |
| **2. 纯 CloudFlare** | `2` | Xray · VLESS XHTTP | Cloudflare Token |
| **3. Reality + CloudFront** | `3` | Xray · VLESS Reality + WebSocket | Cloudflare Token + AWS 密钥 |
| **4. Reality + CloudFlare** | `4` | Xray · VLESS Reality + XHTTP | Cloudflare Token |

> [!NOTE]
> - **模式 2 / 模式 4**：通过 Cloudflare 橙云转发 `VLESS + XHTTP`（服务端 `mode: auto`、客户端 `packet-up` + 动态 ECH，外层 SNI 统一为 `cloudflare-ech.com`），Zone 设为 `Full (strict)`，内置 6 个固定边缘接入域；模式 2 仅需 1 个一级子域名，由 Caddy 监听 IPv4 `443` 并由 UFW 仅放行 15 条官方 Cloudflare IPv4 回源段。Caddy 以 `h2c://` 回源，需在 Cloudflare **Network → gRPC** 手动开启 gRPC（保留 `stream-up` 回退路径）。
> - **模式 3**：使用 AWS CloudFront **Flat-Rate Free 套餐**（固定 `$0/月`，含 100 GB/月基准流量与 100 万次请求，需标准付费计划 AWS 账号），自动安装官方 **AWS CLI v2**（≥ `2.36.12`，跟随官方最新版并经内嵌固定指纹公钥验签），并编排 ACM 证书、受管 AWS WAF Web ACL（默认 `Allow`）与全球分发；内置 6 个固定 AWS 边缘接入域，走 RFC 6455 `WebSocket`（`AllViewerExceptHostHeader`），并提供 `100 GiB`（约 `107.4 GB`）月度下行熔断保护。

**<span style="color:red">模式推荐：</span>**

- **<span style="color:red">线路好 + 仅需直连链路，选模式 1</span>**
- **<span style="color:red">线路一般 / 仅需 CDN 隐藏源站 IP，选模式 2</span>**
- **<span style="color:red">线路好 + 有可用信用卡并希望 CDN 链路的效果也很好，选模式 3</span>**
- **<span style="color:red">线路好 + 通过 Cloudflare 提供免费 CDN 备用链路，选模式 4</span>**

## 一键安装

> [!IMPORTANT]
> 本文与各分册中的命令均需 `root` 权限：已以 `root` 登录时直接执行；非 `root` 用户请在命令前加 `sudo`（`-h` / `--help`、`--version` 与 `hellogfw --log-file` 等只读分析除外）。

在交互终端中执行：

```bash
bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) install'
```

核心交互选项：

- **TCP 加速**：`1` skyline（默认）/ `2` bbr / `3` default
- **SSH 端口**（首次初始化）：`1` 迁至 `22222`（默认）/ `2` 保持现状 / `3` 手工输入
- **部署模式**：`1` 纯 Reality（默认）/ `2` 纯 CloudFlare / `3` Reality + CloudFront / `4` Reality + CloudFlare
- **订阅部署**：`1` 部署订阅（默认；输出订阅链接并用 Token 鉴权）/ `2` 仅输出节点链接（不建订阅站点与证书）
- **定时重启**：`1` 每天 04:00（默认）/ `2` 自定义小时 / `3` 关闭（支持 `--reboot-hour <0-23>`）

安装完成后按提示重启一次主机以生效内核与 TCP 加速；若迁移了 SSH 端口，先在云安全组放行并用 `ssh -p <新端口>` 验证可达。当前内核低于 6.12 时，`skyline` 会先安装 Zabbly 内核并在重启后自动续装（也可手动执行 `easy_x tcp-resume`）。后续修改端口执行 `easy_x init`。

## 客户端导入

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可。随时查看执行：

```bash
easy_x show
```

全模式均支持 **Mihomo 内核客户端**（FlClash / Clash Verge Rev / Clash Mi / Clash Meta for Android / Bettbox / Mihomo Core，需 Mihomo ≥ 1.19.23）与 **Xray 系客户端**（v2rayN / v2rayNG / Shadowrocket / Happ / OneXray，需支持 XHTTP 传输；模式 2 / 4 的 ECH 另需 Xray-core ≥ 25.7.26），直接导入订阅链接即可。详见 [客户端使用指南](docs/client-guide.md)。

## 常用命令

所有运维命令均需 `root` 权限（非 `root` 用户加 `sudo`，只读分析等例外见上），完整说明见 [运维与排障指南](docs/operations-guide.md)：

| 命令 | 说明 |
| :--- | :--- |
| `easy_x install` | 交互式全量部署（模式、域名、凭据、订阅与定时重启） |
| `easy_x init` | 主机初始化；交互迁移 SSH 端口，或修复端口侧漂移 |
| `easy_x status` | 查看服务状态、本月 CDN 流量与 Skyline 状态（`--json` 含脱敏配置） |
| `easy_x show` | 查看订阅链接与按用户列出的节点 URI（别名 `subscription`） |
| `easy_x apply` | 在本机重建代理、Caddy 与订阅配置（模式 3 支持 `--blocked` / `--unblock`） |
| `easy_x apply-cloud` | 同步收敛云端 DNS、CDN 与证书资源 |
| `easy_x edit-sub` | 修改订阅名称、节点名、多用户 Token 与外部聚合节点 |
| `easy_x renew-cert` | 续期 TLS 证书并重载 Caddy |
| `easy_x hellogfw` | 分析 443 端口主动探测日志 |
| `easy_x users-traffic` | 查看按用户流量用量（`--json` 机器可读） |
| `easy_x user-traffic-sync` | 立即采样并按用户累计流量（60 秒定时器也会调用） |
| `easy_x refresh-rulesets` | 刷新 7 个 Mihomo 远端规则集镜像（每日定时器也会调用） |
| `easy_x upgrade` | 更新 easy_x 代码与启动器（`--ref` 可锁定分支或标签） |
| `easy_x update-core` | 更新 Xray-Core（最新稳定版，可用 `--xray-version` 指定）与锁定版 Caddy `2.11.9` 并重启 |
| `easy_x uninstall` | 清理关联云端资源并回滚本机部署 |

## 核心特性

- **单端口复用**：业务入口统一收敛在 TCP `443`（模式 2 仅对 Cloudflare IPv4 回源段放行），承载代理、CDN 回源、订阅与伪装站分流。
- **源站保护**：模式 2/3/4 通过 `X-Easy-X-Origin-Key` 校验回源请求（模式 2 叠加 Cloudflare 回源段 UFW 白名单），其余流量展示伪装站；全模式集成 UFW、Fail2ban 与内网 SSRF 阻断。
- **流量熔断**：模式 3 内置 `100 GiB`（约 `107.4 GB`）月度下行保护，达阈值自动切换阻断态，次月 UTC 零点自动恢复。
- **按用户流量计量**：每用户独立 VLESS UUID，Xray 原生用户统计器按用户名累计上下行到本地账本（60 秒采样，`easy_x users-traffic` 查看）；用户侧仅需更新订阅。
- **探测分析**：自动记录 `443` 端口主动探测日志，可通过 `easy_x hellogfw` 统计分析。
- **规则集自托管**：Mihomo 订阅的 7 个远端规则集（`geosite-private`、`geosite-apple-cn`、`geosite-cn`、`geosite-ai`、`geosite-google`、`geoip-cn`、`ads-antiad`）镜像到本机同域名的不可预测路径段，由每日定时器自动刷新。
- **内置去广告**：Mihomo 订阅在 `captive-portal` 等前置规则之后、域名分流之前用 anti-AD 规则集直接 `REJECT` 广告域；与其重叠的旧直连域名已删除。

## 开源协议

本项目采用 **MIT + No Capture License (MITNC-1.1)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`），Source-Available（非 OSI 开源），详见 [LICENSE](./LICENSE)。

