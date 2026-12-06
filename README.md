# easy_x

面向全新 **Debian 12/13** 与 **Ubuntu 22.04/24.04/26.04 LTS**（amd64 / arm64，IPv4）的单节点代理部署与运维工具。基于 Python 3.10+ 标准库，统一编排 Xray Core、Caddy、UFW、Fail2ban 与 TCP 加速。

## 详细文档

- [前置准备手册](docs/preparation-guide.md)：域名规划、Cloudflare Token 与 AWS 密钥
- [客户端使用指南](docs/client-guide.md)：客户端推荐、订阅导入与常见排查
- [运维与排障指南](docs/operations-guide.md)：日常维护、证书续期、流量保护、卸载与排查
- [系统架构与技术参考](docs/technical-reference.md)：架构设计、四模式拓扑与安全边界

## 开始前准备

- **主机环境**：全新 Debian 12/13 或 Ubuntu 22.04/24.04/26.04 LTS，具备公网 IPv4 与 `root` 权限；云安全组放行 SSH 与 TCP `443`。
- **域名**：1 个托管于 Cloudflare 的根域名，部署时使用其一级子域名。
- **云端凭据**：Cloudflare API Token（全模式）；AWS IAM 密钥（模式 2）。权限明细见 [前置准备手册](docs/preparation-guide.md)。

## SSH 连接保活（建议）

将以下内容追加到本地 SSH 配置文件末尾（macOS/Linux：`~/.ssh/config`；Windows：`C:\Users\<用户名>\.ssh\config`）：

```sshconfig
Host *
    ServerAliveInterval 30
    ServerAliveCountMax 10
    TCPKeepAlive yes
```

## 模式选择

全模式共用单 `443` 端口。模式 1 提供 VLESS Reality 直连，模式 2/3/4 额外提供 CDN 备选链路：

| 模式 | 选项 | 核心与链路协议 | 所需凭据 |
| :--- | :--- | :--- | :--- |
| **1. 纯 Reality** | `1` | Xray · VLESS Reality | Cloudflare Token |
| **2. Reality + CloudFront** | `2` | Xray · VLESS Reality + WebSocket | Cloudflare Token + AWS 密钥 |
| **3. Reality + CloudFlare (Xray)** | `3` | Xray · VLESS Reality + XHTTP | Cloudflare Token |
| **4. Reality + CloudFlare (sing-box)** | `4` | sing-box · VLESS Reality + HTTPUpgrade | Cloudflare Token |

> [!NOTE]
> - **模式 2**：使用 AWS CloudFront（`PriceClass_100`），内置 985 GiB 月度下行流量熔断保护，对齐免费额度。
> - **模式 3**：通过 Cloudflare 橙云转发 XHTTP 备选链路，Zone 需设为 `Full (strict)` 并开启 `Network → gRPC`；仅支持 Mihomo / Base64 订阅（官方 sing-box 不支持 XHTTP）。
> - **模式 4**：复用单 `443` + Transform Rule 源站头守卫架构，核心为锁定版 `sing-box 1.14.4`，备选链路采用 `VLESS + HTTPUpgrade`（无需开启 `Network → gRPC`），除 Base64 与 Mihomo 隐藏均载组外，额外生成 `singbox.json` / `singbox-all.json` 完整订阅（内置 6 域 `urltest` 组、隔离 Fake-IP 段 `198.19.128.0/17` 与代理 DNS 顺序主备超时封顶），可直接导入官方 SFA / SFI / SFM 客户端。

**<span style="color:red">模式推荐：</span>**

- **<span style="color:red">线路好 + 不需要备用链路，选模式 1</span>**
- **<span style="color:red">线路好 + 有可用信用卡，选模式 2</span>**
- **<span style="color:red">线路好 + 无可用信用卡（仅用 Mihomo/小火箭），选模式 3</span>**
- **<span style="color:red">线路好 + 无可用信用卡（需用 sing-box 官方客户端或免开 gRPC），选模式 4</span>**

## 一键安装

在交互终端中执行：

```bash
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) install'
```

核心交互选项：

- **TCP 加速**：`1` skyline（默认）/ `2` bbr / `3` default
- **SSH 端口**（首次初始化或初始化未完成时）：`1` 迁到 `22222`（默认，并把镜像自带的 `Port 22` 注释掉）/ `2` 保持现状（不迁移，回到镜像自带的 `22`）/ `3` 手工输入
- **部署模式**：`1` 纯 Reality（默认）/ `2` Reality + CloudFront / `3` Reality + CloudFlare (Xray) / `4` Reality + CloudFlare (sing-box)
- **订阅部署**：`1` 部署订阅（默认）/ `2` 仅输出节点 URI
- **CDN 优选前缀**（模式 2）：回车采用自动生成的 10 位前缀
- **定时重启**：`1` 每天 04:00（默认）/ `2` 自定义小时 / `3` 关闭（支持 `--reboot-hour <0-23>`）

安装完成后按提示重启一次主机，使内核与 TCP 加速生效。迁到新端口后先在云安全组放行，再用 `ssh -p <新端口>` 另开终端验证可达。初始化完成后想再改端口，执行 `sudo easy_x init`（默认迁至 `22222`）。

## 客户端导入

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可。随时查看执行：

```bash
sudo easy_x show
```

推荐 **FlClash / Clash Verge Rev / Clash Mi**（Mihomo ≥ 1.19.9），模式 4 同时支持官方 **sing-box（SFA / SFI / SFM）** 直连导入，亦兼容 **Shadowrocket / v2rayN** 等客户端。详见 [客户端使用指南](docs/client-guide.md)。

## 常用命令

所有运维命令均以 `sudo` 执行，完整说明见 [运维与排障指南](docs/operations-guide.md)：

| 命令 | 说明 |
| :--- | :--- |
| `easy_x init` | 主机初始化；交互迁移 SSH 端口，或修复端口侧漂移 |
| `easy_x status` | 查看服务状态、本月 CDN 流量与脱敏配置 |
| `easy_x show` | 查看订阅链接与节点 URI |
| `easy_x apply` | 在本机重建代理、Caddy 与订阅配置 |
| `easy_x apply-cloud` | 同步收敛云端 DNS、CDN 与证书资源 |
| `easy_x renew-cert` | 续期 TLS 证书并重载 Caddy |
| `easy_x upgrade` | 更新 easy_x 代码 |
| `easy_x update-core` | 更新代理核心（Xray 或 sing-box）与 Caddy 并重启 |
| `easy_x uninstall` | 清理关联云端资源并回滚本机部署 |

## 核心特性

- **单端口复用**：公网仅开放 TCP `443`，直连 Reality 与 CDN 回源、订阅及伪装站统一分流。
- **源站保护**：模式 2/3/4 通过 `X-Easy-X-Origin-Key` 校验回源请求，其余流量静默展示伪装站；全模式集成 UFW、Fail2ban 与内网 SSRF 阻断。
- **流量熔断**：模式 2 内置 985 GiB 月度流量保护，达阈值自动切换阻断态，次月 UTC 零点自动恢复。
- **探测分析**：自动记录 `443` 端口主动探测日志，可通过 `sudo easy_x hellogfw` 统计分析。
