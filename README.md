# easy_x

专为全新 **Debian 12/13** 与 **Ubuntu 22.04/24.04/26.04 LTS**（amd64 / arm64，仅 IPv4）设计的单节点代理部署与运维工具。基于 Python 3.10+ 零第三方依赖，统一编排 Xray Core、Caddy、UFW、Fail2ban 与 TCP 加速。

---

## 详细文档

- [前置准备手册](docs/preparation-guide.md)：域名规划、Cloudflare Token 与 AWS 密钥准备
- [客户端使用指南](docs/client-guide.md)：客户端推荐、订阅导入与分流排障
- [运维与排障指南](docs/operations-guide.md)：日常维护、证书续期、流量保护与卸载
- [系统架构与技术参考](docs/technical-reference.md)：架构设计、双模式拓扑与安全边界

---

## 开始前准备

- **主机环境**：全新 Debian 12/13 或 Ubuntu 22.04/24.04/26.04 LTS，具备公网 IPv4 与 `root` 权限；安全组放行 SSH 与 TCP `443`。
- **域名**：1 个托管于 Cloudflare 的根域名（仅使用其一级子域名，不可用根域名本身）。
- **云端凭据**：Cloudflare API Token（全模式）；AWS IAM 密钥（仅模式 1）。权限明细见 [前置准备手册](docs/preparation-guide.md)。

---

## 开始前：SSH 连接保活（建议配置）

建议在本地客户端配置 SSH 保活（macOS/Linux 为 `~/.ssh/config`，Windows 为 `C:\Users\<用户名>\.ssh\config`；**务必追加在文件最底部**，避免通用匹配覆盖特定主机配置）：

```sshconfig
# 追加到 ~/.ssh/config（Windows 为 C:\Users\<用户名>\.ssh\config）最底部（务必放最下面）
Host *
    ServerAliveInterval 30
    ServerAliveCountMax 10
    TCPKeepAlive yes
```

---

## 模式选择

全模式均使用单 `443` 端口，同时提供直连（VLESS Reality）与 CDN 备选链路：

| 模式 | 交互选项 | 链路协议 | 所需凭据 |
| :--- | :--- | :--- | :--- |
| **1. Reality + CloudFront** | `1` | VLESS Reality + WebSocket | Cloudflare Token + AWS 密钥 |
| **2. Reality + CloudFlare** | `2` | VLESS Reality + XHTTP | Cloudflare Token |

> [!WARNING]
> - **模式 2** 通过 Cloudflare CDN 代理流量，违反其服务条款，存在封号风险。
> - **模式 1** 使用 AWS CloudFront，注册需绑定信用卡，月流量超过 1 TB 会产生费用（内置 985 GiB 近似熔断保护）。

---

## 一键安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) install
```

> 需 `root` 权限，普通用户请先执行 `sudo -i` 切至 `root` 后运行，且必须在**交互终端**里执行（没有终端会直接拒绝；本工具没有非交互模式）。所有部署值都在问答里输入：加速模式最先问（`1` skyline 默认 / `2` bbr / `3` 不加速），订阅字段里会给出一个随机生成的 10 位「CDN 优选前缀」（回车采用，首位字母、其后字母或数字，按模式拼成 `cdnEdgeAddress`），凭据收齐后再问定时重启策略（`1` 每天凌晨 4 点默认 / `2` 自定义小时 / `3` 不配置，亦可用 `--reboot-hour <0-23>` 直接指定）。若检测到上次未完成的安装，会先问怎么处理（`1` 继续上次安装默认 / `2` 清理本机残留后重装 / `3` 取消）。安装成功后**必须重启一次**（加速与内核改动才会生效）：结束时会给「立即重启 / 稍后自己重启」二选一，选立即重启需手输 `REBOOT`。SSH 端口**不归安装管**，需要迁移时单独运行 `sudo easy_x init` 选择新端口（`1` 迁到 `22222` 默认、`2` 保持现状、`3` 手工输入），迁移后必须在云厂商安全组放行新端口，并按提示另开终端用新端口验证；`init` 结束时可选择收掉旧端口的 UFW 放行并重启。详见 [运维与排障指南](docs/operations-guide.md) 与 `easy_x install --help`。

---

## 客户端导入

安装结束（`easy_x install`）会直接打印订阅链接与节点 URI，复制订阅链接导入客户端即可。需要重新查看时执行：

```bash
sudo easy_x show
```

推荐 **FlClash / Clash Verge Rev / Clash Mi**（Mihomo ≥ 1.19.9），也支持 **Shadowrocket / v2rayN** 等通用客户端。详情见 [客户端使用指南](docs/client-guide.md)。

---

## 常用运维命令

所有命令需 `root` 权限（或加 `sudo`），完整命令说明见 [运维与排障指南](docs/operations-guide.md)：

| 命令 | 说明 |
| :--- | :--- |
| `easy_x init` | 主机初始化；已初始化时用于交互迁移 SSH 端口（`1` 22222 / `2` 保持现状 / `3` 手输） |
| `easy_x status` | 查看服务状态、本月 CDN 流量与脱敏配置 |
| `easy_x show` | 查看订阅链接与节点 URI |
| `easy_x apply` | 仅在本地重建代理与订阅配置 |
| `easy_x apply-cloud` | 同步收敛 DNS、CloudFront 与 Transform Rule |
| `easy_x renew-cert` | 续期 TLS 证书并重载 Caddy |
| `easy_x upgrade` | 更新 easy_x 自身代码，之后按需 `apply` |
| `easy_x update-core` | 重新校验更新 Xray / Caddy 核心并重启 |
| `easy_x uninstall` | 清理关联云端资源并回滚本机配置与防火墙 |

---

## 核心特性

- **双链路防失联**：直连（VLESS Reality）与 CDN 回源共用 `443` 端口，日常可按网络状况切换。
- **源站隔离与防爆破**：仅校验通过的 CDN 回源请求进入代理，其余流量静默回落伪装站；集成 UFW 与 Fail2ban。
- **流量与网段保护**：模式 1 内置 985 GiB CloudFront 流量熔断；服务端拦截回环与保留网段以防 SSRF。
- **主动探测分析**：记录直连 `443` 异常探测日志，可通过 `sudo easy_x hellogfw` 排查。
- **SSH 端口可迁移**：`sudo easy_x init` 交互迁移端口（默认 22222），迁移前挡掉占用/常见端口，迁移后轮询确认真实监听、失败自动回滚；安装结束可给旧端口插 UFW deny（保留 allow 以便回滚）并重启。
