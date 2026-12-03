# easy_x

专为全新 **Debian 12/13** 与 **Ubuntu 22.04/24.04/26.04 LTS**（amd64 / arm64，仅 IPv4）设计的单节点代理部署与运维工具。基于 Python 3.10+ 零第三方依赖，统一编排 Xray Core、Caddy、UFW、Fail2ban 与 TCP 加速。

---

## 详细文档

- [前置准备手册](docs/preparation-guide.md)：域名规划、Cloudflare Token、AWS 密钥与 Gcore / Globalping 凭据准备
- [客户端使用指南](docs/client-guide.md)：客户端推荐、订阅导入与分流排障
- [运维与排障指南](docs/operations-guide.md)：日常维护、证书续期、流量保护与卸载
- [系统架构与技术参考](docs/technical-reference.md)：架构设计、四模式拓扑与安全边界

---

## 开始前准备

- **主机环境**：全新 Debian 12/13 或 Ubuntu 22.04/24.04/26.04 LTS，具备公网 IPv4 与 `root` 权限；安全组放行 SSH 与 TCP `443`。
- **域名**：1 个托管于 Cloudflare 的根域名（仅使用其一级子域名，不可用根域名本身）。
- **云端凭据**：Cloudflare API Token（全模式）；AWS IAM 密钥（仅模式 2）；Gcore API Token 与 Globalping Token（仅模式 4）。权限明细见 [前置准备手册](docs/preparation-guide.md)。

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

全模式均使用单 `443` 端口：模式 1 只有 VLESS Reality 直连，模式 2/3/4 另外提供 CDN 备选链路。

| 模式 | 交互选项 | 链路协议 | 所需凭据 |
| :--- | :--- | :--- | :--- |
| **1. 纯 Reality** | `1` | VLESS Reality（无 CDN） | Cloudflare Token |
| **2. Reality + CloudFront** | `2` | VLESS Reality + WebSocket | Cloudflare Token + AWS 密钥 |
| **3. Reality + CloudFlare** | `3` | VLESS Reality + XHTTP | Cloudflare Token |
| **4. Reality + Gcore** | `4` | VLESS Reality + WebSocket | Cloudflare Token + Gcore Token + Globalping Token |

> [!WARNING]
> - **模式 2** 使用 AWS CloudFront，注册需绑定信用卡；分发已限定 `PriceClass_100`（仅北美、欧洲与以色列边缘节点），月出站流量超过 1 TB 或产生回源上行流量（`Data Transfer Out to Origin`，约 `$0.02/GB`）均会产生费用（内置 985 GiB 下行近似熔断保护）。
> - **模式 3** 的代理流量经 Cloudflare 橙云转发，违反其服务条款，存在限速或封号风险。
> - **模式 4** 的代理流量经 Gcore CDN 转发，可能违反其服务条款，存在限速或封号风险，请自行确认合规性；Gcore 免费额度为每月 1 TB 流量（1 GB = 10⁹ 字节）与 10 亿请求，超额按 €0.01/GB、€0.75/百万请求计费（内置 911 GiB 计费流量熔断保护，按 Gcore 官方口径把回源与回端两段合并计量；请求数量不计入本机计量）；**Cloudflare 在模式 4 里只做 DNS**（灰云 `A`/`CNAME` 记录与 `_acme-challenge` 的 NS 委派），不参与流量转发。Gcore 边缘配置与证书下发通常需 15 分钟左右，安装器最多轮询 180×10 秒（30 分钟）、每 30 秒打一行进度，超时只告警不失败，之后执行 `sudo easy_x apply-cloud` 收敛即可。

---

## 一键安装

```bash
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) install'
```

- **运行前提**：命令已内置 `sudo`（非 root 用户直接执行并输入密码即可），且必须在**交互终端**中执行（不支持非交互模式）。
- **断点恢复**：检测到未完成的安装时，会先提示选择：`1` 继续安装（默认）/ `2` 清理残留重装 / `3` 取消。
- **交互选项**：所有参数均在问答中输入，核心选项如下：
  - **TCP 加速**：`1` skyline（默认）/ `2` bbr / `3` 不加速
  - **部署模式**：`1` 纯 Reality（默认）/ `2` Reality + CloudFront / `3` Reality + CloudFlare / `4` Reality + Gcore（另需 Gcore API Token 与 Globalping Token）
  - **是否部署订阅**：`1` 部署（默认）/ `2` 不部署（不问订阅名称与访问密码，模式 1 连订阅域名也不问，不建订阅站点与订阅证书，安装结束只输出节点链接）
  - **CDN 优选前缀**：自动生成 10 位随机前缀（回车采用，按模式拼成 `cdnEdgeAddress`；模式 1 不问）
  - **定时重启**：`1` 每天 04:00（默认）/ `2` 自定义小时 / `3` 不配置（也可用 `--reboot-hour <0-23>` 指定）
- **安装后重启**：安装成功后**必须重启一次**使内核与加速生效，结束时可选立即重启或稍后手动重启。
- **SSH 端口**：安装过程不修改 SSH 端口；如需迁移请单独执行 `sudo easy_x init`（默认迁至 `22222`），迁移后须在云安全组放行新端口并另开终端验证。

完整参数与细节见 [运维与排障指南](docs/operations-guide.md) 或执行 `easy_x install --help`。

---

## 客户端导入

安装结束（`easy_x install`）会直接打印订阅链接与节点 URI，复制订阅链接导入客户端即可。安装时选择**不部署订阅**则只打印节点 URI（没有订阅链接，事后也不能用 `edit-sub` 补）。需要重新查看时执行：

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
| `easy_x apply-cloud` | 同步收敛 DNS、CloudFront 与 Transform Rule（模式 4 同步回源/订阅 DNS、Gcore Origin Group / CDN Resource 与边缘证书） |
| `easy_x renew-cert` | 续期 TLS 证书并重载 Caddy |
| `easy_x gcore-refresh-ips` | （仅模式 4）用 Globalping 探测并刷新 Gcore 优选边缘 IP，随后重发订阅（丢包 >20% 直接淘汰，附 p50/p90/loss 诊断） |
| `easy_x upgrade` | 更新 easy_x 自身代码，之后按需 `apply` |
| `easy_x update-core` | 重新校验更新 Xray / Caddy 核心并重启 |
| `easy_x uninstall` | 清理关联云端资源并回滚本机配置与防火墙 |

---

## 核心特性

- **防失联**：模式 1 为纯 Reality 单链路；模式 2/3/4 的直连（VLESS Reality）与 CDN 回源共用 `443` 端口，日常可按网络状况切换。
- **源站隔离与防爆破**：模式 2/3/4 仅校验通过的 CDN 回源请求进入代理，其余流量静默回落伪装站；所有模式都集成 UFW 与 Fail2ban。
- **流量与网段保护**：模式 2 内置 985 GiB CloudFront 流量熔断，模式 4 内置 911 GiB Gcore 流量熔断（Gcore 免费额度 1 TB = 1,000 GB = 10¹² 字节 ≈ 931.3 GiB，911 GiB 约占 97.8%；按官方口径把回源与回端两段合并计量，即本地下行 ×2）；模式 2/3/4 都靠 Caddy 的 `X-Easy-X-Origin-Key` 守卫回源（无网络层白名单）；服务端拦截回环与保留网段以防 SSRF。
- **主动探测分析**：记录直连 `443` 异常探测日志，可通过 `sudo easy_x hellogfw` 排查。
- **SSH 端口可迁移**：`sudo easy_x init` 交互迁移端口（默认 22222），迁移前挡掉占用/常见端口，迁移后轮询确认真实监听、失败自动回滚；迁移结束时可将旧端口的 UFW 放行规则就地替换为 deny 并重启。
