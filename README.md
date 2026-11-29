# easy_x

`easy_x` 是专为全新 **Debian 12/13 及 Ubuntu 22.04/24.04/26.04 LTS**（amd64 / arm64，Python 3.10+ 零第三方依赖）设计的单节点代理一键部署与运维工具。采用声明式双模式拓扑与四层低耦合架构，统一编排节点核心（Xray Core）、Caddy 订阅分发与伪装站、UFW 防火墙、Fail2ban 与 TCP 加速（Skyline Speeder / BBR）。

仅支持 IPv4。一台 VPS 仅可部署一种模式，建议在无其他业务占用的纯净系统上安装。

---

## 📚 详细文档

- [前置准备手册](docs/preparation-guide.md)：Cloudflare API Token、AWS 访问密钥准备与域名规划
- [客户端使用指南](docs/client-guide.md)：主流客户端（Mihomo / Shadowrocket）配置导入与分流排障
- [运维与排障指南](docs/operations-guide.md)：日常维护、配置同步、证书轮换、流量保护与卸载
- [系统架构与技术参考](docs/technical-reference.md)：四层架构设计、双模式拓扑、安全边界与底层实现原理

---

## 开始前准备

1. **服务器环境**：全新 Debian 12/13 或 Ubuntu 22.04/24.04/26.04 LTS（自带 `python3 >= 3.10`、公网 IPv4 与 root 权限，`443` 与回环 `10086` / `9443` 未被占用）。
2. **内存与 Swap**：内存 ≤ 1GB 的机器请确保根分区剩余 ≥ 1.5GB，安装阶段会自动按需创建 Swap。
3. **安全组与防火墙**：
   - 放行 SSH 端口与公网 TCP `443`（全模式统一单 `443`，无额外回源端口）。
   - **回环端口不要对外暴露**：`10086` 与 `9443` 仅由本机 Xray / Caddy 使用。
4. **云端凭据准备**（权限明细见 [前置准备手册](docs/preparation-guide.md)）：
   - **Cloudflare API Token**（全模式）：`Zone Read` + `DNS Edit`；模式 2 另需 `Zone Settings Read`（校验 `Full (strict)`）与 `Transform Rules Edit`（写入请求头改写规则）。
   - **AWS IAM 密钥**（仅模式 1）：仅需 CloudFront 与 ACM（`us-east-1`）权限，仅在内存暂存不落盘。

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

- **临时连接命令**：`ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=10 <用户>@<IP> -p <端口>`。
- **会话防中断**：建议在 VPS 的 `tmux` 或 `screen` 中执行安装。安装过程中抛出的错误（包括基础 apt 包安装）会先**自动回滚本机残留（包括 `install-progress.json` 与 `install-identity.json`）**，失败信息会列出未能清理的步骤与已建云端资源；进程被强杀（未触发回滚）或**关键回滚步骤失败**时会保留续装锚点，此时**重跑同一条安装命令即按原节点身份续装**（`install-identity.json` 记录的拓扑实际使用域名与本次不一致会被拒绝，并提示先跑 `cleanup-partial`）。也可以直接 `sudo easy_x cleanup-partial --yes` 回滚本机残留（之后重装会生成新的 `vless_uuid`/节点路径），云端已建资源（DNS、Transform Rule、CloudFront、ACM）需另行 `sudo easy_x purge-cloud` 清理。

---

## 模式选择

各模式客户端节点与订阅入口统一使用 **443 端口**，回源链路同样复用 `443`。

| 模式 | 协议标识（`--protocol`） | 核心 | 协议 | 所需凭据 |
| :--- | :--- | :--- | :--- | :--- |
| **1. Reality + CloudFront** | `reality-cloudfront` | Xray Core | VLESS Reality + WebSocket | Cloudflare Token + AWS 密钥 |
| **2. Reality + CloudFlare** | `reality-cloudflare` | Xray Core | VLESS Reality + XHTTP | Cloudflare Token |

> **核心约定**：
> - **域名规划**：全模式只需 **1 个根域名**（托管于同一 Cloudflare Zone），自动创建或收敛所需子域名。节点域名、直连域名、订阅域名与回源域名必须是该 Zone 的一级子域名，**不能用 Zone 顶点本身**：卸载按后缀作用域清理记录，顶点域名会把整个 Zone 算进作用域。
> - **架构与证书**：全模式 Let's Encrypt 证书统一走 DNS-01（模式 1 单 lineage `easy_x`，模式 2 拆分为 `easy_x` 与 `easy_x-cdn` 双 lineage 隔离）。两模式直连均采用 VLESS Reality（`xtls-rprx-vision`），非 Reality 握手回落至本机 `127.0.0.1:9443` 伪装站（支持在 `/var/www/easy_x/camouflage` 放入自定义静态站点，维护与卸载均保留用户文件）；两模式均采用单 `443` 合一架构，按 `X-Easy-X-Origin-Key` 精确分流。

> [!WARNING]
> **Cloudflare 提供免费套餐，但官方规则限制通过 CDN 代理翻墙流量，模式 2 存在潜在封禁风险，请自行评估使用。**
>
> **模式 1 使用 CloudFront。注册 AWS 账号时需要绑定信用卡，使用 CloudFront 流量超过 1 TB 会产生费用。**

---

## 一键安装与一行运行

部署分两个阶段：**先初始化主机，再安装节点**。主机初始化（基础 apt 包、Swap、IPv6/TCP 加速、SSH 端口、Fail2ban、UFW 基线、装前快照）只在 `init` 执行一次，并写入 `/var/lib/easy_x/host-init.json`；`install` 只部署节点并**校验**该初始化，`uninstall` 只回滚节点侧、永久保留主机基线。因此重复部署只需重跑 `install`，不需要也不允许重做初始化。

```bash
# 1) 自举 + 主机初始化（一次性；重复执行是幂等 no-op）
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) init'
sudo easy_x init --tcp-acceleration bbr        # 例：改用 BBR
sudo easy_x init --ssh-port 22222              # 例：同时迁移 SSH 端口
# 2) 安装节点（交互式；亦可用 --non-interactive + 环境变量）
sudo easy_x install
```

`install` 按交互提示完成配置（亦可通过 `--non-interactive` 配合环境变量 `EASY_X_CF_TOKEN`、`EASY_X_OWNER_TOKEN`、`EASY_X_AWS_ACCESS_KEY_ID`、`EASY_X_AWS_SECRET_ACCESS_KEY` 自动化部署）：选择模式 → 填写域名与凭据 → 核心下载校验、证书签发、云端配置下发与验收。未完成初始化时 `install` 会直接以退出码 `4` 拒绝，并提示先执行 `sudo easy_x init`。

> [!NOTE]
> **TCP 加速模式**：由 `easy_x init` 决定，默认 `--tcp-acceleration skyline`（Skyline Speeder `v0.5.1` + `skyline_cc` + `fq` 队列）。若当前内核低于 `6.12`，初始化会先配置 Zabbly 6.12+ LTS 内核与 `easy_x-skyline-setup.service`，并提示重启；重启后由 `sudo easy_x tcp-resume`（或该单元自动）完成 Skyline 安装。可改用 `--tcp-acceleration bbr` 保留传统 BBR，或 `--tcp-acceleration default` / `--no-bbr` 跳过拥塞控制调整；`--no-bbr` 与显式 `bbr`/`skyline` 不能同时指定。加速模式一旦写入初始化标记即固定，不支持用 `init --force` 切换。

> [!CAUTION]
> **SSH 端口提醒**：SSH 端口迁移属于主机初始化，只能由 `easy_x init --ssh-port <端口>` 完成；迁移后 easy_x 会为**所有**当前生效端口幂等放行 UFW 规则，Fail2ban 的 jail 按本次迁移端口（省略时取 `min(sshd -T 端口)`）配置，因此**旧端口默认仍由 UFW 放行**，如确需封闭请人工核对后手工删除对应规则。请务必使用 `ssh -p <新端口> <用户>@<IP>` 登录；使用 AWS / GCP 等外部安全组时，请先放行对应 TCP 新端口。若主机启用了 `ssh.socket` 套接字激活（部分 Ubuntu 24.04+ 镜像），端口由 socket 单元决定，`init` 会在任何变更之前直接拒绝迁移并给出手动恢复步骤；基础镜像自带未注释的 `Port 22` 时新旧端口会并存监听。

---

## 客户端导入

安装完成后查看状态与订阅链接：

```bash
sudo easy_x status
sudo easy_x show --reveal-tokens
```

- **Mihomo 内核客户端（全模式，推荐）**：**FlClash**（优先推荐）、**Clash Verge Rev**、**Clash Mi**（iOS 需外区 Apple ID）、**Clash Meta for Android**、**Bettbox**、**Stash** 等（内核建议 ≥ 1.19.9）。自动下发含分流规则的 Mihomo YAML 配置（iOS 自动适配低内存配置）。
- **通用客户端（全模式）**：**Shadowrocket（小火箭，iOS 需外区 Apple ID）**、**v2rayN / v2rayNG** 等（默认下发通用 Base64 节点列表）。
- **订阅自动识别与手动参数**：按客户端 `User-Agent` 自动分发 Base64 或 Mihomo 格式；也可追加 `&flag=clash|mihomo|yaml|base64|uri|v2ray` 强制指定格式（`flag` 另接受别名 `meta`、`stash`、`shadowrocket`），或追加 `&node=all` 附带外部聚合节点。
- 下载链接、各系统安装与分流排障详见 [客户端使用指南](docs/client-guide.md)。

---

## 常用运维命令

安装后全局注册 `easy_x` 命令（需 root 权限运行，非 root 用户请加 `sudo`；所有命令均支持 `--json`）：

| 命令 | 功能说明 |
| :--- | :--- |
| `easy_x init [--tcp-acceleration ...] [--ssh-port N] [--force]` | **主机初始化（一次性）**：基础 apt 包、Swap、IPv6/TCP 加速、SSH 端口、Fail2ban、UFW 基线与装前快照；重复执行是幂等 no-op，`--force` 才重放修复 |
| `easy_x status` | 查看服务运行状态、本月 CDN 流量与脱敏后的 `state.json` |
| `easy_x show`（别名 `subscription`） | 查看订阅链接（默认隐藏 token，加 `--reveal-tokens` 显示明文）与节点 URI |
| `easy_x apply` | **纯本机重建**：刷新代理与 Caddy/订阅产物并验证（不请求云端 API） |
| `easy_x apply-cloud` | **同步云端资源**：重新收敛 DNS、CloudFront 分发与 Cloudflare Transform Rule |
| `easy_x edit-sub --config-file <path>` | 从 JSON 文件校验并发布用户 Token、外部聚合节点与 `cdnEdgeAddress` |
| `easy_x renew-cert` | 通过 Certbot DNS-01 续期证书并重载 Caddy |
| `easy_x hellogfw` | 分析直连 TCP 443 主动探测日志；`--log-file <path>` 与 `-h` 免 root |
| `easy_x cdn-traffic-sync` | （仅模式 1）采样 mangle 流量计数器并同步熔断状态 |
| `easy_x update-core` | 重新下载校验核心（Xray 最新版 / Caddy `2.11.9`）并重启 |
| `easy_x tcp-resume` | 重启进入 6.12+ 内核后完成 Skyline 安装并清理续装单元 |
| `easy_x probe-log-apply` | 幂等重建 GFW 探测 LOG 规则（`easy_x-probe-log.service` 调用） |
| `easy_x cleanup-partial` | 清理未完成安装留下的本机残留（已存在 `state.json` 时拒绝执行）；输出的云端残留清单需另用 `purge-cloud` 清理 |
| `easy_x purge-cloud --zone <fqdn>` | 无本地状态时按域名或整个 Zone 清理 `easy_x` 归属云资源 |
| `easy_x uninstall` | 清理关联云端资源并安全回滚本机服务、配置与防火墙 |

> 未在上述表格列出的参数：`easy_x install` 支持 `--arch amd64|arm64`、`--camouflage studio|docs|login|status`、`--camouflage-seed <n>`（默认 `1`，同种子生成同一份伪装站）、`--verify-public`（安装末尾追加公网 403 探测快检）；`easy_x init` 与 `easy_x update-core` 支持 `--arch`。

---

## 核心防护特性

- **防爆破与源站隔离**：Fail2ban 实时封禁 SSH 爆破；两模式均通过 `X-Easy-X-Origin-Key` 精确校验回源请求（模式 1 由 CloudFront 注入，模式 2 由 Cloudflare Transform Rule 注入），无头或错头请求静默回落伪装站。
- **CloudFront 流量熔断（模式 1）**：内置 985 GiB 近似流量计量保护，超阈值自动熔断 CDN 访问（直连、订阅与伪装站不受影响），详见 [运维与排障指南](docs/operations-guide.md#6-cdn-流量保护985-gib-熔断仅模式-1)。
- **SSRF 与保留网段阻断**：服务端显式路由拦截回环、私网、多播与保留段并强制 IPv4 解析，防止节点被用于内网探测；外部聚合节点（`nodes`）的保留网段校验只覆盖 IPv4 字面量，域名形式不做解析校验。
- **直连主动探测日志（全模式）**：以限速内核 LOG 规则（`10/min`、`burst 20`）记录 TCP 443 SYN 线索，按需用 `sudo easy_x hellogfw` 分析。启用该功能会写入 `/etc/systemd/journald.conf.d/99-easy_x-probe-retention.conf`（`MaxRetentionSec=30day`），**影响主机全部 journald 日志保留上限**。

完整架构设计与实现细节请参阅 [系统架构与技术参考](docs/technical-reference.md)。
