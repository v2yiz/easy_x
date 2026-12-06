# 运维与排障指南

本手册涵盖 `easy_x` 的日常更新、配置重建、主机初始化、订阅管理、流量保护、卸载清理与常见排查。

## 1. 软件更新与配置同步

### 1.1 更新 `easy_x` 代码

```bash
sudo easy_x upgrade               # 跟随 main 分支
sudo easy_x upgrade --ref v0.26.0 # 锁定到指定发版 tag
```

`upgrade` 原子替换 `/usr/local/lib/easy_x` 与 `/usr/local/bin/easy_x`，保留现有状态与配置。更新后按需执行 `sudo easy_x apply` 或 `sudo easy_x apply-cloud`。

启动器缺失或需独立更新时，直接运行 `bootstrap.sh`：

```bash
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh)'
```

### 1.2 `apply`：重建本机配置

根据 `/etc/easy_x/state.json` 重新渲染并原子生效代理核心（Xray 或 sing-box）、Caddy、防火墙探测规则与订阅产物：

```bash
sudo easy_x apply
```

- **热重载 Caddy**：通过 admin socket 就地重载配置，保持在途连接不断开。
- **Skyline 自愈**：`skyline` 模式下只重放 `/etc/sysctl.d/99-easy_x.conf` 与 `fq` 队列并检查服务健康，异常时自动执行一次幂等重装；若 `/etc/sysctl.conf` 仍固定 `tcp_congestion_control = bbr`，`apply` 会在日志中提示注释该行（任何 `sysctl --system` 都会用它覆盖 `skyline_cc`）。
- **伪装站保护**：保留 `/var/www/easy_x/camouflage/index.html` 中已有的自定义页面。
- **流量熔断控制**（模式 2）：支持 `--blocked` 保持熔断态重建，或 `--unblock` 在配额未耗尽或跨月后解除本机阻断。

### 1.3 `apply-cloud`：同步云端资源

变更主机 IPv4 或需重新收敛云端配置时执行：

```bash
sudo easy_x apply-cloud
```

凭据优先读取环境变量（`EASY_X_CF_TOKEN`、`EASY_X_AWS_ACCESS_KEY_ID` / `EASY_X_AWS_SECRET_ACCESS_KEY`），未设置时从 `/etc/easy_x/cloudflare.token` 读取或通过交互输入。

- **模式 1**：同步直连与订阅域名的灰云 `A` 记录。
- **模式 2**：同步回源 `A` 记录，以云端现状收敛 ACM 证书与 CloudFront 分发（等待 `Deployed`，上限 900 秒）并更新订阅 `CNAME`。
- **模式 3 / 模式 4**：校验 Zone SSL/TLS 为 `Full (strict)`，同步橙云 `A` 记录与 `X-Easy-X-Origin-Key` Transform Rule。

收敛完成后自动执行公网探活验收（订阅模式校验无效 Token 返回 `403`，单节点模式校验未知路径返回 `404`；模式 3 另经 HTTP/2 探活验证 Cloudflare **Network → gRPC** 已开启，模式 4 免开 gRPC）。

## 2. 常用命令速查表

所有命令均支持 `--json` 输出结构化结果：

| 命令 | 说明 |
| :--- | :--- |
| `sudo easy_x init [--force]` | 主机初始化或交互迁移 SSH 端口；`--force` 按当前版本常量重放基线 |
| `sudo easy_x status` | 查看服务状态、本月 CDN 流量、Skyline 状态与脱敏配置 |
| `sudo easy_x show` | 查看订阅链接与节点 URI（别名 `subscription`） |
| `sudo easy_x apply` | 纯本机重建配置、重载服务并发布订阅 |
| `sudo easy_x apply-cloud` | 同步收敛云端 DNS、CDN 与证书资源 |
| `sudo easy_x edit-sub [--config-file <path>]` | 修改订阅名称、本机节点名称、多用户 Token、外部聚合节点与 `cdnEdgeAddress` / `cdnGroupName` |
| `sudo easy_x renew-cert` | 通过 Certbot DNS-01 续期本机证书并重载 Caddy |
| `sudo easy_x hellogfw` | 分析 TCP `443` 主动探测日志（`--log-file` 与 `-h` 免 root） |
| `sudo easy_x cdn-traffic-sync` | （模式 2）采样流量计数器并同步熔断状态 |
| `sudo easy_x upgrade [--ref <ref>]` | 更新 `easy_x` 代码与启动器 |
| `sudo easy_x update-core` | 更新当前拓扑代理核心（最新版 Xray 或锁定版 sing-box `1.14.4`）与锁定版 Caddy `2.11.9` 并重启 |
| `sudo easy_x tcp-resume` | 重启进入 6.12+ 内核后完成 Skyline Speeder 安装 |
| `sudo easy_x cleanup-partial` | 清理未完成安装的本机残留并列出云端资源清单 |
| `sudo easy_x purge-cloud [--zone <fqdn> \| --all]` | 无本地状态时清理 `easy_x` 归属的云端资源 |
| `sudo easy_x uninstall` | 清理关联云端资源并回滚本机节点配置 |

## 3. 主机初始化、TCP 加速与 SSH 端口

首次 `sudo easy_x install` 会自动完成主机初始化（也可提前执行 `sudo easy_x init`）：更新系统并安装基础包、对齐 `Asia/Shanghai` 时区与 NTP 校时、按需配置 Swap、写入 `/etc/sysctl.d/99-easy_x.conf` 与 TCP 加速、配置 Fail2ban 与 UFW 基线，并保存标记 `/var/lib/easy_x/host-init.json`。

### 3.1 TCP 加速

首次初始化在交互中三选一：`1` `skyline`（默认）、`2` `bbr`、`3` `default`。

- **Skyline Speeder**：自动获取上游最新 Release 并校验 `.sha256`，将拥塞控制切至 `skyline_cc`，并将默认出口网卡队列设为 `fq`（原队列快照存至 `/var/lib/easy_x/qdisc-backups/`）。
- **低版本内核自动升级**：当前内核低于 6.12 时，自动配置 Zabbly 6.12+ LTS 内核源并注册 `easy_x-skyline-setup.service`，重启后自动完成安装（也可手动执行 `sudo easy_x tcp-resume`）。
- **TCP 参数**：统一写入 `/etc/sysctl.d/99-easy_x.conf`（16 MiB 单连接缓冲上限、128 KiB `tcp_notsent_lowat`、16384 `netdev_max_backlog`），兼顾 1–2 GB 内存与 200 M–1 G 带宽机型。

### 3.2 SSH 端口迁移

首次 `sudo easy_x install`（含主机初始化半途中断后重跑 `install`）或独立执行 `sudo easy_x init` 时都会询问 SSH 端口保护，支持三选一：`1` 迁至 `22222`（默认）、`2` 保持现状、`3` 手工输入（`1024–65535` 可用端口）。后续需要修改端口时可随时再运行 `sudo easy_x init`。

- 迁移按「UFW 放行新端口 → 写入 `/etc/ssh/sshd_config.d/99-easy_x-port.conf` → 注释掉主配置里其它未注释的 `Port` 行（标记 `# easy_x-managed`，便于回退）→ `sshd -t` 校验并 reload → 按 socket 属主确认 sshd 只在新端口上监听 → 同步 Fail2ban → 更新标记」顺序执行。`Port` 在 sshd 里是累加的，只写 drop-in 会让 sshd 继续监听 `22`，所以主配置那几行必须注释。
- 迁移失败（`sshd -t` 被拒或 reload 后没绑上）时两个文件都会回滚并再次 reload，旧端口继续可用。
- 迁移成功后保持当前会话，先在云厂商安全组放行新端口，另开终端验证 `ssh -p <新端口> <用户>@<IP>` 可达后再关闭旧会话。
- 收尾菜单支持把仍可达的旧端口的 UFW 放行规则就地替换为拒绝规则（回滚命令：`sudo ufw allow <旧端口>/tcp comment easy_x-managed`）。
- 「保持现状」的语义按当前状态显示：已登记端口的主机就保持那个端口；未登记时则是不迁移、回到镜像自带的 `22`，并撤掉上一轮中断留下的 easy_x 端口配置（菜单会写明要撤掉哪个端口）。已登记端口的主机若想退回 `22`：`easy_x uninstall` 会保留主机初始化基线（含 `host-init.json` 与端口），不会退回，需要手工还原主配置并删除 `/var/lib/easy_x/host-init.json` 后再跑 `sudo easy_x init`。
- 若系统启用了 `ssh.socket`（部分 Ubuntu 24.04+ 镜像），先执行 `systemctl disable --now ssh.socket && systemctl enable --now ssh.service` 再迁移端口。
- 迁移要求 `sshd -T` 最后只剩目标端口。`Port` 写在别的 `sshd_config.d/*.conf`，或用 `ListenAddress <地址>:22` 表达的镜像，easy_x 不改别人的文件，会明确报「仍有 Port …」并回滚；这种机型需要先手工把那一行去掉再迁移。

### 3.3 UFW 与 Fail2ban 基线

- UFW 默认策略设为 `deny incoming` / `allow outgoing` / `deny routed`，放行 `443` 与 SSH 端口。
- Fail2ban `[sshd]` 规则位于 `/etc/fail2ban/jail.d/99-easy_x-sshd.conf`（`backend = systemd`、`banaction = ufw`、`maxretry = 6`、`findtime = 3m`、`bantime = 3h` 递增至 1 周）。

## 4. 服务管理与证书续期

### 4.1 Systemd 服务与定时器

| 单元 | 作用 |
| :--- | :--- |
| `easy_x-xray.service` | （模式 1–3）Xray Core 代理核心（`/etc/easy_x/xray/config.json`） |
| `easy_x-singbox.service` | （模式 4）sing-box `1.14.4` 代理核心（`/etc/easy_x/sing-box/config.json`） |
| `easy_x-caddy.service` | Caddy 订阅、回源与伪装站（`/etc/easy_x/caddy/Caddyfile`） |
| `easy_x-certbot-renew.timer` | 每周自动执行 `easy_x renew-cert` 续期证书 |
| `easy_x-cdn-traffic-guard.timer` | （模式 2）每 15 秒采样 CDN 流量并同步熔断状态 |
| `easy_x-reboot.timer` | （可选）每日定时重启 |

实时查看日志：

```bash
sudo journalctl -u easy_x-xray -u easy_x-singbox -u easy_x-caddy -u easy_x-cdn-traffic-guard -f
```

### 4.2 证书续期

```bash
sudo easy_x renew-cert
```

- **模式 1 / 模式 3 / 模式 4**：通过 Certbot DNS-01 分别续期 `easy_x`（直连域名）与 `easy_x-cdn`（订阅/橙云域名）两张隔离证书。
- **模式 2**：续期源站 `easy_x` 证书并重载 Caddy；边缘证书由 AWS ACM 自动续期。

## 5. 订阅与多用户管理

查看订阅链接与节点 URI：

```bash
sudo easy_x show
```

修改订阅名称、本机节点名称（直连节点名称 / CDN 节点名称）、多用户 Token、外部聚合节点或 `cdnEdgeAddress` / `cdnGroupName`：

```bash
sudo easy_x edit-sub                            # 交互式修改订阅/节点名称并粘贴 JSON
sudo easy_x edit-sub --config-file sub.json     # 仅从 JSON 文件更新订阅配置（保留当前订阅名与节点名）
```

- **配置结构**：顶层支持 `allowedTokens`（用户名到 Token 映射）、`nodes`（外部 VLESS 节点列表，模板见 `src/easy_x/templates/aggregation.example.json`）、模式 2 可选的 `cdnEdgeAddress` 及模式 3/4 可选的 `cdnGroupName`（自定义 Mihomo 隐藏均载组 / sing-box `urltest` 组显示名，缺省沿用安装时填写的 `cf_node_prefix`）。
- **可选节点**：节点配置 `"optional": true` 时仅出现在 `&node=all` 订阅中；缺省字段默认 `port=443`、`udp=true`、`fp=chrome`。
- **旧配置重名自愈**：升级后新增的内置节点名（如 `edge-Visa-SG`）与旧 `nodes` 里的外部节点重名时，`apply`、`show` 等命令仍会因重名直接拒绝加载 `state.json`；此时用 `edit-sub` 把该外部节点改名或删掉再发布即可，无需手改 `state.json`（新配置仍走完整严格校验）。交互式 `edit-sub` 问完节点名称后会先打印检测到的重名项（外部聚合节点与 `cdnGroupName`），按提示在下方 JSON 里一并改名或删除；这里只提示不拦截，因为“同名外部节点改名或删除”本来就要在同一轮 JSON 里完成。
- **模式 3 / 模式 4 节点构成**：客户端拿到的是 1 个直连节点、1 个单 CDN 节点（`cf_node_prefix`）与 6 个固定大厂 Cloudflare 边缘接入域（`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`）。Mihomo 订阅 `PROXY` 组精简为 **1 直连 + 1 隐藏均载组**（那 6 个大厂域按连接 `round-robin` 轮询，面板不展开子组；组名默认沿用 `cf_node_prefix`，可通过 `edit-sub` 的 `cdnGroupName` 自定义；未自定义 `cdnGroupName` 时，修改 CDN 节点名会同步变更该均载组名，客户端需重新选择对应分组；另保留已配置的外部聚合节点），单 CDN 节点不进 Mihomo `PROXY`；Base64 订阅没有分组与均载语义，把这 8 个节点平铺成链接列表。模式 4 额外生成 `singbox.json` / `singbox-all.json`，将 6 个固定大厂域放进 `urltest` 组（`3m` / `30ms` 容差 / `14m` 空闲超时）；若外部聚合节点使用 `xhttp` 或 sing-box 不支持的 uTLS 指纹，发布时会自动从 sing-box 订阅中排除并在终端告警提示。第三方域若迁出橙云则对应节点失效，属预期；升级后原选旧分组名的客户端请在面板重选对应的均载组。
- **路径与鉴权**：`/subscribe` 与 `/sub` 校验 Token（非法返回 `403`），其余路径返回 `404`。

## 6. CDN 流量保护（模式 2）

- **计量口径**：通过 iptables `mangle` 统计回环 `127.0.0.1:10086` 下行流量（阈值 `985 GiB`），按 UTC 自然月累计至 `/var/lib/easy_x/cdn-traffic.json`。
- **订阅流量头**：定时同步 `/etc/easy_x/caddy/subscription-userinfo`，客户端自动展示当月已用流量与下月 1 日重置时间。
- **熔断与恢复**：达阈值后自动移除 Xray CDN 入站并将 CDN 路径设为 `503`（直连与伪装站保持正常）；次月 UTC 零点自动清零恢复。因瞬时计数异常触发熔断时，确认配额未满后执行 `sudo easy_x apply --unblock` 恢复。
- **卸载与重装**：`sudo easy_x uninstall` 会保留 `/var/lib/easy_x/cdn-traffic.json`（同一 AWS 账号的月度用量是连续账本），同月重装读取该检查点后直接按熔断态发布（安装结束会打印已用量与上限）；跨月检查点自动失效，由 `cdn-traffic-sync` 归零。确认额度远未用完却仍被上次计量拦住时，手工删除 `/var/lib/easy_x/cdn-traffic.json` 后执行 `sudo easy_x apply`；配额真正用满时 `apply --unblock` 会拒绝解封。
- **状态查看**：执行 `sudo easy_x status` 查看 `traffic_usage`（`enforced: false` 时执行 `sudo easy_x cdn-traffic-sync` 或 `sudo easy_x apply` 收敛）。

## 7. 卸载与云端清理

### 7.1 本机卸载与云端联动清理

```bash
sudo easy_x uninstall
```

按「云端资源 → 本机节点组件」顺序幂等清理，并保留主机初始化基线（Swap、sysctl、Skyline、SSH 端口、Fail2ban、UFW 基线与 `host-init.json`）以及用户自定义伪装站文件，卸载后可直接重新安装。

模式 2 需提供 AWS 凭据（环境变量或交互输入）。

### 7.2 独立云端清理（`purge-cloud`）

VPS 已销毁或无本地状态时，清理归属 `easy_x` 的 Cloudflare 与 CloudFront/ACM 资源：

```bash
sudo easy_x purge-cloud --zone example.com --domain node.example.com --yes
sudo easy_x purge-cloud --all --yes
```

清理前可通过 `EASY_X_CF_TOKEN`、`EASY_X_AWS_*` 传入对应凭据；未传范围参数时进入交互选择。

## 8. 主动探测日志分析（`hellogfw`）

全模式自动配置限速 iptables `LOG` 规则（前缀 `GFW_CHK:`，记录 TCP `443` IPv4 SYN）与 `easy_x-probe-log.service` 开机重建，并将 journald 保留期设为 `30day`：

```bash
sudo easy_x hellogfw
sudo easy_x hellogfw --since "3 days ago" --my-ip 203.0.113.10 --top 20
easy_x hellogfw --log-file /path/to/kernel.log --my-ip 203.0.113.10 --json
```

## 9. 常见问题排查

| 现象 | 处理方法 |
| :--- | :--- |
| **SSH 无法连接** | 确认端口（`sudo easy_x status` 查看 `ssh_port`）、云安全组放行与 Fail2ban 状态（`fail2ban-client status sshd`）；应急时通过云控制台 VNC 执行 `sudo ufw allow <旧端口>/tcp && sudo systemctl restart ssh`。 |
| **安装后加速未生效** | 执行 `sudo reboot` 完成首次重启，重启后运行 `sudo easy_x status` 复核。 |
| **安装中断有残留** | 执行 `sudo easy_x cleanup-partial --yes` 清理本机残留，并按提示用 `sudo easy_x purge-cloud` 清理云端资源。 |
| **DNS 记录归属冲突** | 在交互终端重跑 `install` 或 `apply-cloud`，按提示选择接管该记录，或在 Cloudflare 控制台清理旧记录。 |
| **`command not found`** | 重新运行一次 `bootstrap.sh` 重建 `/usr/local/bin/easy_x`。 |
| **`systemctl` 超时** | 执行 `systemctl status <unit>` 与 `journalctl -u <unit> -n 50` 定位卡点，服务恢复后重跑 `sudo easy_x apply`。 |
| **CloudFront 返回 502** | 检查安全组 TCP `443` 放行，执行 `sudo easy_x renew-cert` 核对源站证书。 |
| **CDN 回源返回 503** | 触发本机月度流量熔断，执行 `sudo easy_x status` 查看配额，日常先切换至直连节点。 |
| **模式 3 CDN 节点连不上 / gRPC 探活报 403 或 405** | 报 `403` 时先确认 Cloudflare 控制台 **Network → gRPC** 已设为 **On**，已开启仍报 403 则为安全规则拦截（WAF / Bot Fight / 速率限制），可为 `/__easy_x_404_check__` 放行或跳过相应规则；报 `405` 时说明未收到源站头注入，执行 `sudo easy_x apply-cloud` 重建 Transform Rule 并复核。 |
| **模式 4 CDN 节点连不上或 sing-box 订阅返回 503** | 模式 4 走 VLESS HTTPUpgrade（无需开启 gRPC），核对 Cloudflare SSL/TLS 为 `Full (strict)`，执行 `sudo easy_x apply-cloud` 确认 Transform Rule 已生效；查看 `sudo journalctl -u easy_x-singbox -n 50` 确认 10086 监听正常；非模式 4 节点请求 `&flag=singbox` 返回 `503` 属预期。 |
| **模式 3 `stream-up` 测速大面积超时或体验变慢** | 受 mihomo `#2772` 影响，`stream-up` 节点延迟测试可能超时：模式 3 均载组（`round-robin`）会跳过超时节点轮询，全部判死时退化至首个成员。上线后切到该均载组并通过客户端连接日志或测速确认可用（该组默认 `hidden: true`，如需在面板逐个查看 6 个大厂节点延迟，可临时去掉 `hidden: true` 观察后再加回）；若异常，优先在仓库或安装目录 `/usr/local/lib/easy_x/src/easy_x/renderers/subscription.py` 的 `render_subscription_bundle` 里给隐藏均载组（`strategy: round-robin` 那一段）增加 `timeout: 8000` 并执行 `sudo easy_x apply` 重新发布；仍不行或体感变慢时，将 `/usr/local/lib/easy_x/src/easy_x/renderers/xray_server.py`（或仓库对应文件）中的 `_XHTTP_CLIENT_MODE` 单点改回 `"auto"` 并执行 `sudo easy_x apply`（无需改动服务端）。 |
| **Reality 直连回落伪装站** | 核对服务端与客户端时间同步（`timedatectl status`），保持两端时钟偏差在 2 分钟内。 |
| **订阅返回 403 / 404** | 403 核对 Token，404 核对路径（`/subscribe` 或 `/sub`），执行 `sudo easy_x show` 获取正确链接。 |
| **`apply-cloud` 公网验收失败** | 先执行 `sudo easy_x apply` 确认本机服务与证书正常，再重跑 `sudo easy_x apply-cloud`。 |
| **CloudFront 部署等待超时** | AWS 边缘队列繁忙所致，稍后重跑 `sudo easy_x apply-cloud` 即可幂等继续。 |
