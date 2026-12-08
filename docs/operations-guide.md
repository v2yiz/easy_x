# 运维与排障指南

本手册涵盖 `easy_x` 的日常更新、配置重建、主机初始化、订阅管理、流量保护、卸载清理与常见排查。

## 1. 软件更新与配置同步

### 1.1 更新 `easy_x` 代码

```bash
sudo easy_x upgrade               # 跟随 main 分支
sudo easy_x upgrade --ref v0.33.2 # 锁定到指定发版 tag
```

`upgrade` 原子替换 `/usr/local/lib/easy_x` 与 `/usr/local/bin/easy_x`，保留现有状态与配置。更新后按需执行 `sudo easy_x apply` 或 `sudo easy_x apply-cloud`（存量模式 3 节点迁移至 Flat-Rate Free 套餐时，执行 `sudo easy_x apply-cloud` 会自动安装或跟随最新官方 AWS CLI v2 并校验版本，补齐 IAM 权限后即可收敛）。

启动器缺失或需独立更新时，直接运行 `bootstrap.sh`：

```bash
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh)'
```

### 1.2 `apply`：重建本机配置

根据 `/etc/easy_x/state.json` 重新渲染并原子生效代理核心（sing-box）、Caddy、防火墙探测规则与订阅产物：

```bash
sudo easy_x apply
```

- **热重载 Caddy**：通过 admin socket 就地重载配置，保持在途连接不断开。
- **Skyline 自愈**：`skyline` 模式下只重放 `/etc/sysctl.d/99-easy_x.conf` 与 `fq` 队列并检查服务健康，异常时自动执行一次幂等重装；若 `/etc/sysctl.conf` 仍固定 `tcp_congestion_control = bbr`，`apply` 会在日志中提示注释该行（任何 `sysctl --system` 都会用它覆盖 `skyline_cc`）。
- **伪装站保护**：保留 `/var/www/easy_x/camouflage/index.html` 中已有的自定义页面。
- **流量熔断控制**（模式 3）：支持 `--blocked` 保持熔断态重建，或 `--unblock` 在配额未耗尽或跨月后解除本机阻断。

### 1.3 `apply-cloud`：同步云端资源

变更主机 IPv4 或需重新收敛云端配置时执行：

```bash
sudo easy_x apply-cloud
```

凭据优先读取环境变量（`EASY_X_CF_TOKEN`、`EASY_X_AWS_ACCESS_KEY_ID` / `EASY_X_AWS_SECRET_ACCESS_KEY`），未设置时从 `/etc/easy_x/cloudflare.token` 读取或通过交互输入。

- **模式 1**：同步直连与订阅域名的灰云 `A` 记录。
- **模式 2**：校验 Zone SSL/TLS 为 `Full (strict)`，同步橙云 `A` 记录与 `X-Easy-X-Origin-Key` Transform Rule。
- **模式 3**：同步回源 `A` 记录，收敛 ACM 证书、专属受管 WAF Web ACL 与 CloudFront 全球分发（等待 `Deployed`，上限 900 秒），幂等绑定 CloudFront Flat-Rate Free 套餐并更新订阅 `CNAME`。
- **模式 4**：校验 Zone SSL/TLS 为 `Full (strict)`，同步直连灰云 `A` 记录、橙云 `A` 记录与 `X-Easy-X-Origin-Key` Transform Rule。

收敛完成后自动执行公网探活验收（订阅模式校验无效 Token 返回 `403`，单节点模式校验未知路径返回 `404`）。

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
| `sudo easy_x cdn-traffic-sync` | （模式 3）采样流量计数器并同步熔断状态 |
| `sudo easy_x upgrade [--ref <ref>]` | 更新 `easy_x` 代码与启动器 |
| `sudo easy_x update-core [--singbox-version <tag>]` | 更新代理核心（最新稳定版 sing-box，可用 `--singbox-version` 指定稳定版回退）与锁定版 Caddy `2.11.9` 并重启 |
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

首次 `sudo easy_x install` 或独立执行 `sudo easy_x init` 时支持三选一：`1` 迁至 `22222`（默认）、`2` 保持现状、`3` 手工输入（`1024–65535`）。后续随时可通过 `sudo easy_x init` 调整。

- **执行与回滚**：按「UFW 放行新端口 → 写入 `/etc/ssh/sshd_config.d/99-easy_x-port.conf` → 注释主配置已有 `Port` 行（标记 `# easy_x-managed`）→ `sshd -t` 校验并 reload → 核对仅新端口监听 → 同步 Fail2ban → 更新标记」执行；任一步失败自动回滚并保留旧端口。
- **安全组与旧端口收口**：迁移成功后保持当前会话，先在云安全组放行新端口并另开终端验证 `ssh -p <新端口> <用户>@<IP>` 可达；收尾菜单可将旧端口 UFW 放行替换为拒绝（回滚命令：`sudo ufw allow <旧端口>/tcp comment easy_x-managed`）。
- **保持现状与退回 `22`**：已登记端口的主机保持现端口，未登记时回到镜像默认 `22` 并清理中断残留。`uninstall` 不还原端口，已登记主机如需退回 `22`，需手工还原主配置并删除 `/var/lib/easy_x/host-init.json` 后重跑 `sudo easy_x init`。
- **特殊镜像**：启用 `ssh.socket`（部分 Ubuntu 24.04+ 镜像）时需先执行 `systemctl disable --now ssh.socket && systemctl enable --now ssh.service`；若其它 `sshd_config.d/*.conf` 或 `ListenAddress <地址>:22` 仍绑定旧端口，需先手工移除后再迁移。

### 3.3 UFW 与 Fail2ban 基线

- UFW 默认策略设为 `deny incoming` / `allow outgoing` / `deny routed`，放行 `443` 与 SSH 端口。
- Fail2ban `[sshd]` 规则位于 `/etc/fail2ban/jail.d/99-easy_x-sshd.conf`（`backend = systemd`、`banaction = ufw`、`maxretry = 6`、`findtime = 3m`、`bantime = 3h` 递增至 1 周）。

## 4. 服务管理与证书续期

### 4.1 Systemd 服务与定时器

| 单元 | 作用 |
| :--- | :--- |
| `easy_x-singbox.service` | sing-box 代理核心（`/etc/easy_x/sing-box/config.json`） |
| `easy_x-caddy.service` | Caddy 订阅、回源与伪装站（`/etc/easy_x/caddy/Caddyfile`） |
| `easy_x-certbot-renew.timer` | 每周自动执行 `easy_x renew-cert` 续期证书 |
| `easy_x-cdn-traffic-guard.timer` | （模式 3）每 15 秒采样 CDN 流量并同步熔断状态 |
| `easy_x-reboot.timer` | （可选）每日定时重启 |

实时查看日志：

```bash
sudo journalctl -u easy_x-singbox -u easy_x-caddy -u easy_x-cdn-traffic-guard -f
```

### 4.2 证书续期

```bash
sudo easy_x renew-cert
```

- **模式 1 / 模式 4**：通过 Certbot DNS-01 分别续期 `easy_x`（直连域名）与 `easy_x-cdn`（订阅/橙云域名）两张隔离证书。
- **模式 2**：通过 Certbot DNS-01 续期 `easy_x`（橙云节点域名）单张证书并重载 Caddy。
- **模式 3**：续期源站 `easy_x` 证书并重载 Caddy；边缘证书由 AWS ACM 自动续期。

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

- **配置结构**：顶层支持 `allowedTokens`（用户名到 Token 映射）、`nodes`（外部 VLESS 节点列表，模板见 `src/easy_x/templates/aggregation.example.json`）、可选的 `cdnEdgeAddress`（任意 CDN 模式可设，仅影响 Base64 单 CDN 节点与 `easy_x show` 的单 CDN 链接；存量模式 3 节点升级后若保留旧 `*.cloudfront.182682.xyz`，同样只作用于该单节点，不影响 Mihomo / sing-box 的 6 域固定池，可在 `edit-sub` 中移除）及模式 2/3/4 可选的 `cdnGroupName`（自定义两个 CDN 代理组的 `<CDN 名称>` 基名：负载均衡组渲染为 `<基名>-负载均衡`、自动选优组渲染为 `<基名>-自动选优`，缺省基名沿用安装时填写的 `cf_node_prefix`；填成「均载」「负载」「自动」「-Auto」这类已带类型的名字会自动归一化，不会拼出「均载-负载均衡」）。
- **可选节点**：节点配置 `"optional": true` 时仅出现在 `&node=all` 订阅中；缺省字段默认 `port=443`、`udp=true`、`fp=chrome`。
- **模式 2 / 模式 3 / 模式 4 订阅要点**：Base64 平铺输出单 CDN + 6 个固定边缘域（模式 2/4 为 Cloudflare 大厂域，模式 3 为 AWS 边缘域；模式 3/4 额外含 1 个直连）；Mihomo 输出两个隐藏的 6 域组：`<CDN 名称>-负载均衡`（`round-robin` / `hidden: true` / `lazy: true`）与 `<CDN 名称>-自动选优`（`url-test` / `hidden: true` / `lazy: true`），两者只作为 `PROXY` 成员出现、面板不单独展开；sing-box JSON 只输出一个 `urltest` 组，tag 同样是 `<CDN 名称>-自动选优`（详见 [系统架构与技术参考](technical-reference.md#1-四模式拓扑总览)）。未自定义 `cdnGroupName` 时，修改 CDN 节点名会同步变更两个代理组名（`-负载均衡` / `-自动选优`），客户端需在面板重选；外部聚合节点若为 `xhttp` 或不支持的 uTLS 指纹，会自动从 sing-box 订阅排除并告警（仍保留在 Mihomo / Base64 中）。
- **路径与鉴权**：`/subscribe` 与 `/sub` 校验 Token（非法返回 `403`），其余路径返回 `404`。

## 6. CDN 流量保护（模式 3）

- **计量口径**：通过 iptables `mangle` 统计回环 `127.0.0.1:10086` 下行字节。为与客户端 `subscription-userinfo` 的二进制显示口径一致，默认阈值设为 `100 GiB`（约 `107.4 GB`，略高于套餐十进制 `100 GB` 基准）；由于 Flat-Rate Free 套餐无超额计费，略微超过 `100 GB` 不会产生额外费用（按 UTC 自然月累计至 `/var/lib/easy_x/cdn-traffic.json`，请求次数由套餐 100 万次月度配额覆盖）。
- **订阅流量头**：定时同步 `/etc/easy_x/caddy/subscription-userinfo`，客户端自动展示当月已用流量与下月 1 日重置时间。
- **熔断与恢复**：达阈值后自动移除 sing-box CDN 入站并将 CDN 路径设为 `503`（直连与伪装站保持正常）；次月 UTC 零点自动清零恢复。存量节点升级后执行 `sudo easy_x apply-cloud`（自动安装或跟随最新官方 AWS CLI v2）并补齐 IAM 权限，即可将高于 `100 GiB` 的旧上限收敛至 `100 GiB` 并绑定 Flat-Rate Free 套餐（若当月已用超 `100 GiB` 会随即触发熔断，次月 UTC 零点自动恢复）。读不到计数器时会先就地重试（共 3 次、间隔 2 秒），持续失败才熔断；确认配额未满后执行 `sudo easy_x apply --unblock` 恢复。
- **卸载与重装**：`uninstall` 保留 `/var/lib/easy_x/cdn-traffic.json` 以延续同月账本，同月重装若已达上限会直接按熔断态发布，跨月自动归零；确认配额未满却被旧账本拦住时，删除该文件后执行 `sudo easy_x apply`。
- **状态查看**：执行 `sudo easy_x status` 查看 `traffic_usage`（`enforced: false` 时执行 `sudo easy_x cdn-traffic-sync` 或 `sudo easy_x apply` 收敛）。

## 7. 卸载与云端清理

### 7.1 本机卸载与云端联动清理

```bash
sudo easy_x uninstall
```

按「云端资源 → 本机节点组件」顺序幂等清理，并保留主机初始化基线（Swap、sysctl、Skyline、SSH 端口、Fail2ban、UFW 基线与 `host-init.json`）以及用户自定义伪装站文件，卸载后可直接重新安装。

模式 3 需提供 AWS 凭据（环境变量或交互输入），主机上的 AWS CLI v2 由 `easy_x` 自动准备：`uninstall` 复用已达标版本，缺失或低于 `2.36.12` 时自动安装（取消订阅依赖 `pricing-plan-manager`；准备失败时会跳过云端清理并保留 `state.json`）。`uninstall` 会按序取消 Flat-Rate Free 订阅、解绑并删除分发，随后复核清理本节点作用域内的受管 WAF Web ACL（清理失败会保留 `state.json` 供重跑，避免遗留按量计费的孤儿 ACL）并删除 ACM 证书；无本地状态时的孤儿 ACL 由 `purge-cloud` 统一清理。

### 7.2 独立云端清理（`purge-cloud`）

VPS 已销毁或无本地状态时，清理归属 `easy_x` 的 Cloudflare 与作用域内 CloudFront / ACM / 孤儿受管 WAF Web ACL 资源（清理 AWS 资源共用同一套 AWS CLI v2 自动准备流程，下限 `2.36.12`；`--zone` 会自动携带该 Zone 下命中分发的别名清理对应 WAF ACL，若分发已被手工删除仅剩孤儿 WAF ACL，请把 `--domain <订阅域名>` 与 `--zone` 一起用，或使用 `--all`）：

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
| **模式 2 / 模式 4 CDN 连不上** | 核对 Cloudflare SSL/TLS 为 `Full (strict)`，执行 `sudo easy_x apply-cloud` 重建 Transform Rule 并用 `journalctl -u easy_x-singbox -n 50` 检查 `10086` 监听。 |
| **Reality 直连回落伪装站** | 核对服务端与客户端时间同步（`timedatectl status`），保持两端时钟偏差在 2 分钟内。 |
| **订阅返回 403 / 404** | 403 核对 Token，404 核对路径（`/subscribe` 或 `/sub`），执行 `sudo easy_x show` 获取正确链接。 |
| **`apply-cloud` 公网验收失败** | 先执行 `sudo easy_x apply` 确认本机服务与证书正常，再重跑 `sudo easy_x apply-cloud`；未部署订阅时公网探针会请求 `POST /__easy_x_404_check__`（返回 `405` 说明 CDN 未注入源站头），若开启 Cloudflare WAF / Bot Fight Mode 请放行 `/__easy_x_404_check__`，部署订阅时请一并放行 `/subscribe`、`/sub`（避免 WAF 的 `403` 掩盖 Token 守卫校验）。 |
| **CloudFront 部署等待超时** | AWS 边缘队列繁忙所致，稍后重跑 `sudo easy_x apply-cloud` 即可幂等继续。 |
| **收尾选“立即重启”后主机没重启** | 收尾会执行 `systemctl reboot -i`（忽略 `unattended-upgrades` 或另开 SSH 终端的多会话锁，仍走优雅关机），校验返回码与完整 stderr，并确认 `systemctl list-jobs` 里确实排上了关机作业；校验不过会以 `触发重启失败（退出码 N）` 或 `重启未生效` 报错退出（退出码 5）。按报错信息排查容器化 VPS（`systemd-detect-virt`）或被屏蔽的 `reboot.target`，再手动执行 `sudo reboot`。 |
| **Flat-Rate Free 订阅或卸载/清理失败** | 先确认 `aws --version` 输出 ≥ `2.36.12` 且 `/usr/local/bin/aws` 优先（自动安装日志会说明失败步骤，常见原因是 `awscli.amazonaws.com` 不可达、磁盘不足临时峰值约 400 MB 或 `PATH` 里 `/usr/bin/aws` 旧版抢先）；IAM 策略 `EasyXCloudFrontPolicy` 包含 `CloudFrontFlatRateWaf` 与 `CloudFrontFlatRateSubscription`（含 `cloudwatch:GetMetricData`、`freetier:GetAccountPlanState`、`shield:ListProtections`；缺这些只读权限时 `create-subscription` 报 `AccessDeniedException: Unable to verify historical usage because the caller lacks permission to read CloudWatch metrics`），且账号已升级为标准付费计划并有可用 Free 套餐名额（单账号上限 3 个）；安装阶段订阅失败时本机改动会自动回滚，已建云资源保留（可直接重装续用或 `purge-cloud` 清理）；若仅卸载/清理时 WAF 删除失败，请核对 `cloudfront:ListDistributionsByWebACLId` 权限。 |
| **升级后报节点名冲突（退出码 4）** | 若旧 `/etc/easy_x/state.json` 中 `direct_node_name`、`cdnGroupName` 或外部聚合节点名与 `cf_node_prefix`、固定边缘域节点名相同或仅大小写不同（如 `Edge` 与 `edge`、`edge-Static` 与 `edge-static`），`status` / `show` / `edit-sub` / `apply` 都会在加载状态阶段失败（退出码 4），无法通过 `edit-sub` 修复（它同样需要先加载状态）。常见报错：`direct_node_name must differ from cf_node_prefix`、`direct_node_name must not reuse a fixed edge node name of cf_node_prefix <前缀>`、`CDN proxy group names collide with a local node: <名称>`、`nodes[N] name collides with a local node: <名称>`。手工编辑 `/etc/easy_x/state.json` 改掉冲突名后再执行 `sudo easy_x apply` 即可恢复；改 `cf_node_prefix` 会同步变更单 CDN 节点名、6 个固定节点名与两个代理组名（`-负载均衡` / `-自动选优`），改 `direct_node_name` 只影响直连节点名，两种情况客户端都需重新拉取订阅。 |
