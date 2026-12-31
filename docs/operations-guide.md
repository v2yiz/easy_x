# 运维与排障指南

本手册涵盖 `easy_x` 的日常更新、配置重建、主机初始化、订阅管理、流量保护、用户流量计量、卸载清理与常见排查。

> [!IMPORTANT]
> 本手册命令均需 `root` 权限：已以 `root` 登录时直接执行；非 `root` 用户请在命令前加 `sudo`。

## 1. 软件更新与配置同步

### 1.1 更新 `easy_x` 代码

```bash
easy_x upgrade               # 跟随 main 分支
easy_x upgrade --ref v0.39.2 # 锁定到指定发版 tag
```

`upgrade` 原子替换 `/usr/local/lib/easy_x` 与 `/usr/local/bin/easy_x`，保留现有状态与配置。更新后按需执行 `easy_x apply` 或 `easy_x apply-cloud`（存量模式 3 节点迁移至 Flat-Rate Free 套餐时，执行 `easy_x apply-cloud` 会自动安装或跟随最新官方 AWS CLI v2 并校验版本，补齐 IAM 权限后即可收敛）。

启动器缺失或需独立更新时，直接运行 `bootstrap.sh`：

```bash
bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh)'
```

### 1.2 `apply`：重建本机配置

根据 `/etc/easy_x/state.json` 重新渲染并原子生效代理核心（Xray-Core）、Caddy、防火墙探测规则与订阅产物：

```bash
easy_x apply
```

- **热重载 Caddy**：通过 admin socket 就地重载配置，保持在途连接持续在线。
- **规则集镜像刷新**：确保 `easy_x-ruleset-refresh.timer` 存在并立即刷新 7 个 Mihomo 远端规则集（`/var/lib/easy_x/subscriptions/ruleset/`）；失败时保留上一份文件并提示，由定时任务重试。也可单独执行 `easy_x refresh-rulesets`。
- **防火墙 `443` 收敛**：模式 2 自动将 `443` 收紧至 15 条官方 Cloudflare IPv4 回源段（并将 Caddy 固定为 `bind 0.0.0.0`），同时清理旧版遗留的受管 `443 Anywhere` 或受管 `DENY` 规则；稳态下 0 次写入。
- **Skyline 自愈**：`skyline` 模式下只重放 `/etc/sysctl.d/99-easy_x.conf` 与 `fq` 队列并检查服务健康，异常时自动执行一次幂等重装；若 `/etc/sysctl.conf` 仍固定 `tcp_congestion_control = bbr`，`apply` 会在 stderr 输出终端提示要求注释该行（避免 `sysctl --system` 覆盖 `skyline_cc`）。
- **伪装站保护**：`apply` 保留 `/var/www/easy_x/camouflage/` 现有内容；自定义 `index.html` 的保留与清单保护由 `install` 及 `uninstall` 负责。
- **流量熔断控制**（模式 3）：支持 `--blocked` 保持熔断态重建，或 `--unblock` 在配额未耗尽或跨月后解除本机阻断。
- **按用户流量计量迁移**：`apply` 会把 `state.json` 升到 v3 并为每个用户分配独立 VLESS UUID（单用户节点沿用原 UUID 不轮换），同时补齐 `easy_x-user-traffic-sync.timer`。多用户节点执行 `apply` 的瞬间即硬切点，旧共享 UUID 立即失效，详见 §5.1。

### 1.3 `apply-cloud`：同步云端资源

变更主机 IPv4 或需重新收敛云端配置时执行：

```bash
easy_x apply-cloud
```

凭据优先读取环境变量（`EASY_X_CF_TOKEN`、`EASY_X_AWS_ACCESS_KEY_ID` / `EASY_X_AWS_SECRET_ACCESS_KEY`）；未设置时，Cloudflare Token 从 `/etc/easy_x/cloudflare.token` 读取，AWS 凭据通过交互输入。

- **模式 1**：同步直连与订阅域名的灰云 `A` 记录。
- **模式 2**：校验 Zone SSL/TLS 为 `Full (strict)`，同步橙云 `A` 记录与 `X-Easy-X-Origin-Key` Transform Rule。
- **模式 3**：同步回源 `A` 记录，收敛 ACM 证书、专属受管 WAF Web ACL 与 CloudFront 全球分发（等待 `Deployed`，上限 900 秒），幂等绑定 CloudFront Flat-Rate Free 套餐并更新订阅 `CNAME`。
- **模式 4**：校验 Zone SSL/TLS 为 `Full (strict)`，同步直连灰云 `A` 记录、橙云 `A` 记录与 `X-Easy-X-Origin-Key` Transform Rule。

收敛完成后自动执行公网探活验收（订阅模式校验无效 Token 返回 `403`，单节点模式校验未知路径返回 `404`）。

## 2. 常用命令速查表

所有命令均支持 `--json`；`-h` / `--help` 与 `--version` 免 `root`：

| 命令 | 说明 |
| :--- | :--- |
| `easy_x init [--force] [--arch {amd64,arm64}]` | 主机初始化或交互迁移 SSH 端口；`--force` 重放基线或修复损坏标记 |
| `easy_x install [--reboot-hour <0-23>] [--camouflage <风格>] [--camouflage-seed <N>] [--verify-public] [--arch {amd64,arm64}]` | 交互式全量部署；`--camouflage` 可选 `studio`（默认）/ `docs` / `login` / `status` |
| `easy_x status` | 查看服务状态、本月 CDN 流量、用户流量账本健康（损坏告警）与 Skyline 状态（`--json` 含脱敏配置） |
| `easy_x show` | 查看订阅链接与按用户列出的节点 URI（别名 `subscription`） |
| `easy_x apply [--blocked \| --unblock]` | 纯本机重建配置、重载服务并发布订阅；`--blocked` / `--unblock` 仅模式 3 可用 |
| `easy_x apply-cloud` | 同步收敛云端 DNS、CDN 与证书资源 |
| `easy_x edit-sub [--config-file <path>]` | 修改订阅名称、节点名称、多用户 Token、外部聚合节点与 `cdnEdgeAddress` / `cdnGroupName` |
| `easy_x renew-cert` | 通过 Certbot DNS-01 续期本机证书并重载 Caddy |
| `easy_x hellogfw [--log-file <path>] [--my-ip <IP>] [--top <N>] [--since <时间>]` | 分析 TCP `443` 主动探测日志（传入 `--log-file` 时免 `root`） |
| `easy_x cdn-traffic-sync` | （模式 3）采样流量计数器并同步熔断状态 |
| `easy_x users-traffic` | 查看按用户流量用量（只读汇总，`--json` 机器可读） |
| `easy_x user-traffic-sync` | 立即采样并按用户累计流量（60 秒定时器也会调用） |
| `easy_x refresh-rulesets` | 立即刷新 7 个 Mihomo 远端规则集镜像（每日定时器也会调用） |
| `easy_x probe-log-apply` | 重建 `GFW_CHK:` iptables `LOG` 规则（开机单元调用入口） |
| `easy_x upgrade [--ref <ref>]` | 更新 `easy_x` 代码与启动器 |
| `easy_x update-core [--xray-version <tag>] [--arch {amd64,arm64}]` | 更新 Xray-Core（最新稳定版或指定版本）与锁定版 Caddy `2.11.9` 并重启 |
| `easy_x tcp-resume` | 重启进入 6.12+ 内核后完成 Skyline Speeder 安装 |
| `easy_x cleanup-partial [--yes]` | 清理未完成安装的本机残留并列出云端资源清单 |
| `easy_x purge-cloud [--zone <fqdn> \| --all] [--domain <fqdn>] [--yes]` | 无本地状态时清理 `easy_x` 归属的云端资源 |
| `easy_x uninstall [--yes]` | 清理关联云端资源并回滚本机节点配置 |

## 3. 主机初始化、TCP 加速与 SSH 端口

首次 `easy_x install` 会自动完成主机初始化（也可提前执行 `easy_x init`）：更新系统并安装基础包、对齐 `Asia/Shanghai` 时区与 NTP 校时、按需配置 Swap、写入 `/etc/sysctl.d/99-easy_x.conf` 与 TCP 加速、配置 Fail2ban 与 UFW 基线，并保存标记 `/var/lib/easy_x/host-init.json`。

### 3.1 TCP 加速

首次初始化在交互中三选一：`1` `skyline`（默认）、`2` `bbr`、`3` `default`。

- **Skyline Speeder**：自动获取上游最新 Release 并校验 `.sha256`，将拥塞控制切至 `skyline_cc`，并将默认出口网卡队列设为 `fq`（原队列快照存至 `/var/lib/easy_x/qdisc-backups/`）。
- **低版本内核自动升级**：当前内核低于 6.12 时，自动配置 Zabbly 6.12+ LTS 内核源并注册 `easy_x-skyline-setup.service`，重启后自动完成安装（也可手动执行 `easy_x tcp-resume`）。
- **TCP 参数**：统一写入 `/etc/sysctl.d/99-easy_x.conf`（16 MiB 单连接缓冲上限、128 KiB `tcp_notsent_lowat`、16384 `netdev_max_backlog`），兼顾 1–2 GB 内存与 200 M–1 G 带宽机型。

### 3.2 SSH 端口迁移

首次 `easy_x install` 或独立执行 `easy_x init` 时支持三选一：`1` 迁至 `22222`（默认）、`2` 保持现状、`3` 手工输入（`1024–65535`）。后续随时可通过 `easy_x init` 调整。

- **执行与回滚**：按「UFW 放行新端口 → 写入 `/etc/ssh/sshd_config.d/99-easy_x-port.conf` → 注释主配置已有 `Port` 行（标记 `# easy_x-managed`）→ `sshd -t` 校验并 reload → 核对仅新端口监听 → 同步 Fail2ban → 更新标记」执行；任一步失败自动回滚并保留旧端口。
- **安全组与旧端口收口**：迁移成功后保持当前会话，先在云安全组放行新端口并另开终端验证 `ssh -p <新端口> <用户>@<IP>` 可达；收尾菜单可将旧端口 UFW 放行替换为拒绝（回滚命令：`ufw allow <旧端口>/tcp comment easy_x-managed`）。
- **保持现状与退回镜像端口**：已登记端口的主机保持现端口；未登记时“保持现状”回到镜像自带的 `Port` 行（`base_ssh_ports()`，默认 `22`，云镜像自带其他端口或多行 `Port` 时全部沿用）并清理中断残留。`uninstall` 保留已迁移端口；已登记主机如需退回镜像自带端口，手工还原主配置并删除 `/var/lib/easy_x/host-init.json` 后重跑 `easy_x init`。
- **特殊镜像**：启用 `ssh.socket`（部分 Ubuntu 24.04+ 镜像）时需先执行 `systemctl disable --now ssh.socket && systemctl enable --now ssh.service`；若其它 `sshd_config.d/*.conf` 或 `ListenAddress <地址>:22` 仍绑定旧端口，需先手工移除后再迁移。

### 3.3 UFW 与 Fail2ban 基线

- UFW 默认策略设为 `deny incoming` / `allow outgoing` / `deny routed`，放行 SSH 端口；应用部署时，模式 1 / 3 / 4 全网放行 `443/tcp`，模式 2 仅放行 15 条官方 Cloudflare IPv4 回源段（配合 Caddy `bind 0.0.0.0`，收敛源站暴露面）。
- 模式 2 下若本机存在手工添加的未受管 `443` 冲突规则（含 `Anywhere`、逗号多端口如 `80,443/tcp`、端口段如 `400:500/tcp`；端口判定针对显式端口规则，app profile 如 `Nginx Full` 需用 `ufw status numbered` 人工核对），或 UFW 处于未启用状态，`install`（在主机初始化后、进入云端与证书部署前）与 `apply` 均会快速失败；带 `easy_x-managed` 注释的非常规宽目标/限速/拒绝规则同样按冲突处理，需按序号手工删除后重跑。应急全网放行可执行 `ufw allow 443/tcp comment easy_x-managed`（下次 `easy_x apply` 会自动清理并收敛回白名单）。
- Fail2ban `[sshd]` 规则位于 `/etc/fail2ban/jail.d/99-easy_x-sshd.conf`（`backend = systemd`、`banaction = ufw`、`maxretry = 6`、`findtime = 3m`、`bantime = 3h` 递增至 1 周）。

## 4. 服务管理与证书续期

### 4.1 Systemd 服务与定时器

| 单元 | 作用 |
| :--- | :--- |
| `easy_x-xray.service` | Xray-Core 代理核心（`/etc/easy_x/xray/config.json`；带 `LimitNOFILE=65535`、`NoNewPrivileges=yes`、`PrivateTmp=yes`） |
| `easy_x-caddy.service` | Caddy 订阅、回源与伪装站（`/etc/easy_x/caddy/Caddyfile`；同带上述三项加固指令） |
| `easy_x-probe-log.service` | 开机重建 `GFW_CHK:` iptables `LOG` 规则 |
| `easy_x-skyline-setup.service` | 跨内核重启后自动触发 `easy_x tcp-resume`（完成后自清理） |
| `easy_x-certbot-renew.timer` | 每周触发 `easy_x-certbot-renew.service` 执行证书续期 |
| `easy_x-cdn-traffic-guard.timer` | （模式 3）每 15 秒触发 `easy_x-cdn-traffic-guard.service` 同步流量 |
| `easy_x-user-traffic-sync.timer` | 每 60 秒触发 `easy_x-user-traffic-sync.service` 采样并按用户累计流量（开机 30 秒后首次；四种拓扑均安装，卸载时清理、账本保留） |
| `easy_x-ruleset-refresh.timer` | 每日触发 `easy_x-ruleset-refresh.service` 刷新 Mihomo 规则集镜像（失败保留旧文件） |
| `easy_x-reboot.timer` | （可选）每日定时触发 `easy_x-reboot.service` 重启主机 |

（启用 Skyline 时还会注册上游 `skyline-speederd.service` 与 `skyline-speeder-enable.service`。）

新装以及每次 `easy_x apply` 都会重写 `easy_x-xray.service` / `easy_x-caddy.service` 并执行 `daemon-reload`，存量节点升级后执行 `easy_x apply` 即可收敛上述加固指令；`install` 与 `apply` 还会补齐并启用 `easy_x-user-traffic-sync.timer`（见 §7.2）。

实时查看日志：

```bash
journalctl -u easy_x-xray -u easy_x-caddy -u easy_x-cdn-traffic-guard -f
```

### 4.2 证书续期

```bash
easy_x renew-cert
```

- **模式 1 / 模式 4**：通过 Certbot DNS-01 分别续期 `easy_x`（直连域名）与 `easy_x-cdn`（订阅/橙云域名）两张隔离证书。
- **模式 2**：通过 Certbot DNS-01 续期 `easy_x`（橙云节点域名）单张证书并重载 Caddy。
- **模式 3**：续期源站 `easy_x` 证书并重载 Caddy；边缘证书由 AWS ACM 自动续期。

## 5. 订阅与多用户管理

查看订阅链接与按用户列出的节点 URI（每人各自一行 `节点（{username}）：{uri}`）：

```bash
easy_x show
```

修改订阅名称、本机节点名称（直连节点名称 / CDN 节点名称）、多用户 Token、外部聚合节点或 `cdnEdgeAddress` / `cdnGroupName`：

```bash
easy_x edit-sub                            # 交互式修改订阅/节点名称并粘贴 JSON
easy_x edit-sub --config-file sub.json     # 仅从 JSON 文件更新订阅配置（保留当前订阅名与节点名）
```

- **配置结构**：顶层支持 `allowedTokens`（用户名 → Token）、`nodes`（外部 VLESS 节点列表，示例见 `src/easy_x/templates/aggregation.example.json`）、`cdnEdgeAddress`（任意 CDN 模式可设，仅作用于 Base64 单 CDN 节点与 `show` 的拨号地址，Mihomo 仍使用 6 域优选池）及 `cdnGroupName`（模式 2/3/4 自定义隐藏组 `<基名>-自动选优` 的基名，缺省继承 `cf_node_prefix`；末尾带「自动选优」「自动」「auto」等类型词时会自动归一化）。
- **规则集镜像路径**：`/ruleset/<segment>/<name>.mrs` 的 `<segment>` 由部署的 `owner_token` 派生，`edit-sub` 增删 `allowedTokens` 不会改变它，存量客户端无需为此重新拉订阅（模板升级后仍需更新一次订阅以拿到新镜像 URL）。
- **可选节点与默认值**：节点 `"optional": true` 仅出现在 `&node=all` 订阅中；默认 `port=443`、`udp=true`、`fp=chrome`。
- **模式 2 / 3 / 4 订阅要点**：Base64 平铺单 CDN + 6 个固定边缘域（模式 3/4 另含直连）；Mihomo 在 `PROXY` 中嵌入隐藏 6 域自动选优组（详见 [系统架构与技术参考](technical-reference.md#1-四模式拓扑总览)）。未设置 `cdnGroupName` 时修改 CDN 节点名会同步改变组名，客户端需重选。
- **路径与鉴权**：`/subscribe` 与 `/sub` 校验 `token`（非法返回 `403`）。模式 2/3/4 的其余路径分两种：**带** `X-Easy-X-Origin-Key` 源站头时返回 `404`；**不带**源站头时报文落到伪装站分支，仅 `GET`/`HEAD` 放行（其余方法返回 `405`），伪装站内部的未知路径返回 `404`。
- **按用户分发**：每个用户在 `/var/lib/easy_x/subscriptions/users/<username_lower>/` 下有自己独立的 4 份订阅产物（带该用户专属 VLESS UUID）；同一订阅 URL 由 Caddy 按 `token` 分发到各自目录，所以**订阅 URL、Token 与客户端都不变**，但每个用户拿到的节点 UUID 互不相同。

### 5.1 存量节点升级：按用户 UUID 硬切

存量节点（`state.json` 仍是 v2、没有每用户 UUID）升级并硬切：

```bash
sudo easy_x upgrade
sudo easy_x apply
```

- **单用户节点**（含仅输出节点链接的部署）：复用原 `vless_uuid` 不轮换，`apply` 后用户无感。
- **多用户节点**：`apply` 成功重载 Xray 的瞬间即硬切点，全员换新 UUID，旧的共享 UUID 立即失效（未更新订阅的设备会连不上）。**`apply` 成功后请立即通告所有用户「更新订阅」**——订阅 URL / Token / 客户端均不变，多设备需各自更新一次；手贴裸 `vless://` 链接的用户需管理员按 `easy_x show` 重新分发个人 URI。
- **顺序要求**：让用户刷新订阅只在 `apply` 成功之后才有效（`apply` 之前订阅产物里仍是旧共享 UUID）。
- **`show` 的 pending 提示**：尚未 `apply` 的存量节点会按旧共享 UUID 列出节点 URI，并追加一行 `提示：尚未执行 sudo easy_x apply，以下节点仍是旧的共享 UUID`。
- **失败不半迁移**：`apply` 任一步失败会还原 Xray 配置与 Caddy/订阅产物，并保持 `state.json` 为 pending，直接重跑 `apply` 即可。

### 5.2 增删用户与改名（`edit-sub`）

- **重建与重启**：`edit-sub` 会重建 Xray 配置并重启（现有连接短暂断开后自动重连，通常 < 1s），同时按户重渲染订阅产物并清理被删用户的目录。
- **删除用户**：立即失效（UUID 从 Xray 移除）；其流量账本条目保留到本月底并标为已停用，跨月清除。
- **改名**：仅大小写改名保留原 UUID 与账本累计；其他改名或删除后再同名重建视为删旧建新，新用户用新 UUID、账本清零。
- **规则集镜像不受影响**：`/ruleset/<segment>/<name>.mrs` 的路径段仍由部署 `owner_token` 派生，增删用户不会换段。

## 6. CDN 流量保护（模式 3）

- **计量口径**：通过 iptables `mangle` 统计 `127.0.0.1:10086` 下行字节，按 UTC 自然月写入 `/var/lib/easy_x/cdn-traffic.json`。默认阈值 `100 GiB`（约 `107.4 GB`，与客户端二进制显示口径对齐；Flat-Rate Free 套餐固定 `$0/月`，含 100 万次月请求配额），阈值本身不随显示口径改动（`cdn_traffic_protection_gb = 100`）。
- **文本显示**：统一按二进制 GB（1024³）显示——`status` 文本为 `本月 CDN 流量：<已用> / <上限>`（如 `本月 CDN 流量：1.50 GB / 100 GB`），`cdn-traffic-sync` 文本为 `已用流量：<已用> / <上限>`，用量保留两位小数、上限显示整数 GB（`100 GB`）；`--json` 与 `cdn-traffic.json` 仍是原始字节。
- **订阅流量头**：定时同步 `/etc/easy_x/caddy/subscription-userinfo`，客户端自动展示当月已用流量与下月 1 日重置时间。
- **熔断与恢复**：达阈值后移除 Xray-Core CDN 入站并将 CDN 路径设为 `503`（直连与伪装站保持正常服务），次月 UTC 零点自动清零恢复。存量节点升级后执行 `easy_x apply-cloud` 可自动更新 AWS CLI v2 并收敛至 `100 GiB` 与 Flat-Rate Free 套餐（若当月已超 `100 GiB` 会立即熔断）。采样失败时先就地重试（3 次×2 秒），仍失败才触发熔断；确认配额未满后可执行 `easy_x apply --unblock` 恢复。
- **卸载与重装**：`uninstall` 保留 `/var/lib/easy_x/cdn-traffic.json` 延续同月账本，跨月自动归零；若确认未满却被旧账本阻断，删除该文件后执行 `easy_x apply`。
- **状态查看**：执行 `easy_x status --json` 查看 `traffic_usage`（`enforced: false` 时执行 `easy_x cdn-traffic-sync` 或 `easy_x apply` 收敛）。
- **与用户级计量是两套口径**：`cdn-traffic.json` 是模式 3 全节点的 CloudFront 下行熔断口径（mangle L3/L4），`Subscription-Userinfo` 仍是全节点单值；§7 的用户流量账本按客户端 VLESS 内层载荷统计，两者**不可相加对账**（见 §7.4）。

## 7. 用户流量计量

四种拓扑都按 `allowedTokens` 用户名累计流量：Xray 原生用户统计器按 `email`（即用户名）记账，60 秒定时采样折算进本机账本。用户侧只需更新一次订阅，不必改客户端或订阅 URL。

### 7.1 命令与输出

```bash
easy_x users-traffic          # 只读汇总，按合计流量从大到小
easy_x users-traffic --json   # 机器可读（字节）
easy_x user-traffic-sync      # 立即采样并累计（定时器调用同一入口）
```

文本输出示例（GB 按二进制 1024³ 换算、保留两位小数，不足 1 GB 也用小数）：

```text
周期：2026-12
更新：2026-12-29T08:30:00Z
alice：上行 1.50 GB / 下行 2.00 GB / 合计 3.50 GB（在用）
bob：上行 0.00 GB / 下行 0.00 GB / 合计 0.00 GB（已停用）
```

- 文本模式把账本里的原始字节换算成 GB（`字节数 / 1024³`，`%.2f`）显示，例如 161061274 字节显示为 `0.15 GB`；账本与 `--json` 仍是原始字节，不做浮点存储或换算。同一换算口径也用于 `status` 的「本月 CDN 流量」、`cdn-traffic-sync` 的「已用流量」与 `install` 的熔断提示（上限/阈值显示为整数 GB，如 `100 GB`）。
- 尚无账本时输出 `周期：尚无数据`、`更新：-` 与 `尚无用户流量记录，等待 user-traffic-sync 或 60 秒定时器采样`；账本损坏时多一行 `用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）`。
- `--json` 形状（`users-traffic` 与 `user-traffic-sync` 同形）：

```json
{
  "period": "2026-12",
  "updated_at": "2026-12-29T08:30:00Z",
  "corrupt": false,
  "users": [
    {"username": "alice", "uplink_bytes": 123456, "downlink_bytes": 789012, "total_bytes": 912468, "active": true}
  ]
}
```

- 排序按 `(-total_bytes, username)`；`allowedTokens` 里的用户即使尚无账本记录也会以 0 字节、`active: true` 列出；已从白名单删除但同月仍有记录的用户以 `active: false` 列出，跨月后消失。
- 尚无账本时 `period` / `updated_at` 为 `null`、`corrupt` 为 `false`；两个命令都不输出个人 UUID，字段定义见[系统架构与技术参考 §7](technical-reference.md#7-用户级流量计量)。

### 7.2 账本、定时器与损坏处理

- **账本路径**：`/var/lib/easy_x/user-traffic.json`（`0600`），只保存当前 UTC 自然月（`period: YYYY-MM`）。
- **采样单元**：`easy_x-user-traffic-sync.timer`（开机 30 秒后首次、此后每 60 秒触发 `easy_x-user-traffic-sync.service`），`install` 与每次 `apply` 都会安装并启用，四种拓扑一致。
- **卸载保留**：`uninstall` 会停用并删除 `easy_x-user-traffic-sync.service` / `.timer`，但保留 `user-traffic.json`（与 `cdn-traffic.json` 一致，便于同月重装续用）。
- **重启前预刷盘**：`apply`、`edit-sub`、`update-core` 与模式 3 的配置切换在重启 Xray 前 best-effort 采样一次，尽量把重启前那段流量先入账。
- **账本损坏**：是 fail-open。下一次 `user-traffic-sync`（或触发配置切换的 `apply`）会把坏文件备份为 `/var/lib/easy_x/user-traffic.json.invalid`（`0600`）后删除并按零重建，绝不阻断代理。只读路径（`easy_x status`、`easy_x users-traffic`）只报损坏不写盘：`status --json` 的 `user_traffic_corrupt: true`，文本模式多一行 `用户流量账本：已损坏（下次 user-traffic-sync 或 apply 会隔离重建）`。想立刻隔离重建就执行 `sudo easy_x user-traffic-sync`。

### 7.3 排查清单

| 现象 | 处理方法 |
| :--- | :--- |
| `user-traffic-sync` 报「用户流量计量尚未迁移」（退出码 `4`） | 尚未硬切：先执行 `sudo easy_x apply`，成功后再采样。 |
| 账本一直没有数据 | 先确认 `sudo easy_x apply` 已成功（未迁移时采样直接失败）；`systemctl status easy_x-user-traffic-sync.timer` 看定时器是否启用；`journalctl -u easy_x-user-traffic-sync -n 20` 看采样报错；再手动 `sudo easy_x user-traffic-sync` 立即采样。 |
| 用户刷新订阅后仍连不上 | 确认服务端已 `sudo easy_x apply`（旧共享 UUID 已失效）、客户端确实更新到了新订阅（必要时重启客户端内核或重选配置）；手贴裸 `vless://` 链接的用户需管理员按 `easy_x show` 重新分发个人 URI。 |
| 代理可用但用量长期为 0 | 确认 `easy_x-xray.service` 正在运行，且 `ss -ltnp` 能看到 `127.0.0.1:10085` 在监听；`xray api statsquery` 读失败时该次采样会在 `journalctl -u easy_x-user-traffic-sync` 留下原因。 |

### 7.4 精度、口径与已知取舍

- **粒度**：60 秒采样一次。Xray 异常崩溃或主机断电时，最坏丢失最近 60 秒尚未入账的流量（正常受管重启有预刷盘与 `InvocationID` 续算）。
- **月界**：按 UTC 自然月归零；跨月界 ≤ 60 秒的尾差记入旧月，新月略低估，不会把上月累计灌进新月。
- **计量内容**：VLESS 内层载荷的上下行字节，不含 VLESS 头、TLS、WebSocket/XHTTP 分块与 TCP/IP 开销。
- **与 CDN 熔断口径独立**：`cdn-traffic.json` 统计 `127.0.0.1:10086` 的 mangle L3/L4 下行，用户账本统计 VLESS 内层载荷，两套数字不可相加或互相核对；`Subscription-Userinfo` 仍是全节点单值（模式 3 的 CloudFront 配额），不做 per-user 流量头。
- **旧 UUID 被拒请求**：旧共享 UUID 在 VLESS 鉴权被拒，不计入任何用户的统计器；但模式 3 的 mangle 熔断口径仍会看到这些被拒连接的握手字节。
- **StatsService 本机可读**：Xray 统计 API 监听 `127.0.0.1:10085`，只挂只读 `StatsService`、无认证，本机任意 uid 都能读到各用户的累计字节（不能改配置或断连接）；只绑回环。这是按用户计量落在本机的最小权限取舍。
- **非 systemd 环境**：`systemctl show -p InvocationID` 取不到值时本次采样跳过并报错（退出码 `5`），不写账本、不改基线。
- **刻意不做**：按用户配额、限速或熔断，per-user `Subscription-Userinfo`，跨月历史归档。

## 8. 卸载与云端清理

### 8.1 本机卸载与云端联动清理

```bash
easy_x uninstall
```

按「云端资源 → 本机节点组件」顺序幂等清理，并保留主机初始化基线（Swap、sysctl、Skyline、SSH 端口、Fail2ban、UFW 基线与 `host-init.json`）以及用户自定义伪装站文件，卸载后可直接重新安装。

模式 3 需提供 AWS 凭据（环境变量或交互输入），`uninstall` 会复用或自动安装 ≥ `2.36.12` 的 AWS CLI v2（取消订阅依赖 `pricing-plan-manager`；准备失败时跳过云端清理并保留 `state.json`）。清理按序取消 Flat-Rate Free 订阅并等待 AWS 完成解绑（`SYNC_IN_PROGRESS` 通常 2–5 分钟，解绑完成后依次执行分发删除与 Web ACL 清理），再禁用并删除分发，随后清理本节点作用域内带 `easy_x-managed=true` 的受管 WAF Web ACL 并删除 ACM 证书：若列举/清理孤儿 ACL 遇 `AccessDenied`，会跳过并提示「已跳过：缺少 wafv2 权限，未清理受管 WAF Web ACL」（孤儿 ACL 可事后用 `purge-cloud` 清理）；其余云端失败会保留 `state.json` 供重跑。

### 8.2 独立云端清理（`purge-cloud`）

VPS 已销毁或无本地状态时，清理归属 `easy_x` 的 Cloudflare 与作用域内 CloudFront / ACM / 孤儿受管 WAF Web ACL 资源（自动准备 ≥ `2.36.12` 的 AWS CLI v2）。`--zone` 会自动关联该 Zone 下命中分发的域名以清理对应 WAF ACL；若分发已被手工删除仅剩孤儿 ACL，需同时传 `--domain <订阅域名>` 或改用 `--all`：

```bash
easy_x purge-cloud --zone example.com --domain node.example.com --yes
easy_x purge-cloud --all --yes
```

清理前可通过 `EASY_X_CF_TOKEN`、`EASY_X_AWS_*` 传入对应凭据；未传范围参数时进入交互选择。

### 8.3 从旧版（sing-box 内核）迁移

新版统一使用 Xray-Core，旧版 sing-box 节点请通过卸载重装完成迁移：

```bash
easy_x uninstall
bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh) install'
```

无论先卸载再升级、还是先升级代码再运行新版 `uninstall`，都会一并清理遗留的 `easy_x-singbox.service`、`/etc/easy_x/sing-box` 与整个订阅目录。重装后会重新生成 Reality 密钥对与订阅链接，客户端需重新导入。版本指定参数统一为 `--xray-version`。

## 9. 主动探测日志分析（`hellogfw`）

全模式自动配置按源限速的 iptables `LOG` 规则（前缀 `GFW_CHK:`，记录 TCP `443` IPv4 SYN；`hashlimit` 按 `srcip` 每源 `10/min`，各来源独立享有日志配额）与 `easy_x-probe-log.service` 开机重建，并将 journald 保留期设为 `30day`：

```bash
easy_x hellogfw
easy_x hellogfw --since "3 days ago" --my-ip 203.0.113.10 --top 20
easy_x hellogfw --log-file /path/to/kernel.log --my-ip 203.0.113.10 --json
```

## 10. 常见问题排查

| 现象 | 处理方法 |
| :--- | :--- |
| **SSH 无法连接** | 核对 `/var/lib/easy_x/host-init.json`（或 `/etc/ssh/sshd_config.d/99-easy_x-port.conf`）中的 `ssh_port`、云安全组放行与 `fail2ban-client status sshd`；应急时通过云控制台 VNC 执行 `ufw allow <旧端口>/tcp comment easy_x-managed && systemctl restart ssh`。 |
| **安装后加速未生效** | 执行 `reboot` 完成首次重启，重启后运行 `easy_x status` 复核。 |
| **安装中断有残留** | 执行 `easy_x cleanup-partial --yes` 清理本机残留，并按提示用 `easy_x purge-cloud` 清理云端资源。部分失败（退出码 `8`）后 `install-progress.json` 已删除，**不能重跑** `cleanup-partial`（重跑必报 `StateError`、退出码 `4`），需按输出里的失败步骤手工清理；云端残留用 `easy_x purge-cloud` 清理。 |
| **DNS 记录归属冲突** | 在交互终端重跑 `install` 或 `apply-cloud`，按提示选择接管该记录（含 CNAME 与同名其他类型的互斥记录），或在 Cloudflare 控制台清理旧记录。 |
| **`command not found`** | 重新运行一次 `bootstrap.sh` 重建 `/usr/local/bin/easy_x`。 |
| **`systemctl` 超时** | 执行 `systemctl status <unit>` 与 `journalctl -u <unit> -n 50` 定位卡点，服务恢复后重跑 `easy_x apply`。 |
| **CloudFront 返回 502** | 检查安全组 TCP `443` 放行，执行 `easy_x renew-cert` 核对源站证书。 |
| **CDN 回源返回 503** | 触发本机月度流量熔断，执行 `easy_x status --json` 查看 `traffic_usage`（`used_bytes`、`blocked`、`enforced`；`null` 表示尚未采样或检查点损坏，后者由 `traffic_usage_corrupt: true` 标出并在文本模式提示）与 `state.cdn_traffic_protection_gb` 配额（文本模式以 `本月 CDN 流量：<已用> GB / <上限> GB` 显示，上限为整数 GB 如 `100 GB`；完整字段通过 `--json` 查看）。`enforced: false` 或 `traffic_usage_corrupt: true` 时执行 `easy_x cdn-traffic-sync` 或 `easy_x apply` 收敛，日常先切换至直连节点。 |
| **模式 2 / 模式 4 CDN 连不上** | 核对 Cloudflare SSL/TLS 为 `Full (strict)`、Network → gRPC 开关已开启（保留 `stream-up` 回退用）与 SSL/TLS → Edge Certificates → Encrypted ClientHello (ECH) 处于开启状态（Free 套餐默认开启），执行 `easy_x apply-cloud` 重建 Transform Rule 并用 `journalctl -u easy_x-xray -n 50` 检查 `10086` 监听；客户端报 TLS/ECH 握手失败时先确认所用 DoH 能返回 `cloudflare-ech.com` 的 HTTPS(65) 记录（含 `ech=`，可用 `dig +short cloudflare-ech.com https` 交叉验证），取不到 ECH 配置时握手会直接失败且无回退，可换可达 DoH 或把客户端 `mode` 临时改回 `stream-up` 定位；服务端配置语法可用 `/etc/easy_x/xray/xray run -test -c /etc/easy_x/xray/config.json` 自检。模式 2 若出现 Cloudflare `522`，可执行 `curl -fsSL https://www.cloudflare.com/ips-v4` 与 `ufw status numbered` 对照核查回源段是否完整（回源段常量内置于包内，随 `easy_x upgrade` 刷新，升级后执行 `easy_x apply` 即可自动收敛）；若两侧清单一致仍 `522`，执行 `journalctl -k --since -15min | grep -o 'GFW_CHK:.*SRC=[0-9.]*'` 核对实测回源 IP（规则按源限速、每源 `10/min`，各来源独立计数），若 `SRC` 落在官方 `ips-v4` 清单之外（如 Cloudflare 中国网络合作方线路），需改用直连拓扑（模式 1 / 4）或自建直连节点（模式 2 订阅仅含 CDN 节点）；日志为空时再用 `tcpdump -ni any 'tcp[tcpflags] & tcp-syn != 0 and dst port 443'` 或 `dmesg | grep 'UFW BLOCK'` 交叉确认。若 `apply` 报未受管 `443` 冲突（含目标地址限定或网卡限定的放行、覆盖整段回源段的超网 `DENY`）、`UFW 未启用`、`白名单回读校验失败` 或 `无法识别 ufw status numbered 状态头`，请清理手工规则、核对 `ufw status numbered`（端口判定针对显式端口规则，app profile 如 `Nginx Full` 需人工核对；白名单仅认全局放行规则，对 `on eth1` 或 `to <ip>` 限定规则，来源属于回源段时补写全局规则并保留原规则，来源在白名单外时按冲突报错）或先执行 `easy_x init --force`（或 `ufw --force enable`）后重跑 `easy_x apply`；应急全网放行可执行 `ufw allow 443/tcp comment easy_x-managed`（下次 `easy_x apply` 自动收敛回白名单）。 |
| **Reality 直连回落伪装站** | 核对服务端与客户端时间同步（`timedatectl status`），保持两端时钟偏差在 2 分钟内。 |
| **订阅返回 403 / 404** | 403 核对 Token，404 核对路径（`/subscribe` 或 `/sub`），执行 `easy_x show` 获取正确链接。 |
| **多用户节点升级后用户连不上** | 按 §5.1 硬切到每用户 UUID 后旧共享 UUID 立即失效：立即通告所有用户更新订阅（订阅 URL / Token / 客户端不变，多设备需各自更新）；手贴裸 `vless://` 链接的用户需管理员按 `easy_x show` 重新分发个人 URI。`easy_x show --json` 的 `pending_migration: true` 表示本机尚未 `apply`。 |
| **用户流量账本没有数据或报损坏** | 见 §7.3 与 §7.2：确认已 `apply`（`user-traffic-sync` 报「尚未迁移」即未硬切）、`systemctl status easy_x-user-traffic-sync.timer`、手动 `sudo easy_x user-traffic-sync` 立即采样；损坏账本会被隔离为 `user-traffic.json.invalid` 并按零重建。 |
| **`apply-cloud` 公网验收失败** | 先执行 `easy_x apply` 确认本机服务与证书正常，再重跑 `easy_x apply-cloud`；未部署订阅时公网探针会请求 `POST /__easy_x_404_check__`（返回 `405` 说明 CDN 未注入源站头），若开启 Cloudflare WAF / Bot Fight Mode 请放行 `/__easy_x_404_check__`，部署订阅时请一并放行 `/subscribe`、`/sub`（避免 WAF 的 `403` 掩盖 Token 守卫校验）。 |
| **CloudFront 部署等待超时** | AWS 边缘队列繁忙所致，稍后重跑 `easy_x apply-cloud` 即可幂等继续。 |
| **收尾选“立即重启”后主机没重启** | 收尾执行 `systemctl reboot -i` 并确认 `systemctl list-jobs` 已排入关机作业；未排入或返回非零时会报 `触发重启失败（退出码 N）` 或 `重启未生效`（退出码 `5`）。该命令提交后 systemd 通常需 `10-20` 秒开始关机，期间终端静默或回到提示符属正常，等待自动关机即可；超过半分钟仍未重启再排查容器化虚拟化（`systemd-detect-virt`）或被屏蔽的 `reboot.target`，然后手动 `reboot`。 |
| **Flat-Rate Free 订阅或卸载/清理失败** | 1）核对 `aws --version` ≥ `2.36.12` 且 `/usr/local/bin/aws` 优先（常见失败原因：`awscli.amazonaws.com` 不可达、临时磁盘不足约 400 MB 或 `/usr/bin/aws` 旧版抢先）；2）核对 `EasyXCloudFrontPolicy` 包含 `CloudFrontFlatRateWaf` 与 `CloudFrontFlatRateSubscription`（含 `cloudwatch:GetMetricData`、`freetier:GetAccountPlanState`、`shield:ListProtections`，缺权会报 `AccessDeniedException`），账号已升级标准付费计划且 Free 名额未满 3 个；3）安装阶段订阅失败会自动回滚本机并保留已建云资源（可重装续用或 `purge-cloud` 清理）；仅卸载/清理时 WAF 删除失败需核对 `cloudfront:ListDistributionsByWebACLId`；4）若报 `still covered by a flat-rate plan` 或 `keeps its flat-rate plan until`，说明订阅尚未解绑（`SYNC_IN_PROGRESS` 通常 2–5 分钟）或仍绑着付费套餐（取消要到账期结束才生效），等解绑完成后重跑 `easy_x uninstall`，勿在套餐生效期间手工改分发配置。 |
| **升级后报节点名冲突（退出码 4）** | 若旧 `state.json` 中 `direct_node_name`、`cdnGroupName` 或外部节点名与 `cf_node_prefix` 或固定边缘节点名重名（不区分大小写），加载状态即以退出码 `4` 失败（如 `direct_node_name must differ from cf_node_prefix`、`direct_node_name must not reuse a fixed edge node name of cf_node_prefix <前缀>`、`CDN proxy group name collides with a local node`、`nodes[N] name collides with a local node`）。需手工编辑 `/etc/easy_x/state.json` 改名后执行 `easy_x apply`（改 `cf_node_prefix` 会同步变动所有 CDN 节点与组名，客户端需重新拉取订阅）。 |
