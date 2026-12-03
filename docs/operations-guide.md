# 运维与排障指南

本文档介绍 `easy_x` 安装完成后的日常维护、配置应用、订阅管理、CDN 流量保护运维、卸载清理及常见故障排查。

安装模式对应关系：
- **1 纯 Reality（`reality`，默认）**：仅 VLESS Reality 直连（TCP 443），无 CDN 入站；公网只开放 `443`，非 Reality 握手回落回环 `127.0.0.1:9443`，Caddy 按 SNI 分流伪装站与订阅站（双证书：直连域名 `easy_x`、订阅域名 `easy_x-cdn`），订阅站仅 Token 鉴权；
- **2 Reality + CloudFront（`reality-cloudfront`）**：VLESS Reality 直连（TCP 443）+ CloudFront CDN 节点，采用单 `443` 合一架构经回环 `127.0.0.1:9443` 分流回源与伪装站（公网仅开放 TCP `443`）；
- **3 Reality + CloudFlare（`reality-cloudflare`）**：VLESS Reality 直连（TCP 443）+ 橙云节点/订阅（同样复用公网 `443`，回环 `127.0.0.1:9443` 双证书双站点，Cloudflare Transform Rule 注入 `X-Easy-X-Origin-Key`）；
- **4 Reality + Gcore（`reality-gcore`）**：VLESS Reality 直连（TCP 443）+ Gcore CDN 备选链路（VLESS over WebSocket）。与模式 2 同构：公网单 `443` 由 Xray 监听，非 Reality 握手回落 `127.0.0.1:9443` 的 Caddy 并在校验 `X-Easy-X-Origin-Key` 后反代到 `127.0.0.1:10086`；单 `single_le` 证书同时覆盖直连域名与节点域名，回源白名单用独立的 nftables `inet` 表维护（不写 UFW），优选节点由 Globalping 中国大陆三网探测产生。

---

## 1. 软件更新与配置应用

### 1.1 更新 `easy_x` 代码
已由 `bootstrap.sh` 安装的主机可直接用内置命令更新（等价于在安装目录里跑一遍 `bootstrap.sh`）：
```bash
sudo easy_x upgrade              # 默认跟随 main
sudo easy_x upgrade --ref v0.12.1 # 锁到发版 tag（每个发版都有 tag）
```
`upgrade` 只原子替换 `/usr/local/lib/easy_x` 与 `/usr/local/bin/easy_x`，**不改** `/etc/easy_x/state.json`、证书与云端资源；完成后按需执行 `sudo easy_x apply`（仅本机重建）或 `sudo easy_x apply-cloud`（同步云端）。当前进程仍是旧代码，后续 `easy_x` 命令才走新版本。源码目录缺失 `bootstrap.sh`（例如不是经它安装）时会直接报错退出，请改用下面的 curl 入口。

`bootstrap.sh` 也可独立运行（安装目录损坏、或还没有启动器时），直接拉取最新代码并原子更新 `/usr/local/lib/easy_x` 与 `/usr/local/bin/easy_x`（不改动 `/etc/easy_x/state.json` 与云端资源）。更新时先把该 ref 克隆到同级临时目录（`git clone --depth 1 --branch <ref> -- <repo> <stage>`），再用目录交换原子替换安装目录；克隆/交换/写启动器任一步失败都会把原目录换回（备份保留到启动器写入成功后才删除）。信任假设：默认 `--ref main` 是可移动引用且**不校验签名**，需要可复现时请显式传 `--ref <tag>`。目标目录已存在且是别人的 git checkout（origin 不一致）或有未提交改动时，脚本**拒绝覆盖**。
```bash
sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/v2yiz/easy_x/main/bootstrap.sh)'
```

### 1.2 `apply`：纯本机重建配置
需要重置本机运行配置或重启后重建 iptables 探测/计量规则时，刷新 Xray、Caddy 与订阅产物（若需更新核心二进制请使用 `update-core`）：
```bash
sudo easy_x apply
```
- **仅本机重建**：根据 `/etc/easy_x/state.json` 重新渲染并原子写入 Xray 代理核心配置、订阅产物，并重载核心与发布订阅事务。**不调用任何云端 API**。
- **Skyline 加速**：`tcp_acceleration` 为 `skyline` 且加速已安装、运行内核 ≥ 6.12 时，`apply` 只重放 sysctl 与队列设置、重启加速单元，**不会重新下载源码/预编译包或执行 `install.sh`**；若运行态不健康，会先拉起单元，仍不健康则回落一次幂等重装（此时允许下载/编译）。**回落重装或自愈成功才清理待重启标记并移除 `easy_x-skyline-setup.service`；两次健康检查都失败会报错并保留待重启标记**。内核尚待升级时 `apply` 仍会触发内核安装。
- **开机规则**：`apply` 会补装 `easy_x-probe-log.service`（开机在 UFW 之后重新插入 `GFW_CHK` 探测 LOG 规则），重启后无需手动重建探测规则。
- **进度输出**：每完成一步打印一行 `已完成：…`，模式 2 的典型序列是：读取流量检查点 → 流量计数规则 → GFW 探针日志规则 → 重建代理配置 → 重启 `easy_x-xray.service` → 发布订阅并验收（`tcp_acceleration=skyline` 时会多一组 Skyline 调优：`开始：Skyline Speeder 调优` + 重装时的子步骤（停用旧实例 / 准备 release / 执行 `install.sh` / 验收）+ `已完成：Skyline Speeder 调优`，走检查点重放时末行是「按检查点重建并发布订阅」，模式 1 与模式 3 没有前两行，未部署订阅时这两条分别换成「本地配置发布并验收（未部署订阅）」与「按检查点重建本地配置（未部署订阅）」）。进度写 stderr，stdout 仍只有最终结果或 `--json` 文档，因此长时间无新行时，最后一行就是当前正在执行的步骤。
- **Caddy 就地换配置**：重载 Caddy 走 admin socket（`caddy reload --force`），只有 Caddy 未运行时才启动它；配置换下来不断开在途连接，也不会因为长连接排空而卡在 `systemctl` 上。Xray 仍是重启，会让当前中转连接断一次，客户端会自动重连。
- **伪装站保留**：只要 `/var/www/easy_x/camouflage/index.html` 已存在，无论是首次生成的原型页面还是用户自定义的静态站点，后续维护均不会覆盖。
- **熔断保底**：支持 `--blocked` 参数在保持 CDN 阻断的状态下重建本地配置与降级订阅。两个方向都是「检查点先行」：`--blocked` 先写 `blocked=true, enforced=false` 再改写运行态，`--unblock` 先写 `blocked=false, enforced=false` 再改写运行态；**解封或阻断成功后都会置 `enforced=true`**，因此 `enforced=false` 只表示「当前 `blocked` 目标尚未完整落实」，不再区分方向。未完成的目标（`enforced=false` 的两种组合：`true,false`、`false,false`）会被下一次 `cdn-traffic-sync`、无参 `apply` 或 `edit-sub` 按检查点重放一次（跨月时 `cdn-traffic-sync` 按新期解封，见 §6.2），**一旦收敛完成后的同步不会再重复重载 Xray/Caddy**。未传 `--blocked` 时也会读取 `/var/lib/easy_x/cdn-traffic.json`，按检查点的 `blocked` 目标保持阻断或重放解封，防止意外解封；若仅模式 2 因瞬时计数器读失败在配额未耗尽前被保护性熔断，确认环境正常后可执行 `sudo easy_x apply --unblock` 解除本机阻断（与 `--blocked` 互斥）。`--unblock` 会先比较检查点的 `period` 与当前 UTC 月份：跨月时允许解封并把检查点重置为新月份（`used_bytes=0, blocked=false`，成功解封后置 `enforced=true`），同月已达上限时仍拒绝解除。

### 1.3 `apply-cloud`：同步云端资源
变更主机 IPv4 或需要重新收敛云端配置时执行：
```bash
sudo easy_x apply-cloud
```
- 优先读取环境变量 `EASY_X_CF_TOKEN`（未设置时回退读取 `/etc/easy_x/cloudflare.token`）；模式 2 若需收敛 CloudFront 分发，需通过环境变量 `EASY_X_AWS_ACCESS_KEY_ID` / `EASY_X_AWS_SECRET_ACCESS_KEY` 或隐藏交互提供 AWS 凭据；模式 4 需 `EASY_X_GCORE_API_TOKEN`（无终端时只读该环境变量，绝不弹提示）。
- **模式 3**：同步橙云节点 `A` 记录（`direct_domain != cf_node_domain` 时同步直连灰云 `A` 记录），并确保 `X-Easy-X-Origin-Key` 请求头 Transform Rule 存在且与 `state.json` 一致。
- **模式 2**：同步回源灰云 `A` 记录（存在独立 `direct_domain` 时同步直连 `A` 记录），收敛 CloudFront 分发并更新订阅域名 CNAME。
- **模式 4**：同步回源灰云 `A` 记录与订阅域名 CNAME（指向 Gcore 账号 CNAME）、补建 `_acme-challenge` NS 委派，幂等收敛 Gcore Origin Group / CDN Resource，并**按现状处理边缘证书**：`FAILED` / `CANCELLED` 先自动补救一次签发，处于 `PENDING` 或资源未 `active` 时调 `wait_edge_ready` 等待收敛；仍未就绪就以退出码 `7` 报「Gcore 边缘…仍未就绪」（带 resource/cert 状态与 Gcore 自报的 `error_detail`），不会直接发无源头公网探针。修复后在 Gcore 控制台核对 Managed DNS 与 NS 委派，等几分钟重跑 `EASY_X_GCORE_API_TOKEN=... sudo easy_x apply-cloud` 即可。**安装期 30 分钟传播超时后的标准复验路径就是这一条**。
- **模式 1**：只同步 `direct_domain` 与 `subscription_domain` 两条灰云 `A` 记录（`proxied=False`），不校验 Zone SSL、不写 Transform Rule、不调用 AWS；未部署订阅时只有 `direct_domain` 一条。

下面四条对四种模式生效（其中 ACM 证书与分发部署等待仅模式 2，Gcore 边缘证书收敛与等待仅模式 4）：

- **证书以云上现状为准**：模式 2 每次先对订阅域名重跑一次 ACM 复用/申请（带 `easy_x-managed` 标签的现有证书优先），必要时重写验证 `CNAME` 并等证书签发 —— `state.json` 里的 ARN 被删掉或在控制台换掉时会自愈，而不是等分发更新报错。
- **等部署完成再验收**：分发收敛后轮询到 `Status=Deployed`（上限 900 秒，期间持有运行时写锁，其它写命令会等锁超时）才会返回；最后对公网入口做一次验收（已部署订阅时无效 Token 必须返回 `403`，未部署订阅时未知路径必须返回 `404`），失败时报「公网验收失败」并以退出码 `7` 结束。云端已经收敛而本机服务未就绪时，先 `sudo easy_x apply` 再重跑 `apply-cloud`。
- **中间态落盘**：分发收敛（含新 ACM ARN）后立刻写一次 `state.json`；后续 DNS/Transform Rule 步骤失败时，`status` 与清理逻辑仍能看到这次已建/已改的云资源。
- **瞬时错误重试**：AWS 限流（`Throttling` 等）对所有命令重试 2 次，其余 `5xx` 标记只对读命令（`list-`/`get-`/`describe-`）重试，写命令不重试以免重复创建；Cloudflare 侧 `429` 对所有方法重试，`5xx` 与网络异常仅重试 `GET`。

---

## 2. 常用管理命令速查表

所有命令均支持 `--json` 输出结构化结果：成功时输出该命令的结果字段；`EasyXError` 类失败（校验、状态、本地配置、外部命令、云端与验收错误，以及缺少 root 权限的退出码 `3`）向 stdout 输出 `{"error": <原因>}`、stderr 不再写文本、退出码语义不变。Ctrl-C 中断（`130`）与未预期内部错误（`1`）仍只向 stderr 写文本（内部错误只报类型名，不带细节）；argparse 用法错误退出 `2` 且只写 stderr 文本——注意用户输入校验错误同样退出 `2`，但走上面的结构化输出。`cleanup-partial --json` 无论成败都输出同一形状（`reverted_steps`、`non_critical_errors`、`retained_cloud_inventory`），未清理的步骤写在 `non_critical_errors` 里并以退出码 `8` 结束，全部干净时退出码为 `0`：

| 命令 | 功能说明 |
| :--- | :--- |
| `sudo easy_x init` | **主机初始化 / SSH 端口迁移（交互）**：基础 apt 包、Swap、IPv6/TCP 加速、SSH 端口、Fail2ban、UFW 基线与装前快照；成功后写 `/var/lib/easy_x/host-init.json`。已初始化主机上只处理 SSH 端口迁移（`status=ssh_port_changed`），保持现状则幂等 no-op（`status=already_initialized`，退出码 `0`） |
| `sudo easy_x status` | 查看核心与 Caddy 服务状态、本月 CDN 流量、Skyline 状态（`skyline_status`）与脱敏后的 `state.json` |
| `sudo easy_x show`（别名 `subscription`） | 查看订阅链接与节点 URI |
| `sudo easy_x apply` | **纯本机重建**：刷新核心配置、重载服务并发布订阅产物（不请求云端 API） |
| `sudo easy_x apply-cloud` | **同步云端资源**：收敛 DNS 记录、CloudFront 分发与 Cloudflare Transform Rule；模式 4 另收敛 Gcore Origin Group / CDN Resource / 边缘证书 |
| `sudo easy_x edit-sub [--config-file <path>]` | 校验并发布用户 Token、外部聚合节点与 `cdnEdgeAddress`；省略 `--config-file` 时在交互终端里先问「订阅名称」，再粘贴 JSON（直接回车保留当前值，粘贴完成后单独空行结束）（安装期多用户 Token 在安装问答里粘贴录入，见 §5） |
| `sudo easy_x renew-cert` | 通过 Certbot DNS-01 续期证书并重载 Caddy |
| `sudo easy_x hellogfw` | 分析直连 TCP 443 主动探测日志；`--log-file <path>` 与 `-h` 免 root |
| `sudo easy_x cdn-traffic-sync` | （仅模式 2）采样 mangle 流量计数器并落实熔断状态 |
| `sudo easy_x gcore-refresh-ips` | （仅模式 4）用 Globalping 探测中国大陆三网并刷新 Gcore 优选边缘 IP，成功后重发订阅；输出每个入选节点的 `p50/p90/loss/score` **只读诊断**（不参与筛选），`--json` 同时给出 `pending_carriers` 与 `written_files` |
| `sudo easy_x gcore-refresh-origins` | （仅模式 4）拉取 Gcore 官方回源网段，单次 `nft -f -` 原子替换 `table inet easy_x_gcore` 并落盘快照；失败保留旧 JSON 与旧内核集合、以非 0 退出码让 systemd journal 记下 |
| `sudo easy_x gcore-origin-apply` | （仅模式 4）从 `/etc/easy_x/nftables/gcore-origin.nft` 快照恢复回源白名单（开机单元 `easy_x-gcore-origin-apply.service` 调用，一般不用手跑） |
| `sudo easy_x upgrade [--ref <ref>]` | **更新 easy_x 自身代码**：在安装目录执行 `bootstrap.sh`，原子替换源码与启动器（不请求云端 API、不动 `state.json`）；之后按需执行 `apply` / `apply-cloud` |
| `sudo easy_x update-core` | 重新安装最新版 Xray 与锁定版 Caddy `2.11.9` 并重启 |
| `sudo easy_x tcp-resume` | 重启进入 6.12+ 内核后完成 Skyline Speeder 安装并清理 `easy_x-skyline-setup.service` |
| `sudo easy_x cleanup-partial` | 清理未完成安装留下的本机残留（存在 `state.json` 时拒绝执行）；会列出需另行用 `purge-cloud` 清理的云端残留，回滚失败时给出可执行出口 |
| `sudo easy_x purge-cloud [--zone <fqdn> | --all] [--domain <fqdn>]` | 无本地状态时清理 `easy_x` 归属的 Cloudflare 与 CloudFront/ACM 资源；三者都不给时在交互终端里先选清理范围（`1` 指定 Zone / `2` Token 可见的所有 Zone） |
| `sudo easy_x uninstall` | 清理关联云端资源并安全回滚本机服务、配置与防火墙 |

---

## 3. 系统初始化（`easy_x init`）、TCP 加速与 SSH 端口

主机初始化会在首次 `sudo easy_x install` 时自动完成（也可单独执行 `sudo easy_x init` 预先初始化或修复）：先 `apt-get update` + `apt-get upgrade`（带 `DPkg::Lock::Timeout=300`，后台升级占用 dpkg 锁时最多等 5 分钟；同时用 `--force-confdef/--force-confold` 保留本地 conffile 并跳过 needrestart，避免非交互会话卡在 dpkg 问答上）再装基础包（`ca-certificates curl openssl ufw iptables iproute2 fail2ban vim sudo systemd-timesyncd`），随后对齐时区与时间同步、UFW 装前快照、IPv6 与 TCP 调优、Swap、SSH 端口、Fail2ban，最后显式设置 UFW 默认策略并启用，复核通过后保存 `/var/lib/easy_x/host-init.json`；由 `install` 触发时 SSH 端口保持现状，端口迁移只在单独运行 `easy_x init` 时进行（见下一节）；若主机已存在初始化标记，再次执行 `install` 会校验该标记与运行态不变量（漂移或参数冲突时拒绝）。`install` 在进入交互提问之前先做一次只读前置校验（标记、半成品残留、SSH 端口 drop-in），主机不满足条件时立即退出，不会让人填完凭据才被拒；加速模式的提问紧跟在这次预检之后，在部署字段与凭据之前完成。`uninstall` 与 `cleanup-partial` 只回滚节点侧，初始化产物（Swap、`/etc/sysctl.d/99-easy_x.conf`、Skyline/Zabbly/qdisc、SSH drop-in、Fail2ban jail、UFW 基线与装前快照、全部 apt 包、初始化标记）一律保留，因此卸载后可直接重跑 `install`。

- **apt 失败的处理**：`apt-get update` / `upgrade` / `install` 任一失败且输出提到 dpkg 时，会先跑一次 `dpkg --configure -a` 再重试同一命令；`grub-pc` 还需额外一步——它在非交互会话里拿不到「装到哪个盘」的答案就 `exit 1`（镜像模板常见），此时会就地提问：`1` 跳过写引导器（默认，只写 `grub-pc/install_devices_empty=true`，不碰磁盘）、`2` 输入整盘设备（如 `/dev/vda`，会真正执行 `grub-install`，列表取自 `lsblk -dpno NAME,SIZE`）。选完写 debconf 后重试，并把结果作为一条警告带进输出。重试仍失败才中止，并在错误里带上 dpkg 报出的包名与输出末尾几行，便于按包名手工修复（`sudo apt-get -f install`）后重跑。

- **半途初始化边界**：不支持借 `init` 在 `skyline`/`bbr`/`default` 之间切换。半途失败（例如 apt 或 sysctl 中途出错）会留下 UFW 装前快照但没有初始化标记；此时 `install` 的预检会拒绝继续，并列出检测到的残留文件（`ufw-preinstall.snapshot.json` / `install-progress.json` / 损坏的 `host-init.json`），提示先执行 `sudo easy_x init --force` 以当前状态重建基线，再重跑 `install`；`init` 自己会在问答里让你明确选择加速模式，不会静默回落 `skyline`。

- **TCP 加速（默认 Skyline Speeder）**：首次 `install`（以及首次 `init`）会在收集部署信息之前先询问加速模式，三选一——`1` `skyline`（回车默认）、`2` `bbr`、`3` `default`（不加速，只禁用 IPv6）；没有跳过提问的参数。`skyline` 安装 Skyline Speeder 的上游最新发布版面（与 Xray Core 同策略：解析 `releases/latest` 的版本标签，只装该标签的资产）并将拥塞控制切到 `skyline_cc`，同时把默认出口网卡的根队列替换为 `fq`（可逆队列才会替换，改动前快照保存在 `/var/lib/easy_x/qdisc-backups/`）。安装前按该 release 发布的 `.sha256` 校验下载包，安装后复核 `skyline-speederd` 版本与刚安装的标签一致；不一致（例如旧版本遗留的二进制）会中止并报出期望与实际版本。
  - **内核低于 6.12**：先按 `/etc/os-release` 的发行版代号配置 Zabbly 6.12+ LTS 内核源（启用 UEFI Secure Boot 的主机会拒绝安装未签名内核），然后写入 `/var/lib/easy_x/kernel-reboot-required` 与 `easy_x-skyline-setup.service`。重启后执行 `sudo easy_x tcp-resume`（该单元也会在开机时自动执行）完成 Skyline 安装；若重启后内核仍低于 6.12，`tcp-resume` 直接报错而不会再次触发内核升级。
  - **可选模式（仅在首次 `install` 或 `init` 时给出）**：`bbr` 保持 BBR + `fq`；`default` 只做 IPv6 禁用。模式写入标记后不再支持切换。
  - **单一 sysctl 文件**：无论哪种模式，TCP 与 IPv6 设置都只写入 `/etc/sysctl.d/99-easy_x.conf`，避免多个 `99-*` 文件互相覆盖（`99-easy_x-tcp.conf` 会先于 `99-easy_x.conf` 被 `sysctl --system` 读取），Skyline 的调优步骤写的是同一份参数集。
  - **参数集**：与 IPv6 关闭、`fq` 一起写入同一份 sysctl 文件的还有：`rmem_max/wmem_max=16MiB`、`tcp_rmem=4096 131072 16777216`、`tcp_wmem=4096 65536 16777216`、`tcp_moderate_rcvbuf=1`、`tcp_mtu_probing=1`、`tcp_slow_start_after_idle=0`、keepalive 三项、`tcp_notsent_lowat=131072`、`tcp_retries2=8`、`tcp_tw_reuse=1`、`tcp_fin_timeout=15`、`somaxconn=65535`、`netdev_max_backlog=16384`；`bbr` 模式额外写 `tcp_congestion_control = bbr`，`skyline` 由加速组件接管拥塞控制。初始化与 `status`/`apply` 都会**逐项核对文件与运行值**；核对不通过即拒绝继续，并提示用 `sudo easy_x init --force` 按当前版本常量重写整份文件（补齐缺失键），因此手工调过的值也会被它改回常量。
  - **取值取舍（1–2 GB 内存 / 200 M–1 G 带宽混合机型）**：单连接缓冲上限 16 MiB 是按 1 GB 内存机型定的——Linux 会按内存自动算出全机 `tcp_mem` 阈值，单连接上限设到 32 MiB 时几条高 RTT 大流并发就容易顶到该阈值，内核会收紧所有连接的窗口甚至触发换页；16 MiB 在 200 ms RTT 下单流上限约 670 Mbps（150 ms 约 895 Mbps），日常多流与 4K 播放够用，并发多连接仍可跑满 1 Gbps。`tcp_notsent_lowat` 取 128 KiB：1 Gbps 下约 1 ms 缓冲、200 Mbps 下约 5 ms，既不会因 32 KiB 在满速下瞬间发空而让加速组件误判为应用限速，也不会在小带宽机型上造成明显本地排队。`netdev_max_backlog` 取 16384（约 1 Gbps 满速 24 ms 突发量），避免 1 GB 内存机型在突发时积压过多软中断包。若特别在意 2 GB / 1 Gbps 机型上单线程高延迟拉满带宽，可把 `rmem_max/wmem_max` 与 `tcp_rmem/tcp_wmem` 上限调回 32 MiB；改完执行 `sudo sysctl --system` 并重跑 `sudo easy_x status` 复核。
- **时区与时间同步**：初始化会 `timedatectl set-timezone Asia/Shanghai`、`timedatectl set-ntp true` 并 `systemctl enable --now systemd-timesyncd`。Reality 有 2 分钟抗重放窗口，服务端时钟漂移会直接让直连握手静默回落到伪装站，所以这是基线的一部分（`set-ntp` 失败不中止，时区与单元启用失败会报错）。
- **低配服务器**：内存小于标准阈值时自动按需在 `/etc/fstab` 配置 Swap，降低升级或证书操作时的内存压力。
- **SSH 端口迁移（运维命令 `easy_x init`）**：`install` 不碰 SSH 端口，首次初始化沿用当前端口；需要迁端口时运行 `sudo easy_x init`，它会问三选一——`1` 迁到 `22222`（回车默认，减少 22 端口的扫描噪音）、`2` 保持现状（按 `sshd -T` 检测到的当前端口原样保留，不写 drop-in）、`3` 手工输入。手工输入要求 `1024-65535`，并拒绝 `1-1023` 特权端口、easy_x 自己要绑的端口（`443`/`9443`/`10086`）、常见服务端口（`3306`/`6379`/`5432`/`8080`/`8443`/`9200`/`27017` 等）以及本机已被其它服务监听的端口（sshd 自己已在听的端口除外，选它监听上等价于保持现状，但仍会写 drop-in 并把端口固定进标记；`run_init` 与 `change_ssh_port` 也会在放行前再挡一次已被占用的端口）。迁移完成后会**轮询确认新端口真的在监听**（15 × 0.2s）：`sshd` reload 后如果没绑上，会自动回滚 drop-in、再 reload 恢复旧端口并报错，不会留下"配置写了但没人监听"的状态。端口一确认生效就先写进 `host-init.json` 再做一次完整复核，所以即使后续某项不变量（例如 UFW 被关掉）报错，标记与 `/etc/ssh/sshd_config.d/99-easy_x-port.conf` 仍然一致，下一次 `install`/`apply` 不会被端口不一致挡住；中断留下的"drop-in 已换、标记没换"也可以用 `sudo easy_x init` 选"保持现状"按实际监听端口修好。已初始化主机上 `init` 平时只做端口迁移，加 `--force` 则按当前版本常量重放整条基线（apt/时区/sysctl 文件/UFW 默认策略/Fail2ban jail），加速模式沿用标记、端口“保持现状”时按标记端口重放；基线校验不通过时 `install`/`apply` 会拒绝并提示用它修复，但它也会把手改过的 sysctl 值改回常量。`install` 与 `init` 都没有非交互模式：没有终端就直接拒绝运行。迁移成功后按提示**保持当前会话、另开一个终端** `ssh -p <新端口> <用户>@<IP>` 验证，确认可达再关旧会话——改端口不需要再执行 `apply`（UFW 与 Fail2ban 已同步）。
- **中断残留的处理**：`install` 发现 `/var/lib/easy_x/install-progress.json` 时，在收集任何部署信息之前先问三选一——`1` 继续上次安装（回车默认，保留已完成的步骤、证书与云端资源，域名必须与上次一致，中途改选「部署订阅」也按不一致处理，只能重装）、`2` 清理本机残留后重新安装（只回滚本机步骤，云端资源保留）、`3` 取消（不改动机器）。选 `2` 但回滚本身失败时会中止，并列出失败步骤：此时受管状态（`install-progress.json` / `install-identity.json`）已被移除，`cleanup-partial` 不再适用，按列出的步骤手工处理后重跑 `sudo easy_x install`（按全新安装收敛）。非交互入口仍只有 `cleanup-partial --yes`。
- **是否部署订阅（安装问答）**：模式选择后立即问二选一——`1` 部署（回车默认，后续照旧问订阅域名/订阅名称/访问密码并发布订阅产物）、`2` 不部署。选 `2` 后不再问订阅名称与访问密码（模式 1 连订阅域名也不问，模式 2 的订阅域名仍要填，因为它兼作 CloudFront 节点域名），Caddyfile 不再渲染 `/subscribe` / `/sub`；模式 1 因此只剩一个站点、一张证书、一条 `A` 记录，安装结束只输出节点 URI；结果写入 `state.json` 的 `deploy_subscription`，后续 `apply` / `renew-cert` / `apply-cloud` / `show` 都按它执行，`edit-sub` 会拒绝。已部署后想换成不部署（或反向）只能重装。
- **CDN 优选前缀（安装问答）**：订阅字段收集阶段会给出一个现生成的 10 位前缀（首位小写字母，其后小写字母或数字）——回车采用，也可自己输入（非法则重问）；它按拓扑拼上固定后缀（模式 2 `cloudfront.182682.xyz`、模式 3 `cloudflare.182682.xyz`）写入订阅配置的 `cdnEdgeAddress`（只更换客户端连接地址，SNI 与 `Host` 仍是节点域名）；模式 1 不问也不下发 `cdnEdgeAddress`。想换成别的优选域名用 `sudo easy_x edit-sub` 改 `cdnEdgeAddress`。
- **定时重启策略**：`install` 在凭据收齐后问三选一——`1` 每天凌晨 4 点重启（回车默认）、`2` 自定义 `0-23` 点、`3` 不配置；`--reboot-hour <0-23>` 可跳过这条提问直接指定。定时器只在 `install` 里创建，`init` / `apply` 不重复提问也不会改动已安装的定时器。
- **Zone 级预检（模式 3）**：收敛 DNS 之前只读校验 Cloudflare Zone 的 SSL/TLS 为 `Full (strict)`；不为 `strict` 时先在交互终端里提示一次，改完面板按回车重试，仍不合规就以退出码 `4` 中止（工具只读，不会改动 Zone 级设置）。`apply-cloud` 同样会做这一步。
- **收尾（重启 + 可选收旧端口）**：`install` 成功结束**一定会**提示「安装完成后需要重启一次，加速与内核改动才会生效」，与是否待激活内核无关；`init` 只在有旧端口待收时才提示。存在旧端口时菜单为三选一：`1` 收掉旧端口并立即重启、`2` 只收掉旧端口、`3` 稍后自己重启（默认），选 `1` 或 `2` 在菜单里回车确认后直接执行；没有旧端口时只有「立即重启 / 稍后自己重启」（选 `1` 直接重启）。收旧端口的做法是**用 `ufw deny <旧端口>/tcp` 把该端口上的放行规则就地改成拒绝**（UFW 对「只差动作」的规则是替换原规则而不是新增，没有可替换规则时追加一条带 `easy_x-managed` 注释的 deny），回滚用 `sudo ufw allow <旧端口>/tcp comment easy_x-managed` 换回放行；不动发行版 `sshd_config`，也不依赖旧端口的放行规则是不是 easy_x 自己建的。执行前会校验：新端口在监听、新端口有 UFW 放行（否则拒绝收旧端口）；执行后复查旧端口已无放行规则且带受管 deny、新端口没被封，异常即中止且不重启。选 `1` 时最后会打印新端口的登录命令与逃生命令（`sudo ufw allow <旧端口>/tcp comment easy_x-managed`），然后才 `systemctl reboot`。这条 deny 属于初始化产物，`uninstall` 不会删除。
- **端口迁移顺序**：先在 UFW 放行新端口，再写 `/etc/ssh/sshd_config.d/99-easy_x-port.conf`（内容一行 `Port N`）、`sshd -t` 校验、`sshd -T` 确认端口生效，然后 `systemctl reload ssh`；失败会回滚 drop-in 并保留旧端口。切换后再按 `sshd -T` 的全部端口各放行一条 UFW 规则，写 Fail2ban jail，最后才 `ufw --force enable`。这个顺序保证切换过程中新旧端口不会同时不可达。
- **SSH 防护**：初始化会显式执行 `ufw default deny incoming` / `allow outgoing` / `deny routed` 并 `systemctl enable ufw`（开机自启，不必等安装结束——`enable` 只建自启链接、不启动防火墙），然后才 `ufw --force enable`，只放行 `443` 与 sshd 当前监听的全部端口。Fail2ban 的 `[sshd]` jail（`/etc/fail2ban/jail.d/99-easy_x-sshd.conf`）的配置是：`banaction = ufw`、`port` 取 sshd 端口、**`backend = systemd`**（没有 rsyslog 的镜像没有 `/var/log/auth.log`，不指定就会静默失效）、`usedns = no`、`bantime = 3h`、`findtime = 3m`、`maxretry = 6`、`bantime.increment = true`（最长封到 1 周）。封禁条目落在 UFW 里，卸载不会删除；需要加白名单请自行在该 drop-in 补 `ignoreip`。443 侧没有 fail2ban，只记探测日志（`sudo easy_x hellogfw`）。
  - **套接字激活镜像**：若 `ssh.socket` 处于 active 或 enabled（部分 Ubuntu 24.04+ 镜像默认），端口由 socket 单元决定，`init` 会在**任何变更之前**直接拒绝迁移并给出恢复步骤：`systemctl disable --now ssh.socket && systemctl enable --now ssh.service`，之后再运行 `sudo easy_x init`。
  - **自带 `Port 22` 的镜像**：`sshd -T` 同时返回 `22` 与新端口时不再整体拒绝，新旧端口会并存监听，且 easy_x 会为所有当前监听端口放行 UFW 规则（如需封闭旧端口请在确认新端口可用后手工删除对应 UFW 规则）；目标端口已在监听时不做 socket 检查。

> [!CAUTION]
> **SSH 端口安全提示**：
> - 改端口后必须在云厂商安全组（以及面板自带的防火墙）同步放行新 TCP 端口，否则迁移并重启后会连不上；登录用 `ssh -p <新端口> <用户>@<服务器 IP>`。
> - 镜像自带 `Port 22` 时新旧端口并存；只有隐式默认 22 的镜像会在迁移后立即关闭旧端口。
> - 端口变更只走 `sudo easy_x init` 的交互提问；`--force` 重放会重建基线，不要用它改端口。
> - 客户端开着代理去连自己的服务器时，失败尝试同样计入 Fail2ban；若被封的是代理出口 IP，会出现“关代理能连、开代理连不上”，用 `fail2ban-client status sshd` 核对。
> - 若当前会话来自回环/内网地址（`echo "$SSH_CONNECTION"` 的源 IP 是 `127.0.0.1` 或 `10./172.16-31./192.168.` 段），说明你在经本机代理或跳板回连：`init`、`install`、`apply` 会重启代理核心，可能直接掐断这根线。`init`/`install`/`apply` 会先打印这条警告，请先进 `tmux`/`screen` 或临时改直连再操作。

---

## 4. 节点、服务与证书管理

### 4.1 服务单元与日志
| 服务单元 | 职能说明 |
| :--- | :--- |
| `easy_x-xray.service` | Xray Core 代理核心，配置位于 `/etc/easy_x/xray/config.json` |
| `easy_x-caddy.service` | Caddy 订阅与回源/伪装站服务，配置位于 `/etc/easy_x/caddy/Caddyfile` |
| `easy_x-cdn-traffic-guard.timer` | （仅模式 2）开机 15 秒后首次触发，之后每 15 秒触发 `easy_x-cdn-traffic-guard.service` 执行 `cdn-traffic-sync` |
| `easy_x-reboot.timer` | （可选）每日定时重启任务：`install` 收尾问答默认每天凌晨 4 点，也可 `--reboot-hour <0-23>` 指定或选「不配置」 |
| `easy_x-gcore-origin-apply.service` | （仅模式 4）开机 oneshot，在 `After=ufw.service` 之后执行 `easy_x gcore-origin-apply`，把 `/etc/easy_x/nftables/gcore-origin.nft` 快照重新加载进内核 `table inet easy_x_gcore` |
| `easy_x-gcore-ip-refresh.timer` | （仅模式 4）每 2 小时（`RandomizedDelaySec=10m`）触发 `easy_x-gcore-ip-refresh.service` 执行 `gcore-refresh-ips` |
| `easy_x-gcore-origin-refresh.timer` | （仅模式 4）每 24 小时（`RandomizedDelaySec=30m`）触发 `easy_x-gcore-origin-refresh.service` 执行 `gcore-refresh-origins` |

- **查看日志**：`sudo journalctl -u easy_x-xray -u easy_x-caddy -u easy_x-cdn-traffic-guard -f`；模式 4 另看 `sudo journalctl -u easy_x-gcore-ip-refresh -u easy_x-gcore-origin-refresh -u easy_x-gcore-origin-apply -f`。
- **重启服务**：建议通过 `sudo easy_x apply` 刷新并重载服务，确保渲染、校验与订阅发布在锁保护下原子完成。
- **模式 4 的 nftables 表**：`sudo nft list table inet easy_x_gcore` 应能看到 `gcore_origin_v4` interval set 与一条带 `counter accept` 的规则（`policy accept`，只计数不丢包，所以不会切断同端口的 Reality 直连）；集合内容以 `/var/lib/easy_x/gcore-origin-ipv4.json` 与 `/etc/easy_x/nftables/gcore-origin.nft` 为准，手工改内核会被下一次 24h 刷新覆盖。

### 4.2 节点域名与凭据变更
- **模式 1 的独立域名**：`reality` 使用直连域名（伪装站 + Reality SNI）与订阅域名（订阅站）两个独立子域名和两张独立证书，`state.json` 没有 `cf_node_domain` / `cf_node_prefix` 字段，也不写 Transform Rule；选「不部署订阅」时只剩直连域名一个子域名与一张证书，`state.json` 的 `subscription_domain` 为空。
- **模式 2 的域名复用**：`reality-cloudfront` 安装时只需填写直连域名与订阅域名两个子域名：`cf_origin_domain` 默认复用 `direct_domain`（同一条灰云 `A` 记录与同一张 Let's Encrypt 证书），`cf_node_domain` 默认写入 `subscription_domain` 占位 `state.json`（不创建 DNS 记录、不参与渲染、卸载时也不按它清理）。
- **模式 4 的域名复用**：`reality-gcore` 与模式 2 同构——`direct_domain` 是 Reality SNI 兼回源域名（`cf_origin_domain` 默认等于它），`subscription_domain == cf_node_domain` 是唯一对外入口（灰云 CNAME 指向 `state.gcore_cdn_cname`，即 Gcore 账号分配的 `*.gcdn.co`）；`state.json` 因此同时有 `gcore_origin_group_id` / `gcore_cdn_resource_id` / `gcore_cdn_cname` / `gcore_edge_cert_id` 四个字段，`gcore_edge_cert_id` 在 `apply-cloud` 补救重签后会随之更新。
- **域名与节点名变更**：节点域名与节点名均绑定于 `state.json` 与 `install-identity.json`，如需改名请先 `sudo easy_x uninstall` 后重新安装；若仅调整 CDN 优选连接地址，直接通过 `sudo easy_x edit-sub --config-file <path>` 修改 `cdnEdgeAddress` 即可。
- **凭据轮换**：VLESS UUID、VLESS 路径与 Reality 密钥对在安装时生成落盘；用户 Token 可通过 `edit-sub` 随时增删，被删 Token 即刻失效。

### 4.3 证书轮换与自动续期（`renew-cert`）
安装时会自动启用 `easy_x-certbot-renew.timer`（每周触发一次 `easy_x renew-cert`），亦可随时手动执行：
```bash
sudo easy_x renew-cert
```
- **模式 1（双 Certbot DNS-01 隔离）**：分别续期 `easy_x`（仅覆盖直连域名）与 `easy_x-cdn`（仅覆盖订阅域名），彻底隔离伪装站与订阅面的证书 SAN；不部署订阅时只有 `easy_x` 一张 lineage。
- **模式 2（单 Certbot DNS-01）**：续期 `easy_x` lineage（`/etc/letsencrypt/live/easy_x/`，同时覆盖直连域名与回源域名）并重载 Caddy；ACM viewer 证书由 AWS 自动续期，不归 `renew-cert` 管理。
- **模式 3（双 Certbot DNS-01 隔离）**：分别续期 `easy_x`（仅覆盖直连域名）与 `easy_x-cdn`（仅覆盖橙云节点域名），彻底隔离证书 SAN，避免直连与 CDN 域名混在同一张证书中。
- **模式 4（单 Certbot DNS-01 + Gcore 边缘证书）**：续期 `easy_x` lineage（同时覆盖直连域名与回源域名）并重载 Caddy；**Gcore 边缘的 Let's Encrypt 证书不归 `renew-cert` 管理**，由 Gcore 通过 `_acme-challenge.<订阅域名>` 的 NS 委派自动签发与续签，失败时的补救与等待走 `sudo easy_x apply-cloud`。

---

## 5. 订阅与多用户管理

- **不部署订阅的节点**：安装时选了「不部署订阅」后，本机不写订阅产物、Caddyfile 里没有 `/subscribe` 与 `/sub`（这些路径与其他未知路径一样返回 `404`），`install` / `show` 只输出节点 URI，`subscription_urls` 为空；`edit-sub` 直接报错拒绝。`apply` 仍会按 `state.json` 重建 Xray 与 Caddyfile（只是不写订阅产物），`renew-cert` 与 `apply-cloud` 跳过订阅域名相关的证书与 DNS。

- **安装结束即披露**：`install` 在凭据收齐后按步骤逐行打印进度，装完直接输出与 `show` 相同的订阅链接与节点 URI（`--json` 下为 `subscription_urls` / `node_uris`，`next` 给出复查提示），无需再手动执行 `show`；需要重新获取时随时 `sudo easy_x show`。表示服务的几段（服务器初始化 / 系统依赖安装）逐条打 `开始：…` 与 `已完成：…`（初始化里能细到 `apt-get update` / `apt-get upgrade` / 安装基础软件包 / 停止已存在的 Skyline 服务 / 下载校验 release / 执行 `install.sh`），其余步骤只打收尾的 `已完成：…`；进度一律写 stderr，所以长时间没新行时，最后一行就是当前正在执行的步骤。

准备包含 `allowedTokens`、`nodes` 与可选 `cdnEdgeAddress` 的 JSON 文件后执行：
```bash
sudo easy_x edit-sub --config-file /path/to/sub-config.json
```
- **交互修改**：省略 `--config-file` 时 `edit-sub` 会先问「订阅名称」（默认沿用当前值），再显示当前订阅配置并等待粘贴新的 JSON——直接回车保留原配置，粘贴完成后单独空行结束；解析失败或不是 JSON 对象会要求重新粘贴。显示的当前配置里用户 Token 已打码（不会进终端回滚缓冲）。没有终端时必须给 `--config-file`。
- **安装期多用户入口**：`easy_x install` 的「订阅访问密码」可输入单个 8-128 位 Token（回车自动生成），也可粘贴多用户 JSON `{"user1": "token1", "user2": "token2"}`——单行或多行均可，粘贴完整后自动识别（多行未闭合时空行结束并报错重来）。这是唯一的安装期 Token 入口；安装后增删改用户 Token 一律走 `edit-sub`。
- **订阅访问密码的输入方式**：安装时明文回显，会留在终端回滚缓冲中；安装期没有环境变量或参数入口，介意的话装完后用 `easy_x edit-sub` 轮换 Token。
- **交互提示的行编辑与转义序列**：提示行支持行编辑（方向键、Ctrl-U 等由 readline 处理），光标键与括号粘贴标记不会被当成答案内容（终端回传的 CSI/SS3 与残留控制字符在读取时就剔除）；每次新提问前还会清掉 tty 里残留的输入（粘贴多带的换行符），避免后面带默认值的提问被连环跳过（多行粘贴的续行除外）；stdout 被重定向（如 `sudo easy_x install | tee install.log`）时退回普通整行读取，行编辑不可用但读取结果一致。
- **配置结构**：`allowedTokens` 为用户名到 Token 的映射，`nodes` 为外部聚合节点数组（仅支持 `vless`：`reality`/`tcp` 与 `tls`/`xhttp`；模板示例见 `src/easy_x/templates/aggregation.example.json`），CLI 会先加载 `state.json` 中的本地节点名并通过 `validate_subscription_config` 校验（阻止重名冲突；IPv4 字面量的 host 还会拦私网与保留网段，域名形式不做解析校验）。发布成功后才持久化到 `state.json`。
- **熔断态与检查点**（仅模式 2）：`edit-sub` 会先读取 `/var/lib/easy_x/cdn-traffic.json`。检查点已完整落实（`enforced=true`）时，发布沿用其 `blocked` 目标——熔断期间编辑订阅**不会解除 CDN 阻断**，Caddy 仍返回 `503`，且不会额外重载 Xray；检查点未落实（`enforced=false`）时，会先完成订阅头、Xray、Caddy/订阅的双侧收敛并置 `enforced=true`，再保存新 `state.json`。任意一步失败都不会写入新 `state.json`，修复后重试同一份配置即可。模式 1 与模式 3 不读取也不服从该文件。若 `/var/lib/easy_x/cdn-traffic.json` 损坏导致读取失败，`edit-sub` 会拒绝执行，可按 §6.2 排查。
- **CDN 优选地址配置**（仅模式 2/3）：安装时按上面的前缀问答自动写入 `cdnEdgeAddress`；也可在订阅 JSON 顶层添加 `"cdnEdgeAddress": "优选域名"`（如 `sudo easy_x edit-sub` 交互粘贴或 `--config-file`），发布后订阅产物即刻生效；移除该字段则恢复默认节点域名。
- **模式 4 的优选节点**：不靠 `cdnEdgeAddress`，而是让 `gcore-refresh-ips` 直接生成最多 6 个以 IP 为 `server`、以 `cf_node_domain` 为 SNI/Host 的节点（命名 `<前缀>-CT/CU/CM-1/2`），并汇总进 Mihomo 的 `CDN-AUTO`（`url-test`）组；无缓存时退化为单个 `cf_node_domain` 节点（`CDN-AUTO` 仍非空），缓存过期只告警不退化。
- **可选节点与字段缺省**：节点加 `"optional": true` 时只出现在 `&node=all` 的 `*-all` 产物中，默认产物不含该节点；未写时缺省为 `port=443`、`udp=true`、`fp=chrome`。
- **路径与鉴权**：Caddy 仅精确匹配 `/subscribe` 与 `/sub`，其余路径一律 `404`；非法 Token 返回 `403`。

---

## 6. CDN 流量保护（985 GiB 熔断，仅模式 2）

### 6.1 工作机制
1. **精准计量**：在 iptables `mangle` 表中基于回环 `127.0.0.1:10086` 计数，仅将下行出站流量计入 `used_bytes`；直连入口与订阅流量不经过该端口，不计入 CDN 配额。
2. **定时监控**：`easy_x-cdn-traffic-guard.timer` 开机 15 秒后首次执行、此后每 15 秒执行一次 `easy_x cdn-traffic-sync`，原子写入 `/var/lib/easy_x/cdn-traffic.json`（按 UTC 自然月 `YYYY-MM` 累计），并更新 `/etc/easy_x/caddy/subscription-userinfo` 供订阅响应头 `Subscription-Userinfo` 下发。该头格式：`upload=0; download=<本月已用>; total=985GiB; expire=<下月 1 日 00:00 UTC 的时间戳>`——到期日不需要任何问答或配置，直接由计费周期推出，客户端因此会显示“到期日 = 下月 1 日”；`download` 按 `10^9 → 2^30` 等比映射，客户端用二进制 GiB 显示时进度比例与 `status` 的十进制字节一致。模式 1 与模式 3 不下发这个头。
3. **双层阻断**：当月用量达到阈值（默认 `985 GiB`）时，自动进入 `blocked=true`：
   - 重新渲染并重载代理配置（省略 CDN 入站，终止存量长连接）；
   - 发布阻断态订阅产物，拦截 CDN 路径并返回 `503`（直连 Reality 与伪装站不受影响）。
4. **月度重置**：次月首日 UTC 零点进入新计费周期，`used_bytes` 归零并自动解除阻断。

### 6.2 状态排查
运行 `sudo easy_x status` 查看 `traffic_usage` 字段（`status --json` 中的 `traffic_usage.enforced` 与同步结果使用同一语义：**当前 `blocked` 目标是否已完整落实**）：
- 若 `blocked: true, enforced: true`：说明当月配额耗尽（或计数器读失败触发了保护性熔断），CDN 已熔断至次月（可继续使用直连节点）；若确认为瞬时读失败误触发且当月用量未达上限，可执行 `sudo easy_x apply --unblock` 解除本机阻断（已达配额上限时拒绝解除）。
- 若 `enforced: false`：说明该目标尚未完整落实（`blocked` 与 `enforced` 组合指示方向：`true,false` 待完成阻断，`false,false` 待完成解封）。修复服务后执行 `sudo easy_x cdn-traffic-sync`、无参 `sudo easy_x apply` 或 `sudo easy_x edit-sub` 中任意一条即可幂等重放并落为 `enforced=true`。
- **暂停 timer 跨月的现场**：若在暂停 `easy_x-cdn-traffic-guard.timer` 期间跨入新月份而未跑同步，`cdn-traffic.json` 仍是上月检查点，`edit-sub`、无参 `apply` 会按该既有检查点的 `blocked` 目标继承（`blocked=true` 时继续返回 `503`；`blocked=false`、包括未完成的解封时重放解封），直到 `cdn-traffic-sync` 跨月重建新周期，或显式执行 `sudo easy_x apply --unblock`（按解封目标重放）解除。
- 若报 `cdn-traffic.json 无法读取或不是合法 JSON` 或 `mangle` 规则异常：需先暂停 `easy_x-cdn-traffic-guard.timer` 排查，确认计数器与 `/var/lib/easy_x/cdn-traffic.json` 一致后再恢复。检查点损坏时 `cdn-traffic-sync` 会把原文件移到 `/var/lib/easy_x/cdn-traffic.json.invalid`、按阻断处理并报错；`apply`（无参）同样按阻断重写，`apply --blocked` / `--unblock` 仍然可用，因此不会因为文件损坏而静默放行或无法手动干预。

---

## 7. 卸载与云端清理

### 7.1 本机卸载与云端联动清理
```bash
sudo easy_x uninstall
```
- 先清理关联云端资源（DNS 记录、Transform Rule、CloudFront 分发与 ACM 证书），再按逆序回滚**节点侧**：probe-log（含 `easy_x-probe-log.service`）、mangle 链、维护定时器、Xray/Caddy 单元与二进制、本地证书 lineage、订阅产物与伪装站受管文件，并精确删除 easy_x 的 `443` UFW 规则。
- **模式 4 的云端清理**：按「删 Gcore CDN Resource → 删 Gcore 边缘证书 → 删 Gcore Origin Group → 删 Cloudflare 托管 DNS（含 `cf_origin_domain`、订阅 CNAME 与两条 `_acme-challenge` NS）」顺序执行，全部 404 幂等；**需要 `EASY_X_GCORE_API_TOKEN`**：有终端时会问一次（留空则记入 `cloud_errors`），无终端（cron / CI / `sudo -n`）只读环境变量、绝不弹提示；缺失时输出待删资源 ID 与重跑指令、保留 `state.json`，CLI 以退出码 `6` 结束——绝不静默跳过 Gcore 清理却报成功。
- **AWS 凭据现场提供**：Cloudflare Token 已落盘（`/etc/easy_x/cloudflare.token`），AWS 凭据不落盘，因此模式 2 卸载时先读 `EASY_X_AWS_ACCESS_KEY_ID` / `EASY_X_AWS_SECRET_ACCESS_KEY`，缺失则在确认后交互提示输入（Access Key ID 留空即放弃 CloudFront/ACM 清理）；没有终端时不会提问，这两类资源记为未清理并保留 `state.json`。
- **主机初始化不卸载**：Swap/fstab、`99-easy_x.conf` 与 IPv6/TCP 设置、Skyline/Zabbly 内核与 qdisc、SSH drop-in 与全部 SSH UFW 规则、Fail2ban jail 与服务、UFW enabled 状态与装前快照、全部 apt 包、`/var/lib/easy_x/host-init.json` 都会保留；卸载后可直接 `sudo easy_x install` 重新部署，无需（也不允许）重做初始化。模式 2 的 `/var/lib/easy_x/cdn-traffic.json`（当月计量检查点）同样保留，同月重装会沿用已累计用量而不是从 0 重新计数。
- `/var/www/easy_x/camouflage` 中用户自行放置的非受管文件会被保留。
- **本机回滚不中断**：逆序逐条执行，某一步失败只记一条「回滚失败（步骤名）」并继续后面的步骤；云资源删除具有幂等语义（已不存在的分发/证书/规则视为已删）。
- **云端各步互不牵连**：DNS 记录、Transform Rule、CloudFront 分发、ACM 证书各自尝试、各自记错，前一步失败不会跳过后面几步——分发删除失败也照样尝试删除证书（真正仍被占用时 AWS 会以 `ResourceInUseException` 拒绝，同样记为可重试错误），避免把残留留到下一轮才发现。
- **逐项进度输出**：卸载是“先云后本机”的一条串行链，每一步都会先向 stderr 打一行 `开始：…`、完成后打 `已完成：…`（跳过时打 `已跳过：…`，例如缺 Cloudflare Token / 缺 AWS 凭据），`--json` 的 stdout 依旧只有结果。删除 CloudFront 分发要先把 `Enabled=false` 推上去、等状态变 `Deployed` 再删，AWS 侧通常要 5–15 分钟；这段等待前会先打印提示，不会再“输完密钥就卡住不动”。
- **失败处置**：只要有回滚步骤失败就以退出码 `8` 结束，并按步骤名列出未清理项（`443` 规则、mangle、probe-log、Xray/Caddy 单元、伪装站、证书 lineage、定时器一视同仁，都已尝试过）；重跑 `sudo easy_x uninstall` 对已清理的单元/链/规则是幂等的，不会因重复执行报假错。
- 只有云端清理与本机回滚都无报错时才移除 `state.json` / `cloudflare.token`；任一步失败都会保留状态与错误清单，修复凭据、网络或本机问题后重跑 `sudo easy_x uninstall` 即可（若节点已销毁或确需放弃状态文件使用无状态 `purge-cloud`，须先备份并移除 `/etc/easy_x/state.json`）。
- **模式 4 的本机回滚**：`InstallJournal.rollback_local` 除了常规步骤，还调用 `nft delete table inet easy_x_gcore`（`nft` 二进制不存在时按已清理幂等返回）、删除 `/etc/easy_x/nftables/gcore-origin.nft`、`/var/lib/easy_x/gcore-origin-ipv4.json`、`/var/lib/easy_x/gcore-cdn-ips.json` 与 `/etc/easy_x/globalping.token`，并移除 `easy_x-gcore-origin-apply.service` 与两个 gcore refresh timer。**它绝不调用任何云端删除 API**：已建资源只列在 `retained_cloud_inventory` 里，交 `purge-cloud` 处理（或者在 `uninstall` 带 Token 时按上面的顺序清理）。模式 1/2/3 卸载完全不碰 `nft`。

### 7.2 独立云端清理（`purge-cloud`）
若 VPS 已销毁或状态文件丢失，可使用无状态清理命令清除指定 Zone 或域名下归属 `easy_x` 的云资源（通过 `EASY_X_CF_TOKEN` 与可选 `EASY_X_AWS_*` 传入凭据）：
```bash
# 指定 Zone（可选再收窄到某个域名）
sudo easy_x purge-cloud --zone example.com --domain node.example.com --yes

# Token 可见的所有 Zone（交互选择，或直接 --all）
sudo easy_x purge-cloud --all --yes
```
- **清理范围与确认时机**：没给 `--zone` 也没给 `--all` 时，交互终端里先选 `1` 指定 Zone（随后问 Zone 根域名，输入会先按域名格式校验；未同时给 `--domain` 时再问可选的目标域名，留空即清理整个 Zone）或 `2` Token 可见的所有 Zone；`--all` 与 `--zone`/`--domain` 不能同时给。**确认提示在范围确定之后才出现**，`--all` 的文案会明示“不按域名收敛”。
- **逐项进度输出**：与 `uninstall` 一致，每步先打 `开始：…`、成功后打 `已完成：…`、跳过时打 `已跳过：…`（如缺 AWS 凭据），`--json` 的 stdout 仍只有结果。删除 CloudFront 分发同样要禁用 + 等部署，提示语里写明「AWS 侧通常要 5-15 分钟」。
- **Cloudflare**：删除作用域内注释以 `easy_x` 开头的 DNS 记录（归属判定就是注释前缀 + 作用域名匹配）；同时删除归属 `easy_x`（`ref` 前缀 + 表达式 host 落在作用域）的 Transform Rule。模式 1 与模式 2 的最小令牌没有 Transform Rules 读权限，该步会记为「已跳过」并注明原因，不计为错误也不影响退出码。
- **CloudFront / ACM**：当传入 AWS 凭据时，清理 `Comment` 精确等于 `easy_x-managed`、别名匹配目标作用域（`--all` 时不限域名，因此同一 AWS 账号下、当前 Token 看不见的 Zone 里的 easy_x 分发/证书也会被清）的 CloudFront 分发，以及带 `easy_x-managed=true` 标签（或随刚删除的分发一起释放）且不再被占用的 ACM 证书，包括 `FAILED` / `VALIDATION_TIMED_OUT` 等终态残留；**未传 AWS 凭据时不会清理这两类资源，报告会把它们列为未清理项**。用户自备的同域名证书不带标签，既不会被复用也不会被删除。
- **续装锚点保护**：存在 `install-progress.json` 时拒绝执行（保护仍可续装的安装）；如确认放弃续装，按报错提示先删除 `/var/lib/easy_x/install-progress.json` 再重试。
- **Gcore 资源（模式 4）**：传入 `EASY_X_GCORE_API_TOKEN` 时列举账号下的 CDN Resource，**只清理作用域内（`--domain` 或所选 Zone）的资源**，按「Resource → 未被其他资源占用的 Cert → 未被其他资源占用的 Origin Group」顺序删除；CDN Resource 返回 404（已被控制台提前删掉）只记为已清理，**不会因此跳过证书与源站组**。未传 Token 但作用域内检测到 Gcore 托管痕迹（`_acme-challenge` 指向 `ns1.gcorelabs.net`/`ns2.gcdn.services` 的 NS，或指向 `*.gcdn.co` 的 CNAME）时，会把它当作可操作错误（退出码 `6`）而不是「已跳过」；只有在完全无 Gcore 痕迹的模式 1/2/3 场景才记 `skipped` 并返回 `0`。

---

## 8. 直连主动探测日志分析（全模式）

四种模式在安装时都会写入 iptables `INPUT` 限速 `LOG` 规则（前缀 `GFW_CHK: `，`10/min`、`burst 20`，仅记录非回环接口 TCP `443` IPv4 SYN 包）并配置 journald 保留期 `MaxRetentionSec=30day`。规则只在当前内核生效，因此安装时会同时写入 `easy_x-probe-log.service`（oneshot，`After=ufw.service`，执行 `easy_x probe-log-apply`），**重启后自动重新插入规则**；卸载或回滚时一并移除。

```bash
# 默认时间窗（24 hours ago，需 root 读取 journalctl）
sudo easy_x hellogfw

# 指定时间窗并排除自有客户端出口 IP
sudo easy_x hellogfw --since "3 days ago" --my-ip 203.0.113.10 --top 20

# 免 root 离线分析本地导出的内核日志文件
easy_x hellogfw --log-file /path/to/kernel.log --my-ip 203.0.113.10 --json

# 免 root 查看用法
easy_x hellogfw --help
```

> [!WARNING]
> **全局 journald 保留上限**：启用该功能时写入 `/etc/systemd/journald.conf.d/99-easy_x-probe-retention.conf`（`MaxRetentionSec=30day`）。这是 `systemd-journald` 的**全局**上限，影响主机全部 journald 日志；卸载时会自动删除该 drop-in 并重启 `systemd-journald`。

---

## 9. 常见问题排查速查表

| 故障现象 | 排查方向与解决办法 |
| :--- | :--- |
| **SSH 断开后无法重连** | 先确认端口：迁移过端口后用 `ssh -p 22222 <用户>@<IP>`（`sudo easy_x status` 与 `host-init.json` 的 `ssh_port` 可查）；再检查云厂商安全组是否放通该端口、是否因密码多次输错被 Fail2ban 临时封禁（`fail2ban-client status sshd`）。彻底连不上时用云控制台 VNC 登录后执行 `sudo ufw allow <旧端口>/tcp && sudo systemctl restart ssh` 回到旧端口。 |
| **安装完成后功能没生效** | 安装结束的收尾菜单选了「稍后自己重启」：执行 `sudo reboot`（加速与内核改动需要重启一次），重启后 `sudo easy_x status` 复核。 |
| **安装中断留下本机残留** | 若尚未生成 `state.json`，运行 `sudo easy_x cleanup-partial --yes` 回滚本机步骤；输出里的云端残留（DNS/CloudFront/ACM/Transform Rule）需另外 `sudo easy_x purge-cloud` 清理。 |
| **报 `cloudflare record <fqdn> 不属于 easy_x`** | 该名字已有不带 `easy_x-managed` 注释的 DNS 记录（常见于旧工具或手工建的同名记录），默认拒绝覆盖。交互终端下重跑 `sudo easy_x install` / `sudo easy_x apply-cloud`，碰到该记录时会列出当前内容并询问是否接管，选 `y` 则覆盖并把它改成 `easy_x-managed` 归属记录（后续运行不再询问）；选 `n` 则保持原记录不变，请在 Cloudflare 控制台删除它或修改其注释。提示期间安装/收敛持有运行时写锁，并发的其它写命令会等锁直到超时（读命令不受影响）；模式 2 的流量守卫采样可能随之顺延一次。 |
| **`uninstall` / `status` / `apply` 报 `invalid state document`** | `state.json` 被新契约拒绝，报错信息带违约字段名，按四类情形修正后重试：<br>① 外部节点 `path` 以 `/` 结尾或含空白/特殊字符：改为 `/xhttp-<随机串>` 这类无尾斜杠路径；<br>② 外部节点 `pbk` 不是合法 Reality 公钥：换成 43 字符 base64url 公钥；<br>③ `cdn_traffic_protection_gb <= 0`：改为正整数（默认 `985`）；<br>④ 节点名与本地节点冲突：重命名外部节点 `name`。`uninstall` 同样会读取 `state.json`，遇到拒绝时须先按提示修正再执行 `apply` / `uninstall`；若确定放弃本机状态文件，可先备份后删除 `/etc/easy_x/state.json`，再用 `sudo easy_x purge-cloud` 清理云端。 |
| **命令报错 command not found** | 重新执行一次 `bootstrap.sh` 即可重建 `/usr/local/bin/easy_x` 启动脚本。 |
| **`apply` / `install` 报 `systemctl … timed out after 60 seconds`** | 报错里已带完整命令行与单元名（例如 `systemctl reload-or-restart easy_x-xray.service timed out after 60 seconds`；超过 200 字符的命令行会截断并以 `…` 结尾）。每条 `systemctl` 命令都有 60 秒硬超时（Skyline 两个单元的 `disable --now` 给到 300 秒，因为上游 `-enable` 单元停用本身就要 60 秒量级），超时只表示 easy_x 不再等待，unit 的任务可能仍在系统里继续跑完：先 `systemctl status <unit>` 与 `journalctl -u <unit> -n 50` 看卡在哪一步，必要时 `systemctl list-jobs` 确认有没有排队/阻塞的任务；单元能正常 `active` 后重跑 `sudo easy_x apply` / `sudo easy_x install`（幂等）。`apply` 反复超时时按 §1.2 的进度行确认具体是哪一步；`install` 的服务器初始化阶段每步都有 `开始：…` / `已完成：…` 两行，卡在哪一步直接看最后一行。 |
| **CloudFront 返回 502** | 检查云安全组是否放行回源 `443`；运行 `sudo easy_x renew-cert` 检查源站证书是否有效。 |
| **CloudFront 返回 503** | 触发了 985 GiB 流量熔断保护。运行 `sudo easy_x status` 确认配额，可手动切到直连节点。 |
| **模式 4 安装提示「Gcore 边缘配置/证书在 N 次轮询…后仍未完全就绪」** | 这是设计内的慢传播：Gcore 边缘配置与 Let's Encrypt 证书下发通常需 15 分钟左右、无承诺上界，安装器轮询 `180 × 10s`（30 分钟）超时只告警不失败，本地部署与直连 Reality 照常可用、`state.json` 已落盘。等几分钟后执行 `EASY_X_GCORE_API_TOKEN=... sudo easy_x apply-cloud` 复验（会先补救/等待证书再验公网）；长期未就绪就核对 `_acme-challenge.<订阅域名>` 的两条 NS 委派与 Gcore 账号的 Managed DNS 开关。 |
| **模式 4 `apply-cloud` / `uninstall` 报缺少 `EASY_X_GCORE_API_TOKEN`** | 该 Token 故意不落盘：重新用环境变量提供（`EASY_X_GCORE_API_TOKEN=... sudo easy_x …`）或在交互终端里按提示输入。无终端时不会弹提示，命令会带待处理资源 ID 以退出码 `6` 结束并保留 `state.json`。 |
| **模式 4 报「Gcore 边缘证书签发失败（status=FAILED/CANCELLED）」** | 终态失败不会被当成慢传播静默成功：先到 Gcore 控制台确认 Managed DNS 已开启、`_acme-challenge` NS 委派未被删改，然后 `EASY_X_GCORE_API_TOKEN=... sudo easy_x purge-cloud` 清理残留并重跑 `sudo easy_x install`；已经落盘过的部署可先 `apply-cloud` 让其自动 `force-retry` / 重签一次。 |
| **模式 4 的 `gcore-refresh-ips` 报额度不足** | Globalping 认证额度是 500 tests/小时，一轮完整探测（24 候选 × 3 运营商 × 2 探针）要 144 tests。告警里的 `remaining` 给出剩余额度、`pending_carriers` 列出未探完的运营商，缓存 `next_retry_after_utc` 记录可重跑时间；旧缓存继续沿用，等窗口重置、下一次 2h timer 或手动 `sudo easy_x gcore-refresh-ips` 续跑即可。 |
| **模式 4 的 nftables 白名单看起来是空的 / 重启后要等很久** | 执行 `sudo nft list table inet easy_x_gcore` 与 `sudo systemctl status easy_x-gcore-origin-apply.service` 核对；开机由该 oneshot 单元从 `/etc/easy_x/nftables/gcore-origin.nft` 快照恢复，不必等 24h timer。需要立即刷新就 `sudo easy_x gcore-refresh-origins`（失败会保留旧 JSON 与旧集合，不会清空内核表）。 |
| **Reality 直连失败或静默回落伪装站** | 服务端开启了 2 分钟时间窗校验，客户端与服务端时钟偏差超过 2 分钟会回落伪装站。运行 `timedatectl status` 核对 VPS NTP 同步，并开启客户端设备自动校时。 |
| **订阅下载返回 403 / 404** | 403 为 Token 错误；404 为路径错误（仅支持 `/subscribe` 与 `/sub`）。运行 `sudo easy_x show` 核对链接。 |
| **订阅可下载但节点无法连接** | 1. 核对客户端内核版本与协议支持（Mihomo ≥ 1.19.9）；<br>2. 检查云安全组是否放通公网 `443`（全模式只需 `443`）；<br>3. 模式 3 确认 Cloudflare 面板 SSL/TLS 为 `Full (strict)`，并确认 `easy_x-managed` 请求头 Transform Rule 存在（缺少时回源请求会被伪装站接管）；<br>4. 若启用了 `cdnEdgeAddress`，用 `edit-sub` 临时移除以排除优选域名故障。 |
| **`apply-cloud` 报「公网验收失败」** | 云端已经收敛，本机侧还没就绪：已部署订阅时无效 Token 探活没拿到 `403`（未部署订阅时是未知路径没拿到 `404`），原因通常是 TLS/证书或 Caddy 未监听。先 `sudo easy_x apply`，必要时 `sudo easy_x status` 确认服务，再重跑 `sudo easy_x apply-cloud`；模式 2 若探活为 `502`，检查回源 `A` 记录与安全组 `443`。 |
| **`apply-cloud` 报 `did not reach Deployed within 900 seconds`** | CloudFront 分发已提交，但边缘部署没在 15 分钟内完成（通常是 AWS 侧排队）。云端资源已保留：稍后重跑 `sudo easy_x apply-cloud` 即可（幂等，不会重建分发）；持续失败请到 AWS 控制台查看分发的 `Last modified`。 |
| **`apply-cloud` 仍报 `Throttling` / `429`** | 已自动重试 2 次（退避 2s、4s）；仍失败说明同一账号还有其它调用方在抢配额。隔几分钟重跑即可，收敛是幂等的。 |
