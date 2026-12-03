# 系统架构与技术参考

本文档介绍 `easy_x` 的四层单向依赖架构、四种部署拓扑与回源链路、安全边界（UFW / Fail2ban / SSRF / 密钥保护）、订阅渲染、CDN 流量计量保护及核心源码布局。

---

## 1. 架构总览与网络拓扑

`easy_x` 基于单一静态能力矩阵 `TOPOLOGIES`（[topology.py](../src/easy_x/domain/topology.py)）驱动四种部署拓扑，共用同一套安装状态机、订阅事务引擎与回滚框架。

### 四模式关键特性对比

| 特性 | 模式 1 (`reality`) | 模式 2 (`reality-cloudfront`) | 模式 3 (`reality-cloudflare`) | 模式 4 (`reality-gcore`) |
| :--- | :--- | :--- | :--- | :--- |
| **代理核心** | Xray Core（最新官方 Release） | Xray Core（最新官方 Release） | Xray Core（最新官方 Release） | Xray Core（最新官方 Release） |
| **CDN 提供方** | 无 | AWS CloudFront | Cloudflare 橙云 | Gcore CDN |
| **直连 Reality** | TCP `443` | TCP `443` | TCP `443` | TCP `443` |
| **CDN 传输协议** | 无 | VLESS WebSocket | VLESS XHTTP | VLESS WebSocket |
| **本机监听端口** | `443`、`127.0.0.1:9443` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` | `443`、`127.0.0.1:9443`、`127.0.0.1:10086` |
| **源站边缘守卫** | 无（订阅仅 Token 鉴权） | `X-Easy-X-Origin-Key`（CloudFront 源站头） | `X-Easy-X-Origin-Key`（Cloudflare 请求头 Transform Rule） | `X-Easy-X-Origin-Key`（Gcore `staticRequestHeaders`） |
| **回源 IP 管控** | 无 | 无 | 无 | 无（仅 Caddy `X-Easy-X-Origin-Key`） |
| **证书拓扑** | 双 lineage (`split_le`：直连 + 订阅；不部署订阅时只剩直连) | 单 lineage (`single_le`) | 双 lineage (`split_le`：直连 + 橙云节点) | 单 lineage (`single_le`) + Gcore 边缘 Let's Encrypt 证书 |
| **本机流量熔断** | 不适用 | 启用（985 GiB） | 不适用 | 启用（911 GiB） |
| **客户端优选节点** | 无 | 无 | `cdnEdgeAddress` 优选域名 | Globalping 大陆三网优选 `CDN-AUTO`（最多 6 节点） |
| **443 主动探测日志** | 启用 | 启用 | 启用 | 启用 |

### 1.1 模式 1：纯 Reality（单 `443` 双站点）
- **公网监听**：公网仅开放 TCP `443`，由 Xray Core 的 Reality 入站监听，无 `10086` CDN 入站。
- **分流链路**：
  - 合法 Reality 握手直接进入直连入站（不经过 Caddy）；
  - 非 Reality 握手（订阅请求、主动探测）透明回落至 `127.0.0.1:9443` Caddy；
  - Caddy 按 SNI 分流两个回环站点：`direct_domain` 展示伪装站（`easy_x` 证书），`sub.example.com` 展示订阅站（`easy_x-cdn` 证书，仅 `/subscribe` / `/sub` + Token 鉴权，其余路径同样回落伪装站）。
- **无源站头守卫**：没有 CDN 边缘可注入 `X-Easy-X-Origin-Key`，订阅面靠长随机 Token 与独立子域名隔离；证书 SAN 与伪装站完全分离。
- **不部署订阅时**：`state.json` 里没有 `subscription_domain`，Caddy 只渲染 `direct_domain` 一个回环站点（伪装站）与一张 `easy_x` 证书，`/subscribe` / `/sub` 与其他未知路径一样返回 `404`。

### 1.2 模式 2：Reality + CloudFront（单 `443` 合一）
- **公网监听**：公网仅开放 TCP `443`，由 Xray Core 统一监听（Let's Encrypt 单证书 `easy_x`）。
- **分流链路**：
  - 合法 Reality 握手直接进入直连入站；
  - 非 Reality 握手（CloudFront 回源、订阅请求、主动探测）透明回落至 `127.0.0.1:9443` Caddy；
  - Caddy 校验 `X-Easy-X-Origin-Key` 后将代理流量转发至 `127.0.0.1:10086`，订阅请求交由 `/subscribe` / `/sub` 处理，其余公网访问静默展示 `/var/www/easy_x/camouflage` 伪装站。

### 1.3 模式 3：Reality + CloudFlare
- **公网监听**：Xray Core 监听 `443`（Reality 直连，非 Reality 握手回落 `127.0.0.1:9443`）；Caddy 仅在回环 `127.0.0.1:9443` 双证书双站点，Cloudflare Transform Rule（`http_request_late_transform`）注入 `X-Easy-X-Origin-Key` 后经 `h2c` 反代到 `127.0.0.1:10086`，不另开公网回源端口。
- **证书隔离**：`easy_x` lineage 仅覆盖直连域名，`easy_x-cdn` lineage 仅覆盖橙云节点域名。

---

### 1.4 模式 4：Reality + Gcore（VLESS over WebSocket）
- **拓扑**：与模式 2 同构——公网单 `443` 由 Xray 监听，合法 Reality 握手走直连；非 Reality 握手（Gcore 回源、订阅、主动探测）回落 `127.0.0.1:9443` 的 Caddy，校验 `X-Easy-X-Origin-Key` 后反代到 `127.0.0.1:10086` 的 VLESS `ws` 入站。证书为单 lineage（`single_le`）：同一张 `easy_x` 证书同时覆盖**直连域名与回源域名**（默认同域）；节点域名（即订阅域名）的那张由 Gcore 边缘的 Let's Encrypt 证书覆盖。
- **回源鉴权**：仅 Origin-Key（不使用 mTLS），与模式 2/3 一致。Gcore 侧 `originProtocol: HTTPS` + `Host` 头设为回源域名（`sni_type` 默认 `dynamic`，因此回源 SNI 跟随 `hostHeader`）。`443` 与直连 Reality 共用，传输层不做回源 IP 白名单；真正拦住非 Gcore 回源的是 Caddy 层的 `X-Easy-X-Origin-Key`。
- **边缘证书**：Gcore 走 DNS-01（`use_dns01_le_challenge`），需账号开启 Managed DNS；安装/`apply-cloud` 先调 `GET /dns/v2/platform/info` 读取账号的 `name_server_1` / `name_server_2`，把 `_acme-challenge.<节点域名>` 委派过去；读取失败时回退到 `ns1.gcorelabs.net` / `ns2.gcdn.services`。
- **慢传播**：Gcore 配置与证书下发通常需 15 分钟左右、无承诺上界（新建资源首次签发最长约 30 分钟，失败后约 15 分钟自动重试）。安装器轮询上限 `180 × 10s`（30 分钟），**每 30 秒**打一条带真实已等待秒数与 resource 状态的进度；纯传播超时只写入告警并跳过公网验收，**不回滚、不失败**，后续 `sudo easy_x apply-cloud` 收敛。传播期的单次 `FAILED`（`finished` 为空且有 `next_attempt_time`）视为仍在签发，只 `force-retry` 加速一次；只有签发进程结束（`finished` 非空或不再安排重试）后的 `FAILED` 才是终态，`CANCELLED`/`FORBIDDEN` 终态立即报错并指向 Managed DNS 与 `_acme-challenge` NS 委派排查。
- **客户端优选**：优选池为 Gcore 官方 `AS199524` IPv4，POP 限定 `{ICN, HK, TYO, OSA, SEL}`，每 `/24` 取 1 个候选；用 Globalping 从中国大陆三网（`AS4134` / `AS4837` / `AS9808`，每家 2 探针，`TCP:443`）探测，**平均丢包 >20% 的候选直接剔除**（20% 保留），按 `0.6×p50 + 0.4×p90` 排序；各运营商独立取前 2，允许不同运营商共享同一个最优 Anycast IP，最多 6 个节点。缓存 `/var/lib/easy_x/gcore-cdn-ips.json`（2h 刷新 / 24h TTL，过期只告警不退化），手动刷新用 `easy_x gcore-refresh-ips`（附 p50/p90/loss 诊断）。**本轮一个运营商都没探完时**（额度耗尽、Token 失效、Globalping 不可达）保留原 `updated_at_utc`（TTL 照常过期告警）、不重发订阅，命令以非零码退出；只有部分运营商完成时按已完成部分落盘并以退出码 0 告警。安装末尾写完首份缓存后会**再发布一次订阅产物**，装完立即导入即可看到优选节点。
- **订阅分组与命名**：优选节点名 = 安装时填的前缀 + 运营商 + 槽位，默认前缀 `CDN`，所以出的是 `CDN电信1` / `CDN联通1` / `CDN移动2` 这类名字（缓存里按 `(carrier_tag, slot)` 存，展示时映射成中文）。这 6 个名字与本地节点名一样参与 `edit-sub` 的重名校验，外部聚合节点取同名会被拒。Mihomo 的 `PROXY` 成员序为 `[直连节点, CDN-AUTO, *优选节点, *外部聚合节点]`，`CDN-AUTO` 为 `url-test` 且 `proxies` 恒非空。
- **WS 传输的 ALPN 与参数**：模式 4 的每份节点都 pin `alpn: [http/1.1]`（Mihomo）与 `alpn=http/1.1`（URI），因为 WebSocket 的 `Upgrade` 在 h2 上走 extended CONNECT，Gcore 边缘一旦协商到 h2 就建不起来；模式 2 保持原有 ALPN 不加。两种 WS 拓扑（模式 2 / 模式 4）的 URI 都不再携带 XHTTP 专属的 `mode=auto`，只有 xhttp（模式 3）保留。Gcore 资源同时设 `proxy_read_timeout: 120s`（默认仅 30s，空闲 WS 会被边缘 504 掐断）、`edge_cache_settings: 0s` 与 `allowedHttpMethods: [GET, HEAD]`。

## 2. 防火墙、端口与安全边界

- **SSRF 与保留网段阻断**：所有服务端配置均从 `domain/constants.py` 单源读取 12 条 `PRIVATE_IPV4_CIDRS`（含回环、私网、CGNAT `100.64.0.0/10`、链路本地 `169.254.0.0/16`、多播与保留段，以及已弃用 6to4 中继任播段 `192.88.99.0/24`；不含 RFC 5737 测试网段）并强制定向路由阻断（外加 `::/0` 封禁全部 IPv6 出口）。外部聚合节点（`nodes`）只对 **IPv4 字面量** 做同一 CIDR 校验并拒绝与本地节点名冲突；域名形式的 `host` 不做 DNS 解析校验（服务端不回拨该地址，风险面仅为把客户端导向内网）。
- **密钥与状态隔离**：
  - 内存密钥统一包装为 `SecretStr`，`__str__` / `__repr__` / `__format__` 恒返回掩码；
  - `State.to_json_dict(include_secrets=False)` 用于 `easy_x status` 输出，脱敏所有 `SecretStr` 密钥、`allowedTokens`、`vless_uuid` / `vless_path` 以及外部聚合节点的 `uuid` / `path`；
  - `install-identity.json` 严格不含 `reality_private_key` 等运行密钥；
  - 所有命令行均禁止通过参数传入密钥：Cloudflare API Token 与 AWS Secret Access Key 仅接受环境变量或隐藏交互输入（`getpass`）；`install` 内这些凭据一律走隐藏输入（不读环境变量、也没有参数入口），环境变量通道只用于 `apply-cloud` / `purge-cloud` / `uninstall` 等后续命令；订阅访问密码（Owner Token）在 `easy_x install` 中为明文交互输入（便于粘贴多用户 JSON，支持多行粘贴并在粘贴完整后自动识别），会留在终端回滚缓冲里。
  - `easy_x install` 成功后会把与 `easy_x show` 相同的订阅链接（含订阅访问密码）与节点 URI 写到 stdout / `--json` 结果，这是刻意保留的凭据出示入口；安装进度日志与 `status` 输出仍全程脱敏，不打印任何密钥；
  - 订阅访问密码支持单个 8-128 位 Token 或 `{"user": "token"}` 多用户 JSON，只在 `install` 的交互提示里录入，安装后增删改用户 Token 走 `easy_x edit-sub`。`state.json` 的 `owner_token` 从该表派生（单 Token 时即该 Token，多用户时取字典序最小用户名的 Token），仅作 schema 兼容字段，没有特权语义。
- **核心下载与校验**：Caddy 固定 `2.11.9` 与内置 SHA-512；Xray Core 取官方 `latest` Release，解压前用随同 Release 发布的 `.dgst` 校验 SHA-256，写入后执行 `xray version` 自检。摘要与二进制同源（GitHub Release），因此该链路只提供传输完整性与版本自检，**不构成对上游发布链被攻破的防护**。
- **云资源归属守卫**：Cloudflare DNS 更新与删除以记录注释前缀（`easy_x`）为唯一归属凭证，删除时还要求记录名落在本次卸载/清理的作用域内；CloudFront 分发要求 `Comment` 精确等于 `easy_x-managed`；ACM 证书要求 `easy_x-managed=true` 标签才会被复用与删除（用户自备的同域名证书只会在新签发时并存，不会被冒领或删除）。非同归属的同名记录默认拒绝覆盖；`install` / `apply-cloud` 碰到这类记录时会在该记录处停下逐条询问（列出类型、名字、当前内容与注释），确认后才接管；接管的那次 PATCH 会同时写入 `easy_x-managed` 注释，使后续运行按自有记录幂等收敛，不再询问；没有终端时一律报错拒绝（不存在非交互放行），需先在 Cloudflare 控制台删除该记录或修改其注释。
- **安装原子锁与阶段回滚**：写操作统一经 `flock` 文件锁（`/var/lib/easy_x/runtime-write.lock`）串行化；安装进度记录于 `/var/lib/easy_x/install-progress.json`，本地步骤失败时按逆序精准回滚（UFW 快照恢复、systemd、mangle、probe-log、伪装站受管清单、二进制文件）。非关键步骤失败只记为告警且不阻断后续清理；关键步骤失败同理，整轮回滚仍会把每个已登记步骤跑完，失败项逐条记入 `non_critical_errors`（卸载路径据此以退出码 `8` 结束并保留 `state.json`，所以修好后重跑即可重试）。失败信息同时列出未清理的步骤与已建云端资源；提交成功后的锚点删除在事务区外，删除失败不会回滚已完成安装。检查点文件（`cdn-traffic.json`）损坏时移到 `cdn-traffic.json.invalid` 并按阻断处理，不会因重新计数而静默解封。
- **探测规则持久化**：`GFW_CHK` 的 iptables `LOG` 规则只存在于当前内核，因此安装/`apply` 会写入并启用 `easy_x-probe-log.service`（oneshot，`After=ufw.service`，执行 `easy_x probe-log-apply`），开机时幂等重建；卸载与安装回滚一并移除该单元。

---

## 3. 订阅分发与渲染

订阅发布由 `workflows/subscription_txn.py` 事务执行（快照 → 纯函数渲染 → 核心配置结构校验 → 原子写入 → 重载 → 验收；端口检查前最多轮询 25 次 × 0.2s 等监听就绪）：

- **路径匹配**：Caddy 仅精准放行 `/subscribe` 与 `/sub`，带无效 Token 返回 `403`，其余路径返回 `404`，全部响应附带 `X-Robots-Tag: noindex, nofollow, noarchive`。
- **Caddy 重载走 admin socket**：发布后用 `caddy reload --address unix//run/easy_x-caddy/admin.sock --config <Caddyfile> --adapter caddyfile --force` 就地换配置，只在 Caddy 未运行时才 `enable --now`。`easy_x-caddy.service` 没有 `ExecReload`，用 `systemctl reload-or-restart` 等于重启，而 Caddy 关停时会等长连接排空（日志里的 `shutting down with eternal grace period`），一个在用的 CDN 长连接就能把那次 `systemctl` 拖到 easy_x 的 60 秒硬超时；换配置则不关进程、不断连接。`update-core` 仍用 `reload-or-restart`（两个单元都无 `ExecReload`，即真重启），新二进制的字节才会被进程加载。
- **多端自适应**：
  - `User-Agent` 或 `&flag=clash|mihomo|meta|stash|yaml` → 全平台统一低内存 Mihomo YAML；
  - `&flag=base64|uri|v2ray|shadowrocket` → 通用 Base64 节点列表；
  - 默认回退 → 通用 Base64 节点列表；
  - `&node=all` → 合并 `SubscriptionConfig.nodes` 中的外部聚合节点。
- **固定 4 份产物**：`base64.txt` / `base64-all.txt` / `mihomo.yaml` / `mihomo-all.yaml`。
- **`deploy_subscription` 开关**：`install` 在部署模式之后立即询问，结果落在 `state.json` 的 `deploy_subscription`（旧文档缺该键按 `true` 读）。为 `false` 时 `render_caddyfile` 不渲染 `handle @easy_x_sub` 路由（模式 1 连第二个站点也不渲染，模式 2/3 的 CDN 站点只保留源站守卫、反代与伪装站回落），`publish_subscription_transaction` 不读模板、不渲染产物，并把上一次留在 `/etc/easy_x/caddy/subscriptions/` 的 4 个文件删掉；`get_show_info` 返回空的 `subscription_urls`，`edit_subscription` 直接报错，`renew_certificates` / `apply_cloud` / `verify_*` 跳过订阅域名相关的证书、DNS 与探针。
- **订阅名称**：Mihomo 响应的 `Content-Disposition` 下载名直接用 `sub_download_name`，**不带 `.yaml` 后缀**，客户端因此把该名字直接显示为订阅名；默认 `EASY-X`，可在安装交互或交互式 `easy_x edit-sub` 中修改（仅字母/数字/`._-`，1-64 位）。磁盘上的产物文件名不受影响（仍是上述 4 个固定名）。

---

## 3.1 主机初始化生命周期与应用事务边界

主机基线与节点应用在状态归属与补偿语义上相互独立：

| 阶段 | 入口 | 产物 | 补偿语义 |
| :--- | :--- | :--- | :--- |
| 主机初始化 | 首次 `easy_x install`（或 `easy_x init`） | 基础 apt 包、Swap、`/etc/sysctl.d/99-easy_x.conf`、Skyline/Zabbly/qdisc、SSH drop-in、Fail2ban jail、UFW enabled 与 SSH 规则、装前快照、`/var/lib/easy_x/host-init.json` | 不回退（即使由 `install` 触发也不纳入 `journal.py` 补偿）；失败后重跑幂等收敛 |
| 应用部署 | `easy_x install` | Caddy/Xray 二进制与单元、证书 lineage、订阅产物、伪装站受管文件、维护 timer、mangle 链、probe-log、`443` 规则、`state.json` | `journal.py` 的 `APPLICATION_STEP_ORDER` 逆序补偿；`uninstall`/`cleanup-partial` 同样只回滚本阶段 |

- 初始化标记 `/var/lib/easy_x/host-init.json`（`0600`）：`{"schema_version": 1, "tcp_acceleration": "skyline|bbr|default", "ssh_port": <int|null>}`。`ssh_port` 用显式 `null` 表示“未做过 SSH 端口迁移”，三个键必须齐备，未知键、缺键或类型不符均为 `StateError`。
- `install` 的初始化衔接（`workflows/host_init.py::assert_init_ready` / `run_init` / `require_initialized`）：`install` 在**交互提问之前**先跑一次只读前置校验（标记可解析 → 半途残留拒绝并要求先 `sudo easy_x init --force` → 有 SSH drop-in 但没有标记时要求先 `sudo easy_x init` → 已初始化主机的不变量），不通过就直接退出，不收集任何凭据；未存在标记时先问加速模式（`prompt_tcp_acceleration`，主机基线级选择，故排在部署字段与凭据之前）再完成主机初始化并落盘标记（SSH 端口保持现状）；已存在标记时校验不变量：标记可解析 → 低内存主机有已激活 swap → sysctl 文件与运行值符合模式 → `sshd -T` 监听标记端口且 drop-in 双向一致（存在 ⇔ 标记非空）→ Fail2ban jail 与 `min(sshd -T 端口)` 一致且服务 active → UFW active 且 `/etc/default/ufw` 的 `IPV6` 不为 `yes`（ufw 读取时统一转小写并去掉引号，`IPV6="NO"` 同样视为关闭 IPv6；缺行时不启用 IPv6） → 装前快照可解析。任一不符以退出码 `4` 拒绝；前置校验只是提前反馈，真正的权威校验仍在 `run_init` 的 `runtime-write.lock` 内重做；Skyline 健康、证书与核心二进制等应用态不在其中。
- `tcp_acceleration` 的真源是标记；`state.json` 保留部署时的快照供 `apply`/`status` 使用。`easy_x tcp-resume` 只读标记，因此未安装或已卸载主机的待重启加速也能续装（`easy_x-skyline-setup.service` 的条件是标记 + `kernel-reboot-required`）。
- `install` 与 `init` 都是纯交互命令：`_cmd_install` / `_cmd_init` 在第一行就拒绝非终端（`UserInputError`，退出码 `2`），既没有参数化安装也没有 `--non-interactive`；`install` 的全部部署值由 `collect_install_answers` 逐个提示（不读 `--protocol` / `--ipv4` / 域名等参数，也不读安装期环境变量），未存在标记时在这批部署值之前先调 `prompt_tcp_acceleration`（默认 `skyline`）；部署模式选完紧接一个「是否部署订阅」二选一（默认部署），选「不部署」会跳过订阅名称与访问密码（模式 1 还跳过订阅域名）并在内部生成一个不对外发布的 Token。
- `uninstall` 的云端阶段串行且逐项汇报：`workflows/uninstall.py::run_uninstall` 接受 `on_step`（CLI 传 `io.write`，走 stderr），每个动作前输出 `开始：…`、成功后 `已完成：…`、跳过时 `已跳过：…`；CloudFront 分发的 `Enabled=false` + 等 `Deployed` + 删除在适配器里轮询最多 900s，提示语里已写明 5-15 分钟。
- 主机初始化的进度：`workflows/host_init.py::run_init` 接受 `on_step`（CLI 传 `io.write`，走 stderr），每步先 `开始：…`、成功后 `已完成：…`；两条长耗时路径由适配器用同一回调自己细分——`adapters/host_init.py::install_apt_packages` 报 `apt-get update` / `apt-get upgrade` / 安装 N 个软件包三条，`adapters/skyline.py::install_and_enable` 报检查安装要求 / 停用旧实例 / 应用 TCP 调优与 fq / 准备 release（下载校验解包）/ 执行 `install.sh`（预编译或源码）/ 启用并验收，`ensure_applied` 另报合规路径的复核与“未通过复核，改为重装”；`run_install` 在两处把同一个 `on_step` 往下传，并在入口补 `开始：服务器初始化`、结束时补 `已完成：服务器初始化`。
- `install` 的其余交互：① 存在 `install-progress.json` 时，在收集部署值之前先调 `cli/prompts.py::prompt_residue_action` 三选一（`resume` 默认 / `cleanup` 先调 `uninstall.run_cleanup_partial` 回滚本机步骤、云端资源保留 / `cancel` 以 `UserInputError` 退出码 `2` 结束且不改动机器），回滚本身报错时以 `StateError` 中止；② 凭据收齐后调 `prompt_scheduled_reboot` 确定每日重启策略（`1` 凌晨 4 点默认 / `2` 自定义 `0..23` / `3` 不配置），`--reboot-hour` 给了就不再提问，该值最终写入 `state.json` 的 `scheduled_reboot_hour` 并决定是否安装 `easy_x-reboot.timer`；③ `collect_install_answers` 在订阅访问密码之后、IPv4 之前就地询问 CDN 优选前缀（仅模式 2/3：`_CDN_EDGE_PREFIX_RE` 为 `[a-z][a-z0-9]{9}`，默认值每次现生成，回车采用、非法重问），拼上 `_CDN_EDGE_SUFFIXES[spec.cdn_provider]`（`cloudfront.182682.xyz` / `cloudflare.182682.xyz`）后经 `InstallRequest.from_answers` 写入 `SubscriptionConfig.cdn_edge_address`（只改客户端连接地址，不影响 SNI/Host；模式 1 不问也不再下发 `cdnEdgeAddress`）；④ 模式 3 在收敛 DNS 前经 `workflows/_common.py::require_ssl_strict` 只读校验 Zone 的 `strict` SSL 模式，不合规且传入了 `retry_zone_setting`（`cli/app.py::prompt_zone_setting_retry`，仅交互终端）时提示一次并重读，仍不合规才以 `ConfigError`（退出码 `4`）中止；`apply-cloud` 走同一函数。
- `edit-sub` 的输入面：`--config-file` 可选；省略且为交互终端时先 `prompt_sub_download_name`（默认沿用 `state.json` 里的 `sub_download_name`）再 `prompt_subscription_document` 粘贴 JSON（直接回车保留当前配置，粘贴完成后单独空行结束，解析失败重贴），两者与 `--config-file` 最终都走 `lifecycle.edit_subscription` 的同一份校验；无终端又没给 `--config-file` 时以 `UserInputError` 拒绝。
- `purge-cloud` 的作用域：`--zone` / `--domain` / `--all` 三选其一组装（`--all` 与另外两者互斥）；两者都没给时在交互终端里先 `prompt_purge_scope` 选 `1`（随后问 Zone 根域名与可选目标域名，两者均经 `validate_fqdn` 校验）或 `2`；确认提示（`_require_confirmation`）放在作用域确定之后，`all_zones` 用单独文案明示“不按域名收敛”。`workflows/cloud_purge.py::run_purge_cloud` 要求 `zone_name` 与 `all_zones` 二选一；`all_zones` 时经 `CloudflareGateway.list_active_zones` 逐 Zone 清理（返回的 Zone 名先 `validate_fqdn` 再当作用域用），DNS/Transform Rule 的错误行带 Zone 标识，完全相同的 `skipped` 行去重，且 CloudFront/ACM 不再按域名收敛（只认 `easy_x-managed` 归属标记）。`--all` 与带 AWS 凭据时每步同样经 `on_step` 输出 `开始：…` / `已完成：…` / `已跳过：…`（CLI 传 `io.write`，走 stderr）。
- `StdioPromptIO.read_line` 在每次新提问前用 `termios.tcflush` 清掉 tty 里残留的输入（典型来源是粘贴时多带的换行符），否则这些字符会喂给后面的提问，带默认值的字段会被连环跳过；非终端（管道、测试替身）上的 `tcflush` 报错直接忽略。多行粘贴（`edit-sub` 的订阅 JSON、安装期多用户 Token 的续行）从第二行起传 `flush_pending=False`，否则缓冲里的后续行会被一起清掉。
- SSH 端口**不属于安装流程**：`install` 首次初始化固定传 `ssh_port=None`（保持现有端口），迁移只发生在 `sudo easy_x init`。`cli/prompts.py::prompt_ssh_port` 的选项 `1` 固定为 `22222`、`2` 返回 `None` 表示不动、`3` 要求 `1024-65535` 且不在保留端口表里，也不得与本机已有监听冲突（判定取 `workflows/_common.py::listening_tcp_ports` 的 `ss -ltnH`，sshd 自己已在听的端口视为保持现状）。主机初始化还会先 `apt-get update` + `apt-get -y upgrade`（均带 `-o DPkg::Lock::Timeout=300`、`-o Dpkg::Options::=--force-confdef/--force-confold` 与 `DEBIAN_FRONTEND=noninteractive` / `NEEDRESTART_SUSPEND=1`，升级 1800s 上限；失败且输出提到 dpkg 时先跑一次 `dpkg --configure -a` 再重试同一命令，提到 `grub-pc` 时额外先问操作者（`cli/prompts.py::prompt_grub_pc`：默认 `install_devices_empty=true` 跳过写引导器、不碰磁盘；选 `2` 则写入 `install_devices multiselect <盘>` 并真正跑 `grub-install`，磁盘列表取自 `lsblk -dpno NAME,SIZE`，没有回调时按跳过处理），结果作为一条警告带回 `install`/`init` 的输出），仍失败则把 dpkg 报出的包名带回错误文本）再装包，然后 `configure_timezone_and_time_sync`（`timedatectl set-timezone Asia/Shanghai`、`set-ntp true`、`systemctl enable --now systemd-timesyncd`），sysctl 写入 `adapters/_common.py::TCP_TUNING_SETTINGS`（Skyline 的 `apply_tcp_tuning` 写同一份），UFW 在 `enable()` 里先 `ufw default deny incoming/allow outgoing/deny routed` 再 `systemctl enable ufw` + `ufw --force enable`；`verify_initialized` 逐项核对 sysctl 文件与运行值（向量值如 `tcp_rmem` 内核用制表符打印，比较前归一到单空格）`/etc/default/ufw` 的三个 `DEFAULT_*_POLICY`、以及 jail 的 `enabled/port/backend=systemd/usedns=no/banaction=ufw/bantime=3h/findtime=3m/maxretry=6`。已初始化主机上 `init` 默认只做端口迁移，加 `--force` 才重放整条主机基线（`run_init(force=True)`：apt、时区与 NTP、sysctl 文件、UFW 默认策略、Fail2ban jail 全量重写并复核，加速模式沿用标记，端口在回答“保持现状”时取标记里的端口）：`workflows/host_init.py::change_ssh_port` 在写锁内复用同一顺序（UFW 放行 → drop-in + `sshd -t` / `-T` → reload → 确认新端口真的 LISTEN → 按 `sshd -T` 全部端口放行 → Fail2ban jail → 复核不变量 → 更新标记）。`adapters/host_init.py::configure_ssh_port` 在 reload 之后轮询 `ss -ltnH`（15 × 0.2s）：没绑上就回滚 drop-in、再 reload 恢复旧端口并抛错，避免"配置层通过但没人监听"；失败路径都不写标记。`change_ssh_port` 不依赖 `require_initialized` 的全量不变量自检：它直接读标记，端口一确认真在监听就先落标记、再做一次完整复核，因此上一轮中断留下的"drop-in 已换、标记没换"状态可以被 `sudo easy_x init` 直接修好（在 `init` 里选"保持现状"就会把标记对齐到 `sshd` 实际监听的端口），不会把后续 `install`/`apply` 卡在标记与 drop-in 不一致上；反之若端口已换而其它不变量（如 UFW 未启用）漂移，标记仍保持与真实端口一致，只是命令报错要求先修那一项。`_cmd_init` / `_cmd_install` / `_cmd_apply` 还会读 `SSH_CONNECTION`，会话来自回环或内网地址时先警告"经本机代理/跳板回连、重启代理核心会断线"。
- 收尾菜单（`cli/app.py::_offer_reboot`）：`install` 成功结束时以 `required=True` 无条件出现（安装完必须重启一次才生效，不论是否有内核待激活）；`init` 以 `required=False` 调用，仅当 `host_init.stale_ssh_ports` 非空时出现。有旧端口时 `1` 收端口并重启、`2` 只收端口、`3` 稍后重启（默认），选 `1` 或 `2` 回车确认后直接收端口（不再要求手输 `REBOOT`）；无旧端口时 `1` 立即重启、`2` 稍后（默认），选 `1` 直接重启。`workflows/host_init.py::retire_stale_ssh_ports` 在写锁内校验「标记端口确实在 sshd 监听列表里」+「标记端口在 `firewall.managed_allow_ports()` 里」，再用 `firewall.deny_tcp_port` 对每个旧端口执行 `ufw deny <port>/tcp comment …`（UFW 对「只差动作」的规则是就地替换，回滚用 `ufw allow <port>/tcp comment …` 换回来；不用 `ufw insert`——存在只差动作的规则时它会打印「Skipping inserting existing rule」并以 0 退出、什么都不写，旧端口会静默地继续着；不动发行版 `sshd_config`；没有可替换规则时追加一条受管 deny），随后用 `managed_deny_ports()` + `open_ports()` 复查旧端口已无放行规则且带受管 deny、新端口没被误封，否则报错；重启用 `systemctl reboot`，失败时报出退出码由用户手动 `sudo reboot`。
- 损坏的装前快照在重建前会先另存 `ufw-preinstall.snapshot.json.invalid.bak`（`0600`，不参与校验、不随卸载删除）；备份位已被不同内容占用时拒绝重建并零变更。

---

## 3.2 `apply-cloud` 的收敛与验收顺序

`workflows/lifecycle.py::apply_cloud` 固定按一个可重跑的顺序执行（任一步失败都留下可直接重跑的中间态）：

1. `verify_token_and_zone`：先用 Token 核对 Zone，再改任何记录。
2. 模式 2 的证书阶段：`ensure_acm_certificate` 以云上现状为准（带 `easy_x-managed` 标签的证书优先，绕过用户自备同域名证书、验证失败与超龄 `PENDING_VALIDATION`）→ 写回验证 `CNAME` → `wait_acm_issued`。`state.json` 里的 ARN 被删或换掉时就在这一步自愈。
3. 分发收敛：`ensure_distribution` 按 alias 反查（CloudFront alias 在账号内唯一），`_converge_distribution` 要求 `Comment` 与回源域名都属于 easy_x，且只在字段真的漂移时用 `--if-match <ETag>` 写回。
4. 落盘与 `wait_distribution_deployed`：分布收敛（连同新 ACM ARN）后先**立即写一次** `state.json`，再轮询 `get-distribution` 到 `Status=Deployed`（上限 900s）；即使等待超时或后续 DNS/Transform Rule 失败也不会丢掉已建资源的追踪。
5. 其余 DNS（直连 `A`）与模式 3 的 Transform Rule；模式 1 同步 `direct_domain` 与 `subscription_domain` 两条灰云 `A` 记录（未部署订阅时只有 `direct_domain`）；模式 4 同步回源 `A`、订阅 `CNAME`（NS 从 `/dns/v2/platform/info` 读取）与 `_acme-challenge` NS，幂等收敛 Gcore Origin Group / CDN Resource（Origin Group 按名复用，源站域名或端口漂移时用 `PUT` 整组改回；CDN Resource 已有资源用 `PATCH` 局部更新）后处理边缘证书：已有 `sslData` 先读状态复用，缺失才新建；`CANCELLED`/`FORBIDDEN` 终态立即报错、不再 force-retry，终态 `FAILED`（签发进程已结束）先 `retry_edge_le_certificate` 补救一次，非 `ACTIVE` 或资源非 `active` 时 `wait_edge_ready` 等待收敛（传播期的 `FAILED` 只加速一次、不报错；换证书时同步改写 `state.gcore_edge_cert_id`），仍未就绪则以 `VerificationError` 报出 resource/cert 状态与 `error_detail`；最后再写一次 `state.json`。
6. `verify_public_deployment`：已部署订阅时对公网入口做无效 Token 探活（必须 `403`，模式 2/3 带源站守卫头）；未部署订阅时改为探未知路径 `/__easy_x_404_check__`（必须 `404`，入口分别是模式 1 的直连域名、模式 2 的订阅域名、模式 3 的节点域名），用来证明公网到源站的链路仍然可用。失败报「公网验收失败」（退出码 `7`）并提示先 `apply`。

瞬时错误的重试边界（不靠“重试一切”，因为重试写入可能重复创建）：

- AWS：`Throttling` / `RequestLimitExceeded` / `TooManyRequests` / `Rate exceeded` 对所有命令重试（AWS 在执行前就拒了）；`ServiceUnavailable` / `InternalFailure` 等 `5xx` 标记仅对 `list-` / `get-` / `describe-` 重试（仅凭 stderr 判定，AWS CLI 的连接类错误不含这些标记，不会重试）。共 3 次尝试，退避 2s、4s。
- Cloudflare：`429` 对所有方法重试；`5xx` 与网络异常只重试 `GET`（创建/修改超时可能已经落地）。共 3 次尝试，退避 2s、4s。

---

## 4. CDN 流量计量与双层阻断（模式 2/4）

1. **计量来源**：`adapters/mangle.py` 读取 iptables `mangle` 链上针对 `127.0.0.1:10086` 的字节计数器，仅累计下行出站字节。模式 2（`cdn_traffic_legs=1`）按这一段计入；模式 4 按 `2` 计入——Gcore 的套餐流量包含 origin→CDN 与 CDN→user 两段，而回环下行就是这两段共用的负载，因此 `used_bytes` 与 Gcore 控制台的计费口径一致（客户端按 911 GiB 显示 100% 时，Gcore 控制台也刚好 911 GiB）。
2. **状态文件**：`/var/lib/easy_x/cdn-traffic.json` 记录 `schema_version`、`period`（UTC `YYYY-MM`）、`used_bytes`、`last_uplink`、`last_downlink`、`blocked`、`enforced`。同时还写 `/etc/easy_x/caddy/subscription-userinfo`（0600，无结尾换行，内容未变则不重写）：`upload=0; download=<按 10^9→2^30 映射后的已用>; total=<GiB 上限>; expire=<下月 1 日 00:00 UTC 时间戳>`——`expire` 由 `period` 推出（`workflows/traffic_guard.py::period_end_epoch`），不需要任何安装问答或配置项；首次安装时 `install.py` 会先写入同一格式的种子值，`apply` 在文件缺失时（如从旧版本升级）也会补写。
3. **双层阻断**：达到 `cdn_traffic_protection_gb`（模式 2 默认 `985` GiB；模式 4 默认 `911` GiB，因为 Gcore 免费额度 1 TB = 10¹² 字节 ≈ 931.3 GiB（911 GiB 约占 97.8%））时，同步重写并重载 Xray 配置（移除 CDN 入站）且重渲染 Caddyfile 把 CDN 回源路径改成 `503`（直连、订阅接口与伪装站不受影响）。首次或后续读取计数器失败均立即 fail-closed 阻断（瞬时故障可用 `easy_x apply --unblock` 恢复）；首次采样即失败时以当前 UTC 月份 `used_bytes=0` 建立基准后照样阻断，不留计数盲区。
4. **检查点先行**：`apply --blocked` / `--unblock` 都先写 `cdn-traffic.json`（`blocked=<目标>, enforced=false`）再改写运行态；`enforced` 是**目标完成标志**——订阅头、Xray、Caddy/订阅全部成功后才置 `enforced=true`（**两个方向都是如此**，成功解封同样落为 `false,true`）。`cdn-traffic-sync` 依据上一检查点的 `enforced=false` 决定是否重放，实际目标恒取本期已计算出的 `blocked`，因此同月 `true,false` 重放阻断、跨月 `true,false` 随新期解封、跨月/同月 `false,false` 重放解封；首次采样、无需切换的普通采样都在成功保存前规范化为 `enforced=true`，收敛完成后的下一次同步不再重载 Xray/Caddy。任意一步崩溃由下一次 `cdn-traffic-sync`、无参 `apply` 或 `edit-sub` 收敛。`status --json` 的 `traffic_usage.enforced` 与 `cdn-traffic-sync --json` 的 `enforced` 使用同一语义：`false` 表示待收敛，与 `blocked` 组合可看出方向。
5. **模式 1 与模式 3 无流量保护**：`reality` 与 `reality-cloudflare` 没有流量检查点概念，也不读取游离的 `cdn-traffic.json`（`status` 同样不读，`traffic_usage` 恒为 `null`）；`apply --blocked` 与 `apply --unblock` 均以 `ConfigError` 拒绝（CLI 退出码 4，不创建检查点、不调用云端、不改写 Xray）。
6. **跨月重置**：采样按 UTC 月份切分，月份变化时新建检查点会把 `blocked` 重置为 `false`（阻断是月度配额语义，不跨月保留）；手工 `--blocked` 也会被该重置解除。

---

## 5. TCP 加速：Skyline Speeder、Zabbly 内核与 `fq` 队列

1. **模式解析**：加速模式由主机初始化解析并写入 `/var/lib/easy_x/host-init.json` 的 `tcp_acceleration`（真源），`install` 从标记取值写入 `state.json` 的快照字段供 `apply`/`status` 使用；首次未初始化时 `install` 与 `init` 都通过交互提问确定模式（`install` 只问模式，端口由后续 `init` 负责），已存在标记时不再提问、也不允许切换。
2. **单一 sysctl 来源**：`adapters/skyline.py` 与 `adapters/host_init.py` 共用 `/etc/sysctl.d/99-easy_x.conf`。`skyline` 模式下先由 `HostInitializer` 写入 IPv6 禁用项（`enable_bbr=False`），再由 `SkylineManager.apply_tcp_tuning()` 覆盖为 IPv6 + `fq` + 保守 TCP 参数（**不写** `tcp_congestion_control = bbr`），避免第二个文件按字典序被覆盖。
3. **内核门控**：运行内核 `< 6.12` 时先配置 Zabbly 6.12+ LTS 内核（`adapters/zabbly.py` 校验 `/etc/os-release` 代号、GPG 主密钥指纹、`boot/vmlinuz-*zabbly*` 与 initrd；apt 失败回滚 sources/keyring 后重跑一次 `apt-get update`，内核装好但镜像/initrd 验收失败时一并卸回 `linux-zabbly`，临时密钥文件在 `finally` 中删除，`update-grub` 的返回值会校验），写入 `/var/lib/easy_x/kernel-reboot-required` 并返回 `pending_reboot`；启用 UEFI Secure Boot 时直接拒绝。
4. **物理队列**：`ensure_physical_fq()` 由 `ip -o -4 route show to default` 取默认出口网卡，用标准库 `json.loads` 解析 `tc -j qdisc`（不依赖 `jq`），仅在可逆无类队列且无 `tc` 过滤器时快照到 `/var/lib/easy_x/qdisc-backups/` 后替换为 `fq`，失败按快照回滚。快照只在文件不存在时写入，反复 `apply` 不会把「安装前队列」覆盖成 `fq`。
5. **运行态验收**：`skyline-speederd.service` 与 `skyline-speeder-enable.service` 均 active、`net.ipv4.tcp_congestion_control = skyline_cc`、`net.core.default_qdisc = fq` 且物理队列判定为 `fq`；任一失败则停用服务，并把 `/etc/sysctl.d/99-easy_x.conf` **重写回 init 写入的三行 IPv6 禁用基线**（不删文件、不重开 IPv6）后报错。`easy_x status` 输出 `skyline_status`（`active` / `pending_reboot` / `pending_activation` / `degraded`）。
6. **回滚与卸载**：初始化不回退：`uninstall` 与 `cleanup-partial` 只按 `journal.APPLICATION_STEP_ORDER` 回滚应用步骤，Skyline 服务/内核/qdisc 快照/sysctl 文件一律保留（`SkylineManager` 不提供删除主机基线的原语，也不在任何卸载路径上）；需要还原加速栈时由操作者按现场手工处理，不做反向恢复。
7. **`apply` 短路自愈**：`.easy-x-installed` 存在且内核达标时，`apply` 只重放 sysctl/队列、拉起单元，健康才清理待重启标记并移除续装单元；不健康时回落一次 `install_and_enable`（幂等重装）以自愈，仍不健康则报错并保留待重启标记，不再无条件重跑安装。
8. **跟随上游 latest（与 Xray Core 同策略）**：`install_and_enable()` 先请求 `https://github.com/CYBERVERSE-Research/skyline-speeder/releases/latest`，从重定向后的 URL 取版本标签（须匹配 `^v\d+\.\d+\.\d+$`），再从该标签的 release 资产取 `skyline-speeder-<tag>-source.tar.gz`（源码树，供 `install.sh --check` 与 `--source`）与 `skyline-speeder-<tag>-x86_64.tar.gz`（预编译包），两份都必须与同 release 发布的 `<资产>.sha256` 一致。预编译路径把校验过的包连同 `.sha256` 与 `.sig` 写到 `/var/lib/easy_x/skyline-speeder/`，用 `SKYLINE_ARTIFACT_URL` 指给上游 `install.sh`：后者未指定时自己抓 `/releases/latest`，不指定就会装成“当时的最新版”而不是本次校验的字节；从 v0.6.0 起该脚本在解包前还会校验签名，签名字段由本仓随包写下，缺失时由脚本报错。安装后核对 `skyline-speederd --version` 与本次标签一致，不一致即中止且不写 `.easy-x-installed`。预编译/源码选择：`amd64` 且 glibc ≥ `2.34`（镜像上游 `PREBUILT_GLIBC_MIN`）用预编译包，其余从源码编译；仓库不再登记固定的 Skyline 版本、提交或摘要。

---

## 6. 四层代码目录与依赖边界

代码位于 `src/easy_x/`，并由 [test_architecture.py](../tests/test_architecture.py) 通过 AST 门禁强制保证单向依赖 DAG、Python 3.10+ 兼容性、零第三方依赖、函数/方法控制流嵌套深度 `<= 4`，以及「仅复用 >= 2 次才拆函数」——除 `_HANDLERS`/`_STEP_HANDLERS` 分发表目标、`main`/`_build_parser`、`typing.Protocol` 与标准库多态重写、`__dunder__` 外，任何在定义模块内只被引用 1 次且模块外零引用的函数（无论公有私有）都会判失败，必须内联回唯一调用点：

```text
easy_x/
├── bootstrap.sh                     # 最小环境自举（root/OS/Python>=3.10/git 检查与启动器安装）
├── pyproject.toml                   # 包配置、easy_x 脚本入口、ruff/mypy strict/pytest 配置
├── src/easy_x/
│   ├── __main__.py                  # python3 -m easy_x 入口
│   ├── paths.py                     # 运行时路径布局 PathLayout
│   ├── templates/                   # 随包发布的静态模板（mihomo.yaml、camouflage-*.html、aggregation.example.json）
│   ├── domain/                      # 纯领域层（仅依赖 stdlib）：constants, topology, models, validators, errors, gcore_ip_pool
│   ├── ports/                       # 抽象端口协议（typing.Protocol）：system, cloud, probe
│   ├── renderers/                   # 100% 纯函数渲染器（_shared, xray_server, caddy, subscription, camouflage）
│   ├── adapters/                    # 薄外部适配器（_common, fs, process, http, lock, systemd, firewall, mangle, probe_log, host_init, skyline, zabbly, core_installer, cloudflare, aws_cloudfront, certbot, gcore, globalping）
│   ├── workflows/                   # 用例编排与事务状态机（_common, host_init, install, lifecycle, uninstall, cloud_purge, container, state_store, traffic_guard, journal, subscription_txn, verification, gcore_ips）
│   └── cli/                         # 薄 CLI 外壳（app.py, prompts.py）
└── tests/                           # 架构门禁、纯渲染器、本机/云端适配器、端到端工作流与 CLI 契约测试
```
