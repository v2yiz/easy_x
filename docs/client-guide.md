# 客户端使用指南

> [!IMPORTANT]
> 本手册中的 `easy_x` 命令均需 `root` 权限：已以 `root` 登录时直接执行；非 `root` 用户请在命令前加 `sudo`。

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可；随时执行 `easy_x show` 重新查看。订阅接口自动识别客户端类型并下发对应格式，也可在链接末尾追加 `&flag=clash|base64` 强制指定，追加 `&node=all` 合并可选节点。

- **订阅产物**：全模式统一产出 4 份（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`）。Clash 系 `User-Agent`（如 `clash` / `mihomo` / `stash` / `flclash` / `verge` / `bettbox`）或 `&flag=clash|mihomo|meta|stash|yaml` 下发 YAML；其余客户端或 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表。
- **订阅与节点名称**：订阅名默认 `EASY-X`（字母/数字/`._-`），直连节点名与 CDN 节点名可在安装或 `easy_x edit-sub` 中随时自定义。
- **单节点模式**：安装时选择仅输出节点 URI 时，直接将节点链接导入客户端即可。

### 0. 从旧版本升级请注意

- **订阅格式**：统一产出 Base64 与 Mihomo YAML 共 4 份文件（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`）。
- **客户端迁移**：订阅分发面向 Mihomo 系与通用 Xray 客户端；旧版 sing-box 订阅链接拉取时会回落为 Base64 节点列表，请改用下文推荐客户端。
- **服务端内核**：统一迁移至 Xray-Core，旧版节点请先卸载再重装，详见 [运维与排障指南](operations-guide.md#83-从旧版sing-box-内核迁移)。
- **按用户流量计量（服务端硬切）**：服务端升级后执行 `sudo easy_x apply` 会为每个用户切换到个人 UUID（单用户节点沿用原 UUID）。用户侧**不需要改客户端、不需要换订阅 URL 或 Token**，只需在服务器升级完成后让客户端**更新订阅**（手动点更新，或等客户端自动刷新）；更新后如仍连不上，重启客户端内核或重选配置。手贴 `vless://` 裸链接的用户需向管理员索取新链接（管理员可用 `easy_x show` 查看各用户的个人 URI）。

## 1. 客户端推荐与下载

| 平台 | 推荐客户端（Mihomo / 通用） | 通用 Xray 客户端（全模式） |
| :--- | :--- | :--- |
| **Windows** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [v2rayN](https://github.com/2dust/v2rayN/releases) |
| **macOS** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | Shadowrocket（小火箭）、Happ、OneXray |
| **Android** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [v2rayNG](https://github.com/2dust/v2rayNG/releases) |
| **iOS / iPadOS**（外区 Apple ID） | [Clash Mi](https://clashmi.app/download)、[Shadowrocket（小火箭）](https://apps.apple.com/us/app/shadowrocket/id932747118) | Shadowrocket（小火箭）、Happ、OneXray |
| **Linux** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Mihomo Core](https://github.com/MetaCubeX/mihomo/releases) | [v2rayN](https://github.com/2dust/v2rayN/releases) |

内核要求：Mihomo 客户端需 **Mihomo ≥ 1.19.23**；Xray 系客户端需支持 XHTTP 传输与 ECH（Xray-core ≥ 25.7.26，对应 v2rayN / v2rayNG 近一年版本、Shadowrocket 较新版本、Happ、OneXray），均保持开启 TLS 证书校验。

## 2. 导入与使用

1. 复制订阅链接，在客户端中新建远程订阅（Remote Profile）并更新（直接粘贴同一链接即可：Mihomo 内核客户端拿到 `mihomo.yaml`，v2rayN / v2rayNG 等 Xray 客户端拿到 Base64 节点列表）。
2. 保持**规则（Rule）模式**：国内与局域网流量自动直连，境外流量走 `PROXY` 分组。
3. 模式 3/4 的 `PROXY` 分组同时包含直连与 CDN 备选节点，可按网络环境自由切换。

> [!NOTE]
> 服务端启用按用户 UUID 后，订阅链接里的每个节点都只属于当前 Token 的主人：**订阅 URL 与 Token 不变**，只需在客户端更新订阅（手动点更新，或等客户端按自己的周期自动刷新）；更新后仍连不上时，重启客户端内核或重选配置。手贴 `vless://` 裸链接的用户需向管理员索取新链接。

## 3. 各模式与平台说明

- **模式 1（纯 Reality）**：单条 VLESS Reality 直连节点。
- **模式 2（纯 CloudFlare）**：橙云 `VLESS + XHTTP`（`alpn=h2`、客户端 `mode=packet-up`、服务端 `mode: auto`、动态 ECH、含 XMUX 复用），搭配 6 个固定 Cloudflare 边缘域。
- **模式 3（Reality + CloudFront）**：Reality 直连 + CloudFront `VLESS + WebSocket`（`alpn=http/1.1`），搭配 6 个固定 AWS 边缘域。
- **模式 4（Reality + CloudFlare）**：Reality 直连 + 橙云 `VLESS + XHTTP`（参数同模式 2）。
- **CDN 订阅聚合结构（模式 2 / 3 / 4 共用）**：
  - **Mihomo**：`PROXY` 内挂一个隐藏的 6 域优选组——`<CDN 名称>-自动选优`（`url-test`，`hidden: true`、`lazy: true`），以自动选优组形式统一提供 CDN 入口。基名继承 `cf_node_prefix`，可在 `easy_x edit-sub` 中通过 `cdnGroupName` 自定义。
  - **Base64**：平铺输出单 CDN 节点 + 6 个固定边缘域（模式 3 / 4 另含直连节点）。
  - **自定义节点与接入地址**：`cdnEdgeAddress` 在任意 CDN 模式可设，仅替换 Base64 单 CDN 节点的连接地址（SNI 与 `Host` 保持原域名）；外部聚合节点同时写入 Base64 与 Mihomo。
- **时钟同步**：Reality 校验 2 分钟时间窗，客户端需开启系统自动网络校时。
- **iOS**：`Clash Mi` 复用统一的 50 MiB 低内存 Mihomo 模板；`Shadowrocket` 导入节点后启用内置分流规则即可。
- **Android Google FCM**：在系统与客户端中将 Google Play 服务设为走代理并允许后台无限制运行，调整后重启设备生效。

### 3.1 XHTTP、ECH 与 XMUX（模式 2 / 4）

- **为何用 `packet-up`**：上行拆成多个短 HTTP/2 POST，对 CDN 与反代兼容性最好；服务端固定 `mode: auto`（同时兼容 `packet-up` / `stream-up` / `stream-one`），客户端可直接热切模式。
- **动态 ECH**：外层 SNI 统一为 `cloudflare-ech.com`，真实域名只出现在内层 SNI 与 HTTP `Host`。Base64 下发 `ech=cloudflare-ech.com+https://223.5.5.5/dns-query`，Mihomo 下发 `ech-opts`（`enable: true`、`query-server-name: "cloudflare-ech.com"`，经模板的 `dns.proxy-server-nameserver` 国内 DoH 查询）。客户端按 DNS HTTPS(65) 记录动态拉取 Cloudflare 轮换的 ECH 公钥，轮换后无需重建订阅；要求 Xray-core ≥ 25.7.26（Xray 系客户端）或 Mihomo ≥ 1.19.22（`ech-opts` 与 `xhttp-opts` 同用）。DoH 取不到该 HTTPS 记录时握手直接失败、没有自动回退；模式 3（CloudFront）与外部聚合节点不带 ECH。
- **XMUX 复用参数**：在单条 HTTP/2 连接上并发多条上行流，降低握手开销与请求数。Mihomo 下发 `reuse-settings`（`max-concurrency: "8-16"`、`c-max-reuse-times: "64-128"`、`h-max-request-times: "400-800"`、`h-max-reusable-secs: "900-1800"`）；Base64 在 `extra.xmux` 写入等价驼峰字段。
- **异常排查**：若测速或上行异常，可在客户端将 `mode` 临时改回 `stream-up` 排查（服务端 `mode: auto` 已兼容；需保持 Cloudflare **Network → gRPC** 开启）。

## 4. 常见问题排查

- **Mihomo 版本要求**：升级至 ≥ 1.19.23 以启用 `reuse-settings` / XMUX 并发复用特性（旧版本仅以普通单流运行）；`ech-opts` 与 `xhttp-opts` 同用另需 ≥ 1.19.22。
- **iOS 内存余量**：模板新增约 10 万条 `ads-antiad` 域名后，iPhone NetworkExtension 的 50 MiB 余量更紧；若更新订阅后连接立即断开或被系统终止，请在真机确认内存峰值。
- **订阅更新超时或解析失败**：在客户端开启自定义 DNS 覆写，填写 `https://223.5.5.5/dns-query` 或 `https://1.1.1.1/dns-query` 后重试。
- **国内域名仍走 `PROXY`（连接详情落在最后的 `MATCH,PROXY` 兜底，当前模板为第 30 条、旧模板第 28 条）**：订阅只下发规则集 URL，真正的 `geosite-cn` / `geoip-cn` MRS 由客户端自行下载；rule-provider 初始化失败时 Mihomo 只写日志并继续运行，空集合会让流量一路落到 `MATCH,PROXY`。排查顺序：
  1. 在 FlClash 的“规则集 / 外部资源”页看 `geosite-cn` 是否有条数（不是 0 或加载失败），客户端日志里搜 `initial rule provider geosite-cn error` / `Provider geosite-cn pull error`。
  2. 七个远端 MRS 由 easy_x 同订阅域名的 `/ruleset/<路径段>/<name>.mrs` 镜像提供（路径段由部署 `owner_token` 派生，不是固定路径；增删子用户 Token 不改变它）；升级后请在客户端更新一次订阅以拿到新 URL。服务端由 `easy_x-ruleset-refresh.timer` 每日刷新；在服务器上 `sudo easy_x refresh-rulesets` 可立即手动刷新，`journalctl -u easy_x-ruleset-refresh.service -n 20` 看失败原因。刷新失败会保留上一份可用文件。
  3. 客户端“重启”不保证重新下载：有本地缓存时先用缓存，超过 7 天才会后台刷新。可在客户端手动更新规则集，或等 Mihomo 自动重试。
  4. `geoip-cn` 仍带 `no-resolve`，只覆盖 IPv4 字面量或已解析地址；fake-ip 的域名连接必须由 `geosite-cn` 或内联 `direct-services` 命中。之前踩到的域名中，未被 `ads-antiad` 覆盖的已加入 `direct-services`，若还有漏网国内域名可继续补这类内联规则。
- **广告拦截**：Mihomo 订阅内置 anti-AD 去广告域名集，在本地/认证门户与 QUIC 前置拒绝之后、PROXY/DIRECT 域名分流之前直接 `REJECT`；与去广告集重叠的旧直连域名已删除。`gvt2.com` 作为 Google Play 连通性监测/诊断域保留原有 `PROXY` 分流。若某个域名仍需要放行，应在其前增加精确放行规则，不要改回 `direct-services`。
- **FlClash 报 `ads-antiad: length limit exceeded`**：FlClash 的 Concord 内核把 `size-limit` 同时用作 MRS 解压窗口上限。`ads-antiad` 的上游 zstd 帧窗口为 8 MiB，不能按压缩后的 0.85 MiB 收紧；0.38.1 起与 `geosite-cn` 一样设为 8 MiB。
- **订阅正常但无法连接**：
  1. 确认内核版本（Mihomo ≥ 1.19.23）并开启证书校验。
  2. 确认设备已开启系统自动网络校时（Reality 直连要求两端时钟偏差在 2 分钟内）。
  3. 在 `PROXY` 分组切换至 CDN 节点排查单条链路问题。
  4. 若服务端刚升级并执行过 `easy_x apply`：确认客户端确实已更新到新订阅（旧共享 UUID 已失效），必要时重启客户端内核或重选配置；手动粘贴过 `vless://` 裸链接的需换用管理员提供的新链接。
  5. 服务端排查详见 [运维与排障指南](operations-guide.md#10-常见问题排查)。
