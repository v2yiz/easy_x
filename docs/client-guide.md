# 客户端使用指南

安装结束时 `easy_x install` 会直接打印订阅链接与节点 URI（与 `sudo easy_x show` 的内容一致），复制订阅链接导入客户端即可；之后需要重新查看时执行 `sudo easy_x show`（或 `sudo easy_x subscription`）。订阅链接会自动识别客户端类型并下发对应格式（亦可在链接末尾追加 `&flag=clash|base64` 强制指定）。

> **安装时选了「不部署订阅」**：不会有订阅链接与订阅产物，`easy_x install` 与 `easy_x show` 只输出节点 URI，把单个节点链接（或 Mihomo 客户端里的单节点导入）手动导入即可；这种部署也不能用 `edit-sub` 事后补订阅。

> **订阅固定输出 4 份产物**：`base64.txt` / `base64-all.txt` / `mihomo.yaml` / `mihomo-all.yaml`。客户端可选 Mihomo 系列（YAML，全平台统一低内存模板）或导入 Base64 节点列表的通用客户端。

> 客户端里显示的订阅名取自响应头的下载名，**不带 `.yaml` 后缀**，默认 `EASY-X`；可在 `easy_x install` 或交互式 `sudo easy_x edit-sub` 的「订阅名称」项修改（仅字母/数字/`._-`）。

> 订阅链接与内部 UUID 属于敏感凭据，请勿泄露或公开分享。

---

## 1. 客户端推荐与下载

| 平台 | 推荐客户端 |
| :--- | :--- |
| **Windows** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（优先推荐）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **macOS** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（优先推荐）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **Android** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（优先推荐）、[Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **iOS / iPadOS**<br>（均需外区 Apple ID） | [Clash Mi](https://clashmi.app/download)、[Shadowrocket（小火箭）](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| **Linux** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（优先推荐）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Mihomo Core](https://github.com/MetaCubeX/mihomo/releases) |

> 内核要求：Mihomo 建议 **≥ 1.19.9**。请从官方渠道下载对应架构版本，勿开启“跳过证书校验”。

---

## 2. 导入与使用

1. 复制 `easy_x install` 结束时打印、或 `sudo easy_x show` 输出的订阅链接，在客户端中新建远程订阅 / 远程配置（Remote Profile）并更新。
2. 日常保持**规则（Rule）模式**即可：大陆及局域网/公共 Wi-Fi 登录页自动直连，境外流量走 `PROXY` 分组。
3. 模式 1 是单链路（只有直连节点），模式 2/3 是双链路（直连 + CDN）：`PROXY` 分组内同时包含直连节点与 CDN 节点，日常可按网络情况手动切换（无自动测速切流）。模式 2 的 CDN 节点是 **VLESS WebSocket**，模式 3 是 **VLESS XHTTP**（Mihomo 侧渲染为 `network: ws` 或 `network: xhttp` + `xhttp-opts`）。

---

## 3. 各客户端注意事项

- **模式 1（纯 VLESS Reality 直连）**：订阅只下发一个本机节点——Reality 直连（`flow=xtls-rprx-vision` + `public-key` / `short-id`），没有 CDN 备用节点，也没有 `cdnEdgeAddress`；直连不可用时只能换网络环境。
- **模式 2（VLESS Reality 直连 + CloudFront）**：订阅同时下发两个本机节点——Reality 直连与 CloudFront VLESS-WebSocket 节点。直连不可用时可先切到 CDN 节点。`cdnEdgeAddress` 只替换连接地址，SNI 与 WebSocket `Host` 仍是节点域名。
- **模式 3（VLESS Reality 直连 + Cloudflare 橙云）**：订阅同时下发 Reality 直连节点与橙云 VLESS XHTTP 节点（`mode: auto`，ALPN `h2`）；服务端用 `easy_x-cdn` 独立证书承载橙云回源，与直连证书隔离。`cdnEdgeAddress` 只替换连接地址，SNI 与 `Host` 仍是节点域名，**不要**把 SNI 改成优选域名。
- **Reality 通用要求**：服务端使用 Xray Core 生成 Reality 密钥，Mihomo 侧直连节点启用 `support-x25519mlkem768`（与服务端 X25519MLKEM768 混合密钥交换一致）。**时钟同步要求**：服务端已开启 2 分钟抗重放时间窗校验，客户端设备必须开启系统自动校时；若本机与服务端时钟偏差超过 2 分钟，握手会静默回落到伪装站导致直连失败。
- **iOS 客户端**：
  - 使用 `Shadowrocket（小火箭）` 仅获取节点列表（不包含服务端下发的分流规则），需在客户端内选好分流规则/配置（通常保持默认即可）。
  - 使用 `Clash Mi` 获取 Mihomo 订阅时直接下发全平台统一的 50 MiB 低内存模板（已默认关闭嗅探、`tcp-concurrent` 与 `store-fake-ip`，开启 `unified-delay` 使延迟测试不含握手往返，且不加载 `Country.mmdb`）。
- **Android Google FCM 推送**：
  - 若前台正常但后台收不到推送，请在系统与客户端中：① 关闭“允许绕过 VPN”，确保 Google Play 服务走代理；② 允许代理客户端与 Google Play 服务无限制后台运行；③ 重启设备清理旧 DNS 缓存。

---

## 4. 常见客户端排查

- **订阅更新失败（`i/o timeout` / `no such host`）**：多为本地 DNS 污染，可在客户端设置中开启自定义 DNS 覆写，填写 `https://223.5.5.5/dns-query` 或 `https://1.1.1.1/dns-query` 后重试。
- **订阅正常但无法连接**：
  1. 确认客户端内核版本满足要求（Mihomo ≥ 1.19.9），且未开启“跳过证书校验”；
  2. **Reality 直连无法连通**：检查客户端设备是否开启自动网络校时（服务端开启了 2 分钟时间窗校验，时钟偏差超过 2 分钟时握手会静默回落到伪装站；服务端也可按 [运维与排障指南](operations-guide.md#9-常见问题排查速查表) 用 `timedatectl` 核对 NTP）；
  3. 在 `PROXY` 分组切换到 CDN 节点，确认是否为单条直连线路受阻；
  4. 如仍异常或需调整优选地址/检查服务端状态，请参阅 [运维与排障指南](operations-guide.md)。
