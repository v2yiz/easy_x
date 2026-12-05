# 客户端使用指南

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可；随时执行 `sudo easy_x show` 重新查看。订阅接口自动识别客户端类型并下发对应格式，也可在链接末尾追加 `&flag=clash|base64` 强制指定，追加 `&node=all` 合并可选节点。

- **4 份固定订阅产物**：`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`。
- **订阅名称**：默认 `EASY-X`，可在安装或 `sudo easy_x edit-sub` 中自定义（字母/数字/`._-`）。
- **单节点模式**：安装时选择仅输出节点 URI 时，直接将节点链接导入客户端即可。

## 1. 客户端推荐与下载

| 平台 | 推荐客户端 |
| :--- | :--- |
| **Windows** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **macOS** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **Android** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **iOS / iPadOS**（外区 Apple ID） | [Clash Mi](https://clashmi.app/download)、[Shadowrocket（小火箭）](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| **Linux** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Mihomo Core](https://github.com/MetaCubeX/mihomo/releases) |

内核要求：**Mihomo ≥ 1.19.9**，保持开启 TLS 证书校验。

## 2. 导入与使用

1. 复制订阅链接，在客户端中新建远程订阅（Remote Profile）并更新。
2. 保持**规则（Rule）模式**：国内与局域网流量自动直连，境外流量走 `PROXY` 分组。
3. 模式 2/3 的 `PROXY` 分组同时包含直连与 CDN 备选节点，可按网络环境自由切换。

## 3. 各模式与平台说明

- **模式 1（纯 Reality）**：下发单个 VLESS Reality 直连节点。
- **模式 2（Reality + CloudFront）**：下发 Reality 直连与 CloudFront VLESS WebSocket 节点；`cdnEdgeAddress` 替换连接地址，SNI 与 `Host` 保持节点域名。
- **模式 3（Reality + CloudFlare）**：下发 Reality 直连与橙云 VLESS XHTTP 节点（`mode: stream-up`，ALPN `h2`；mihomo 的 `auto` 在非 Reality 场景会被解释为 `packet-up`，服务端 `scStreamUpServerSecs` 保活因此不生效，改为 `stream-up` 后该保活才真正工作）；配置 Globalping Token 时下发 `备用-CDN-AUTO`（自动测速组，面板可见，内核每 5 分钟自测一轮全部优选节点，仅当有节点比当前快 25ms 以上才切换）、隐藏负载均衡组 `备用-CDN-AUTO-均衡`（`round-robin` 轮询全部优选 IP，位于 `PROXY` 中紧跟 `备用-CDN-AUTO`）与去重后的最多 6 个三网优选节点（不逐个平铺进 `PROXY` 分组），未配置时回退为单节点（SNI 与 `Host` 保持节点域名）；无论是否配置 Token，都另发 6 个固定大厂边缘域名节点（`shops.myshopify.com`、`www.notion.so`、`www.visa.com.sg`、`www.canva.com`、`www.digitalocean.com`、`time.is`），收在手动切换组 `备用-CDN-固定`，晚高峰链路被限速时可在客户端手动锁到指定大厂段，末项另附隐藏负载均衡组 `备用-CDN-均衡`（默认不选中，切过去按连接轮询 6 个大厂边缘域以分散单 IP 限速）。
- **时钟同步**：Reality 启用 2 分钟时间窗校验，客户端设备需开启系统自动网络校时。
- **iOS**：`Clash Mi` 直接使用全平台统一的 50 MiB 低内存 Mihomo 模板；`Shadowrocket` 获取节点列表后使用内置分流规则即可。
- **Android Google FCM 推送**：在系统与客户端中确保 Google Play 服务走代理并允许后台无限制运行，调整后重启设备生效。

## 4. 常见问题排查

- **订阅更新超时或解析失败**：在客户端开启自定义 DNS 覆写，填写 `https://223.5.5.5/dns-query` 或 `https://1.1.1.1/dns-query` 后重试。
- **订阅正常但无法连接**：
  1. 确认内核版本（Mihomo ≥ 1.19.9）并开启证书校验。
  2. 确认设备已开启系统自动网络校时（Reality 直连要求两端时钟偏差在 2 分钟内）。
  3. 在 `PROXY` 分组切换至 CDN 节点排查单条链路问题。
  4. 服务端排查详见 [运维与排障指南](operations-guide.md#9-常见问题排查)。
