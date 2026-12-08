# 客户端使用指南

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可；随时执行 `sudo easy_x show` 重新查看。订阅接口自动识别客户端类型并下发对应格式，也可在链接末尾追加 `&flag=singbox|clash|base64` 强制指定，追加 `&node=all` 合并可选节点。

- **订阅产物**：全模式统一产出 6 份（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`、`singbox.json`、`singbox-all.json`）。
- **订阅与节点名称**：订阅名默认 `EASY-X`（字母/数字/`._-`），直连节点名与 CDN 节点名可在安装或 `sudo easy_x edit-sub` 中随时自定义。
- **单节点模式**：安装时选择仅输出节点 URI 时，直接将节点链接导入客户端即可。

## 1. 客户端推荐与下载

| 平台 | 推荐客户端（Mihomo / 通用） | 官方 sing-box 客户端（全模式） |
| :--- | :--- | :--- |
| **Windows** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [sing-box for Windows (SFW)](https://sing-box.sagernet.org/clients/) |
| **macOS** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [sing-box for macOS (SFM)](https://sing-box.sagernet.org/clients/) |
| **Android** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [sing-box for Android (SFA)](https://sing-box.sagernet.org/clients/) |
| **iOS / iPadOS**（外区 Apple ID） | [Clash Mi](https://clashmi.app/download)、[Shadowrocket（小火箭）](https://apps.apple.com/us/app/shadowrocket/id932747118) | [sing-box for iOS (SFI)](https://sing-box.sagernet.org/clients/) |
| **Linux** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Mihomo Core](https://github.com/MetaCubeX/mihomo/releases) | [sing-box for Linux (SFL)](https://sing-box.sagernet.org/clients/) |

内核要求：**Mihomo ≥ 1.19.9**，官方 sing-box 客户端需 **sing-box ≥ 1.14**，均保持开启 TLS 证书校验。

## 2. 导入与使用

1. 复制订阅链接，在客户端中新建远程订阅（Remote Profile）并更新（Mihomo 与官方 sing-box 客户端直接粘贴同一链接即可自动识别）。
2. 保持**规则（Rule）模式**：国内与局域网流量自动直连，境外流量走 `PROXY` 分组。
3. 模式 3/4 的 `PROXY` 分组同时包含直连与 CDN 备选节点，可按网络环境自由切换。

## 3. 各模式与平台说明

- **模式 1（纯 Reality）**：下发单个 VLESS Reality 直连节点。
- **模式 2（纯 CloudFlare）**：下发橙云 VLESS HTTPUpgrade 节点（ALPN `http/1.1`）。Mihomo 订阅 `PROXY` 分组包含 1 个隐藏的 `<CDN 名称>-负载均衡` 组（内置 6 个固定大厂 Cloudflare 边缘域，按连接 `round-robin` 轮询，`hidden: true`）与 1 个面板可见的 `<CDN 名称>-自动选优` `url-test` 组（`hidden: false`，6 域自动选最快）；两个组名都从 `cf_node_prefix` 继承，可在 `sudo easy_x edit-sub` 中用 `cdnGroupName` 改基名；官方 sing-box 订阅只把这 6 个固定大厂域聚合进一个 `urltest` 组（tag 同为 `<CDN 名称>-自动选优`）；Base64 订阅平铺输出单 CDN 节点与 6 个固定大厂域，不带分组。
- **模式 3（Reality + CloudFront）**：下发 Reality 直连与 CloudFront VLESS WebSocket 节点，CDN 聚合结构同模式 2/4（内置 6 个固定 AWS 边缘域：Mihomo 隐藏 `<CDN 名称>-负载均衡` 组 + 面板可见的 `<CDN 名称>-自动选优` `url-test` 组，sing-box `urltest` 组，Base64 平铺单 CDN 节点与 6 个固定边缘域）；`cdnEdgeAddress` 仍只替换该单 CDN 节点的连接地址，SNI 与 `Host` 保持节点域名。
- **模式 4（Reality + CloudFlare）**：下发 Reality 直连与橙云 VLESS HTTPUpgrade 节点（ALPN `http/1.1`），CDN 聚合结构同模式 2（Mihomo 隐藏 `<CDN 名称>-负载均衡` 组 + 面板可见的 `<CDN 名称>-自动选优` `url-test` 组，sing-box 只有 `urltest` 组，Base64 平铺）；sing-box 订阅只收录 `fp` 在受支持名单内的 VLESS Reality 外部节点，`xhttp` 节点与不受支持的指纹会被排除（完整列表仍在 Mihomo / Base64 订阅中）。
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
