# 客户端使用指南

> [!IMPORTANT]
> 本手册中的 `easy_x` 命令均需 `root` 权限：已以 `root` 登录时直接执行；非 `root` 用户请在命令前加 `sudo`。

安装完成后直接输出订阅链接与节点 URI，复制订阅链接导入客户端即可；随时执行 `easy_x show` 重新查看。订阅接口自动识别客户端类型并下发对应格式，也可在链接末尾追加 `&flag=clash|base64` 强制指定，追加 `&node=all` 合并可选节点。

- **订阅产物**：全模式统一产出 4 份（`base64.txt`、`base64-all.txt`、`mihomo.yaml`、`mihomo-all.yaml`）。Clash 系 `User-Agent`（如 `clash` / `mihomo` / `stash` / `flclash` / `verge` / `bettbox`）或 `&flag=clash|mihomo|meta|stash|yaml` 下发 YAML；其余客户端或 `&flag=base64|uri|v2ray|shadowrocket` 下发 Base64 节点列表。
- **订阅与节点名称**：订阅名默认 `EASY-X`（字母/数字/`._-`），直连节点名与 CDN 节点名可在安装或 `easy_x edit-sub` 中随时自定义。
- **单节点模式**：安装时选择仅输出节点 URI 时，直接将节点链接导入客户端即可。

### 0. 从旧版本升级请注意

- **订阅格式**：仅产出 Base64 与 Mihomo YAML 共 4 份文件，旧版 `singbox.json` / `singbox-all.json` 不再生成。
- **sing-box 分发已下线**：`?flag=singbox` / `?flag=sing-box` 与 sing-box 客户端 `User-Agent` 匹配已移除，拉取会**静默回落为 Base64 节点列表**（表现为「能下载但格式不对」），请改用 Mihomo 系或通用 Xray 客户端。
- **服务端内核**：已替换为 Xray-Core，旧版节点需先卸载再重装，详见 [运维与排障指南](operations-guide.md#73-从旧版sing-box-内核迁移)。

## 1. 客户端推荐与下载

| 平台 | 推荐客户端（Mihomo / 通用） | 通用 Xray 客户端（全模式） |
| :--- | :--- | :--- |
| **Windows** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [v2rayN](https://github.com/2dust/v2rayN/releases) |
| **macOS** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | Shadowrocket（小火箭）、Happ、OneXray |
| **Android** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Meta for Android](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Bettbox](https://github.com/appshubcc/Bettbox/releases) | [v2rayNG](https://github.com/2dust/v2rayNG/releases) |
| **iOS / iPadOS**（外区 Apple ID） | [Clash Mi](https://clashmi.app/download)、[Shadowrocket（小火箭）](https://apps.apple.com/us/app/shadowrocket/id932747118) | Shadowrocket（小火箭）、Happ、OneXray |
| **Linux** | **[FlClash](https://github.com/chen08209/FlClash/releases)**（首选）、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Mihomo Core](https://github.com/MetaCubeX/mihomo/releases) | [v2rayN](https://github.com/2dust/v2rayN/releases) |

内核要求：Mihomo 客户端需 **Mihomo ≥ 1.19.23**；Xray 系客户端需支持 XHTTP 传输（v2rayN / v2rayNG 近一年版本、Shadowrocket 较新版本、Happ、OneXray），均保持开启 TLS 证书校验。

## 2. 导入与使用

1. 复制订阅链接，在客户端中新建远程订阅（Remote Profile）并更新（直接粘贴同一链接即可：Mihomo 内核客户端拿到 `mihomo.yaml`，v2rayN / v2rayNG 等 Xray 客户端拿到 Base64 节点列表）。
2. 保持**规则（Rule）模式**：国内与局域网流量自动直连，境外流量走 `PROXY` 分组。
3. 模式 3/4 的 `PROXY` 分组同时包含直连与 CDN 备选节点，可按网络环境自由切换。

## 3. 各模式与平台说明

- **模式 1（纯 Reality）**：单条 VLESS Reality 直连节点。
- **模式 2（纯 CloudFlare）**：橙云 `VLESS + XHTTP`（`alpn=h2`、客户端 `mode=stream-up`、服务端 `mode: auto`、含 XMUX 复用），搭配 6 个固定 Cloudflare 边缘域。
- **模式 3（Reality + CloudFront）**：Reality 直连 + CloudFront `VLESS + WebSocket`（`alpn=http/1.1`），搭配 6 个固定 AWS 边缘域。
- **模式 4（Reality + CloudFlare）**：Reality 直连 + 橙云 `VLESS + XHTTP`（参数同模式 2）。
- **CDN 订阅聚合结构（模式 2 / 3 / 4 共用）**：
  - **Mihomo**：`PROXY` 内挂一个隐藏的 6 域优选组——`<CDN 名称>-自动选优`（`url-test`，`hidden: true`、`lazy: true`，不在面板单独展开，也不输出单 CDN 节点）。基名继承 `cf_node_prefix`，可在 `easy_x edit-sub` 中通过 `cdnGroupName` 自定义。
  - **Base64**：平铺输出单 CDN 节点 + 6 个固定边缘域（模式 3 / 4 另含直连节点），不带分组。
  - **自定义节点与接入地址**：`cdnEdgeAddress` 在任意 CDN 模式可设，仅替换 Base64 单 CDN 节点的连接地址（SNI 与 `Host` 保持原域名）；外部聚合节点同时写入 Base64 与 Mihomo。
- **时钟同步**：Reality 校验 2 分钟时间窗，客户端需开启系统自动网络校时。
- **iOS**：`Clash Mi` 复用统一的 50 MiB 低内存 Mihomo 模板；`Shadowrocket` 导入节点后启用内置分流规则即可。
- **Android Google FCM**：在系统与客户端中将 Google Play 服务设为走代理并允许后台无限制运行，调整后重启设备生效。

### 3.1 XHTTP 与 XMUX（模式 2 / 4）

- **为何用 `stream-up`**：上行走独立 HTTP/2 流持续发送，不必逐块建请求；服务端固定 `mode: auto`（兼容 `stream-up` / `packet-up` / `stream-one`），客户端热切模式无需改服务端。
- **XMUX 复用参数**：在单条 HTTP/2 连接上并发多条上行流，降低握手开销与请求数。Mihomo 下发 `reuse-settings`（`max-concurrency: "8-16"`、`c-max-reuse-times: "64-128"`、`h-max-request-times: "400-800"`、`h-max-reusable-secs: "900-1800"`）；Base64 在 `extra.xmux` 写入等价驼峰字段。
- **异常排查**：若测速或上行异常，可在客户端将 `mode` 临时改用 `packet-up` 排查（服务端无需改动）。

## 4. 常见问题排查

- **Mihomo 低于 1.19.23**：不识别 `reuse-settings` / XMUX 时会静默忽略，链路仍可通但失去并发复用收益；升级至 ≥ 1.19.23 即自动生效。
- **订阅更新超时或解析失败**：在客户端开启自定义 DNS 覆写，填写 `https://223.5.5.5/dns-query` 或 `https://1.1.1.1/dns-query` 后重试。
- **订阅正常但无法连接**：
  1. 确认内核版本（Mihomo ≥ 1.19.23）并开启证书校验。
  2. 确认设备已开启系统自动网络校时（Reality 直连要求两端时钟偏差在 2 分钟内）。
  3. 在 `PROXY` 分组切换至 CDN 节点排查单条链路问题。
  4. 服务端排查详见 [运维与排障指南](operations-guide.md#9-常见问题排查)。
