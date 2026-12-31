# 前置准备手册

本手册说明部署 `easy_x` 前需准备的域名与云端凭据。

> [!IMPORTANT]
> 本手册中的 `easy_x` 命令均需 `root` 权限：已以 `root` 登录时直接执行；非 `root` 用户请在命令前加 `sudo`。

## 凭据需求一览

| 部署模式 | Cloudflare API Token 权限 | 其他凭据 |
| :--- | :--- | :--- |
| **模式 1 纯 Reality** | Zone Read + DNS Edit | — |
| **模式 2 纯 CloudFlare** | Zone Read + DNS Edit + Zone Settings Read + Transform Rules Edit | — |
| **模式 3 Reality + CloudFront** | Zone Read + DNS Edit | AWS IAM 访问密钥 |
| **模式 4 Reality + CloudFlare** | Zone Read + DNS Edit + Zone Settings Read + Transform Rules Edit | — |

> [!NOTE]
> 订阅访问密码在 `easy_x install` 中交互生成或输入：回车自动生成单用户 Token；多用户可粘贴 `{"user1": "token1", "user2": "token2"}`（用户名 1–64 位字母/数字/`._-`；Token 8–128 位字母/数字/`._~-`，首字符为字母/数字/`._-`）。部署后用 `easy_x edit-sub` 管理。

## 1. 域名注册与 Cloudflare 托管

### 1.1 域名注册（Spaceship）

准备一个自有根域名（例如 `example.xyz`），推荐使用 [Spaceship](https://www.spaceship.com/) 注册：

> [!TIP]
> 6 位及以上纯数字 `.xyz` 域名（如 `123456.xyz`）享受注册局长期特惠，可直接选择注册 1 年并续费 9 年（一次购满 10 年）。

![Spaceship 注册账号示例](img/spaceship/spaceship-signup.svg)

![Spaceship 搜索可注册域名示例](img/spaceship/spaceship-domain-search.svg)

### 1.2 添加域名到 Cloudflare

1. 注册并登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)。
2. 点击 **Add a domain**，输入根域名并选择 **Free** 计划。

![Cloudflare 添加域名示例](img/cloudflare/cloudflare-add-domain.svg)

3. 复制 Cloudflare 分配的两条名称服务器（Nameservers）地址。

![Cloudflare 名称服务器示例](img/cloudflare/cloudflare-nameservers.svg)

### 1.3 修改域名名称服务器

1. 在域名注册商控制面板进入 **DNS / Nameservers** 设置。
2. 切换为自定义名称服务器，填入 Cloudflare 提供的两条地址并保存。

![Spaceship 域名管理器中修改名称服务器示例](img/spaceship/spaceship-nameservers.svg)

3. 等待 DNS 传播，确认 Cloudflare 控制台显示 **Active** 后进入下一步。

![Cloudflare 域名托管成功标记](img/cloudflare/cloudflare-domain-protected.svg)

### 1.4 域名规划

- 所有模式均使用同一 Cloudflare Zone 下的一级子域名（如 `node.example.com`、`sub.example.com`）。
- **模式 1**：部署订阅时需 2 个子域名（直连域名 + 订阅域名）；仅输出节点时需 1 个直连域名。
- **模式 2**：仅需 1 个橙云节点子域名；部署订阅时订阅链接同样走该橙云节点域名。
- **模式 3**：需 2 个子域名（直连域名 + 订阅/CloudFront 节点域名），交互安装时回源复用直连域名。
- **模式 4**：需 2 个子域名（直连域名 + 橙云节点域名）；部署订阅时订阅链接同样走该橙云节点域名。
- 所有相关子域名 DNS 记录均由 `easy_x` 自动创建与维护；若存在旧记录，安装时可按终端提示确认接管。

### 1.5 Cloudflare 控制台必选项（仅模式 2 / 4）

模式 2 / 4 的 CDN 链路为 `VLESS + XHTTP`，由 Caddy 以 `h2c://` 回源。安装前请在目标 Zone 控制台确认：

1. **SSL/TLS → Overview**：设为 **Full (strict)**（`easy_x` 安装与 `apply-cloud` 时会自动校验）。
2. **Network → gRPC**：**必须开启**（请保持开启）。客户端当前默认 `packet-up`，保留 `stream-up` 作为回退路径，而 `stream-up` 过 Cloudflare 依赖 gRPC 伪装，需在控制台人工开启并确认。
3. **SSL/TLS → Edge Certificates → Encrypted ClientHello (ECH)**：确认处于**开启**状态（Free 套餐默认开启）。Cloudflare 链路下发动态 ECH（外层 SNI 为 `cloudflare-ech.com`），客户端需能解析该域名的 DNS HTTPS(65) 记录；报告异常时先用 `dig +short cloudflare-ech.com https` 或 DoH 查询确认返回含 `ech=` 的记录。
4. **Security → WAF / Bot Fight Mode**（如已开启）：放行 `/__easy_x_404_check__`、`/subscribe` 与 `/sub`，保障公网探活与订阅鉴权正常通过。

## 2. Cloudflare API Token 准备（全模式）

### 2.1 权限明细

遵循最小权限原则，只授权目标 Zone（Zone policy 的 `Include` + 指定域名）：

| 权限项（控制台名称） | 适用模式 | 作用 |
| :--- | :--- | :--- |
| `Zone Read` | 全模式 (1–4) | 读取目标 Zone 状态与 ID |
| `DNS Edit` | 全模式 (1–4) | 管理 A、CNAME 及证书验证（TXT）记录 |
| `Zone Settings Read` | 模式 2 / 4 | 校验 Zone SSL/TLS 为 `Full (strict)` |
| `Transform Rules Edit` | 模式 2 / 4 | 配置 `X-Easy-X-Origin-Key` 请求头规则 |

权限项名称取自 Cloudflare 官方 [API token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)。在控制台权限选择框里直接搜索这些名称（如 `Transform Rules`）勾选即可；分组标题（如 `DNS & Zones`、`Rules & Configuration`）仅作界面归类。

Token 在安装时通过隐藏输入提供，并以 `0600` 权限保存于 `/etc/easy_x/cloudflare.token`。

### 2.2 创建步骤

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，进入 **My Profile → API Tokens → Create token**（新版控制台路径为 **Manage account → Settings → User settings → API credentials → API tokens**）。
2. 选择 **Start from scratch**，再选 **Start with a Zone policy**。
3. 在 **Include** 下仅选择单个目标域名（旧版界面为 **Zone Resources → Specific zone**）。
4. 按上表搜索并勾选对应模式的权限项（可一次选中多个）。
5. 点击 **Continue to summary** 核对目标 Zone 与权限，再点 **Create token**；token secret 只显示一次，立即复制妥善保存。

![Cloudflare Token Zone policy 配置示意图](img/cloudflare/cloudflare-api-token-easy-x.svg)

## 3. AWS 凭证准备（模式 3）

模式 3 使用 **AWS CloudFront Flat-Rate Free 套餐**（固定 `$0/月`，含 100 GB/月基准流量与 100 万次请求），由 `easy_x` 自动安装官方 AWS CLI v2 并编排 ACM 证书、受管 AWS WAF Web ACL（默认 `Allow`）与全球分发。AWS 密钥仅存于进程内存，本机内置 `100 GiB`（约 `107.4 GB`）月度下行保护。

> [!IMPORTANT]
> - **账号资格**：需使用已升级为标准付费计划的 AWS 账号，单账号最多开通 3 个 CloudFront Free 套餐。
> - **主机 AWS CLI**：由 `easy_x` 自动管理。`install` 与 `apply-cloud` 自动安装或更新至最新官方 **AWS CLI v2**（≥ `2.36.12`，含 `pricing-plan-manager`，经内嵌固定指纹 AWS 公钥验签）；`uninstall` 与 `purge-cloud` 复用已达标的本机版本并在版本不足时自动升级。自检运行 `aws --version`，确认 `/usr/local/bin/aws` 优先且版本达标即可。

### 3.1 注册与登录

1. 通过 [AWS 国际区注册入口](https://signin.aws.amazon.com/signup?request_type=register) 完成账号注册。
2. 使用根用户邮箱登录 [AWS 管理控制台](https://console.aws.amazon.com/)；若为新注册的 Free Tier 账号，需在账单控制台将账号升级为标准付费计划以解锁 Flat-Rate 套餐资格。

### 3.2 创建最小权限策略与 IAM 用户

#### 1. 创建策略 `EasyXCloudFrontPolicy`

进入 **IAM → Policies → Create policy → JSON**，粘贴以下策略并命名为 `EasyXCloudFrontPolicy`：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ACMCertificateManagement",
      "Effect": "Allow",
      "Action": [
        "acm:RequestCertificate",
        "acm:DescribeCertificate",
        "acm:AddTagsToCertificate",
        "acm:ListCertificates",
        "acm:ListTagsForCertificate",
        "acm:DeleteCertificate"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:RequestedRegion": "us-east-1"
        }
      }
    },
    {
      "Sid": "CloudFrontDistributionManagement",
      "Effect": "Allow",
      "Action": [
        "cloudfront:CreateDistribution",
        "cloudfront:GetDistribution",
        "cloudfront:GetDistributionConfig",
        "cloudfront:UpdateDistribution",
        "cloudfront:ListDistributions",
        "cloudfront:ListDistributionsByWebACLId",
        "cloudfront:DeleteDistribution"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudFrontFlatRateWaf",
      "Effect": "Allow",
      "Action": [
        "wafv2:CreateWebACL",
        "wafv2:GetWebACL",
        "wafv2:ListWebACLs",
        "wafv2:DeleteWebACL",
        "wafv2:TagResource",
        "wafv2:ListTagsForResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudFrontFlatRateSubscription",
      "Effect": "Allow",
      "Action": [
        "pricingplanmanager:CreateSubscription",
        "pricingplanmanager:GetSubscription",
        "pricingplanmanager:ListSubscriptions",
        "pricingplanmanager:CancelSubscription",
        "cloudwatch:GetMetricData",
        "freetier:GetAccountPlanState",
        "shield:ListProtections"
      ],
      "Resource": "*"
    }
  ]
}
```

`CloudFrontFlatRateSubscription` 里的 `cloudwatch:GetMetricData`、`freetier:GetAccountPlanState`、`shield:ListProtections` 是 `CreateSubscription` 核验账号资格与历史用量所必需的只读权限（AWS 托管策略 `PricingPlanManagerFullAccess` 同样包含这三项）；缺少 `cloudwatch:GetMetricData` 时订阅会以 `AccessDeniedException: Unable to verify historical usage because the caller lacks permission to read CloudWatch metrics` 失败。这三项均为只读权限。

#### 2. 创建用户并附加策略

进入 **IAM → Users → Create user**，填写用户名 `easy_x-cloudfront-deployer`，选择 **Attach policies directly** 并勾选 `EasyXCloudFrontPolicy` 完成创建。

![AWS IAM 添加权限：选择直接附加策略](img/aws/aws-iam-attach-policy.svg)

#### 3. 创建访问密钥

进入该用户的 **Security credentials → Access keys → Create access key**，使用案例选择 **在 AWS 之外运行的应用程序**，创建后妥善保存 **Access Key ID** 与 **Secret Access Key**。

![AWS IAM 创建访问密钥：选择在 AWS 之外运行的应用程序](img/aws/aws-iam-create-access-key.svg)
