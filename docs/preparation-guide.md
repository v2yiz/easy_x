# 前置准备手册

本手册说明部署 `easy_x` 前需准备的域名与云端凭据。

## 凭据需求一览

| 部署模式 | Cloudflare API Token 权限 | 其他凭据 |
| :--- | :--- | :--- |
| **模式 1 纯 Reality** | Zone Read + DNS Edit | — |
| **模式 2 Reality + CloudFront** | Zone Read + DNS Edit | AWS IAM 访问密钥 |
| **模式 3 Reality + CloudFlare** | Zone Read + DNS Edit + Zone Settings Read + Transform Rules Edit | — |
| **模式 4 Reality + Gcore** | Zone Read + DNS Edit | Gcore Permanent API Token + Globalping API Token |

> [!NOTE]
> 订阅访问密码在 `easy_x install` 交互中生成或输入：回车自动生成单用户 Token；多用户可直接粘贴 `{"user1": "token1", "user2": "token2"}`（用户名 1–64 位字母/数字/`._-`，Token 8–128 位字母/数字/`._~-`）。安装后通过 `sudo easy_x edit-sub` 管理用户 Token。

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
- **模式 2**：需 2 个子域名（直连域名 + 订阅/CloudFront 节点域名），回源默认复用直连域名。
- **模式 3**：需 2 个子域名（直连域名 + 橙云节点域名）。
- **模式 4**：需 2 个子域名（直连域名 + Gcore 节点/订阅域名），回源默认复用直连域名，并由安装器自动配置 `_acme-challenge` 的 NS 委派。
- 所有相关子域名 DNS 记录均由 `easy_x` 自动创建与维护；若存在旧记录，安装时可按终端提示确认接管。

## 2. Cloudflare API Token 准备（全模式）

### 2.1 权限明细

遵循最小权限原则，将作用域限定到目标 Zone（`Specific zone`）：

| 权限项 | 适用模式 | 作用 |
| :--- | :--- | :--- |
| `Zone / Zone / Read` | 全模式 (1–4) | 读取目标 Zone 状态与 ID |
| `DNS / Zone / Edit` | 全模式 (1–4) | 管理 A、CNAME、NS 及证书验证记录 |
| `Zone Settings / Zone / Read` | 模式 3 | 校验 Zone SSL/TLS 为 `Full (strict)` |
| `Transform Rules / Zone / Edit` | 模式 3 | 配置 `X-Easy-X-Origin-Key` 请求头规则 |

Token 在安装时通过隐藏输入提供，并以 `0600` 权限保存于 `/etc/easy_x/cloudflare.token`。

### 2.2 创建步骤

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，进入 **My Profile → API Tokens → Create Token**。
2. 选择 **Start with a Zone policy**（或 **Create Custom Token**）。
3. **Zone Resources** 选择 `Include → Specific zone → 目标域名`。
4. 按上表勾选对应模式的权限项，点击 **Continue to summary** 创建并妥善保存。

![Cloudflare Token Zone policy 配置示意图](img/cloudflare/cloudflare-api-token-easy-x.svg)

## 3. AWS 凭证准备（模式 2）

模式 2 使用 AWS CloudFront 与 AWS Certificate Manager (ACM) 证书。AWS 密钥仅在当前进程内存中使用，安装后本机内置 985 GiB 月度流量熔断保护。

### 3.1 注册与登录

1. 通过 [AWS 国际区注册入口](https://signin.aws.amazon.com/signup?request_type=register) 完成账号注册。
2. 使用根用户邮箱登录 [AWS 管理控制台](https://console.aws.amazon.com/)。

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
      "Sid": "CallerIdentity",
      "Effect": "Allow",
      "Action": ["sts:GetCallerIdentity"],
      "Resource": "*"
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
        "cloudfront:DeleteDistribution"
      ],
      "Resource": "*"
    }
  ]
}
```

#### 2. 创建用户并附加策略

进入 **IAM → Users → Create user**，填写用户名 `easy_x-cloudfront-deployer`，选择 **Attach policies directly** 并勾选 `EasyXCloudFrontPolicy` 完成创建。

![AWS IAM 添加权限：选择直接附加策略](img/aws/aws-iam-attach-policy.svg)

#### 3. 创建访问密钥

进入该用户的 **Security credentials → Access keys → Create access key**，使用案例选择 **在 AWS 之外运行的应用程序**，创建后妥善保存 **Access Key ID** 与 **Secret Access Key**。

![AWS IAM 创建访问密钥：选择在 AWS 之外运行的应用程序](img/aws/aws-iam-create-access-key.svg)

## 4. Gcore 与 Globalping 凭据准备（模式 4）

模式 4 只需准备两个 API Token，所有 Gcore CDN 与 DNS 资源由安装器自动创建。本机内置 911 GiB 月度双向计费流量熔断保护（对应 Gcore 免费额度 1 TB 流量）。

### 4.1 Gcore Permanent API Token

1. 登录 [Gcore 控制台](https://portal.gcore.com/)，确认已开通 **CDN** 与 **DNS（Managed DNS）**（均选 **Free** 计划即可）。
2. 进入右上角头像 → **Profile → API tokens → Create token**。
3. 选择 **Permanent API token**，权限角色选择 **Administrators**，创建后立即保存。

该 Token 仅在当前进程内存中使用；后续执行 `apply-cloud`、`uninstall` 或 `purge-cloud` 时通过交互输入或环境变量 `EASY_X_GCORE_API_TOKEN` 提供。

### 4.2 Globalping API Token

1. 使用 GitHub 账号登录 [Globalping Dashboard](https://dash.globalping.io/)。
2. 进入左侧 **Tokens → Generate a new token**，创建后立即保存（认证免费额度 500 tests/小时）。

该 Token 在安装时以 `0600` 权限保存至 `/etc/easy_x/globalping.token`，供后台每 2 小时自动刷新三网优选 IP。
