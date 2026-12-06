# 前置准备手册

本手册说明部署 `easy_x` 前需准备的域名与云端凭据。

## 凭据需求一览

| 部署模式 | Cloudflare API Token 权限 | 其他凭据 |
| :--- | :--- | :--- |
| **模式 1 纯 Reality** | Zone Read + DNS Edit | — |
| **模式 2 Reality + CloudFront** | Zone Read + DNS Edit | AWS IAM 访问密钥 |
| **模式 3 Reality + CloudFlare** | Zone Read + DNS Edit + Zone Settings Read + Transform Rules Edit | Globalping API Token（可选，部署订阅时用于三网 IP 精选） |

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
- **模式 3**：需 2 个子域名（直连域名 + 橙云节点域名）；部署订阅时订阅链接同样走该橙云节点域名。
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

### 2.3 Cloudflare 控制台必选项（模式 3）

模式 3 经 Cloudflare 橙云代理 VLESS XHTTP 流量，安装前请在目标 Zone 控制台确认以下两项设置（`easy_x` 不修改 Zone 级开关）：

1. **SSL/TLS → Overview**：将加密模式设为 **Full (strict)**（安装与 `apply-cloud` 会自动校验）。
2. **Network → gRPC**：将开关设为 **On**（新域名默认关闭；关闭状态下 Cloudflare 会直接对 XHTTP 流式请求返回 `403`，公网验收阶段会通过 HTTP/2 gRPC 探活校验并提示，使用 `--verify-public` 时若未开启会导致本次安装验收失败并回滚；若 Zone 启用了严格 WAF / Bot Fight 规则，建议为 `/__easy_x_404_check__` 放行或跳过相应规则以免误拦探活，具体动作可用性视套餐而定）。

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

## 4. Globalping 凭据准备（模式 3 可选）

模式 3 如需启用 Cloudflare 三网 IP 精选（仅影响 Base64 订阅输出），安装时提供下方的 Globalping API Token；不提供则 Base64 动态优选回退为单个 CDN 节点，Mihomo 订阅始终保留直连与隐藏均载组（聚合 6 个固定大厂边缘域名节点，组名默认沿用安装时填写的 CDN 节点名并可通过 `cdnGroupName` 自定义，外加已配置的外部聚合节点），其余功能不受影响。

### 4.1 Globalping API Token

1. 使用 GitHub 账号登录 [Globalping Dashboard](https://dash.globalping.io/)。
2. 进入左侧 **Tokens → Generate a new token**，创建后立即保存（认证免费额度 500 tests/小时）。

该 Token 在安装时以 `0600` 权限保存至 `/etc/easy_x/globalping.token`，供后台每 3 小时自动刷新三网优选 IP。
