# 前置准备手册

本手册介绍使用 `easy_x` 部署各个模式前，需要在域名注册商、Cloudflare 准备的资源与凭据：**域名注册与 Cloudflare 托管**、**Cloudflare API Token**（全模式）、**AWS 访问密钥**（仅模式 2）与 **Gcore API Token + Globalping Token**（仅模式 4）。

## 凭据需求一览

| 部署模式 | Cloudflare API Token 权限要求 | AWS 访问密钥（IAM） |
| :--- | :--- | :---: |
| **模式 1 纯 Reality** | Zone Read + DNS Edit | 不需要 |
| **模式 2 Reality + CloudFront** | Zone Read + DNS Edit | **需要** |
| **模式 3 Reality + CloudFlare** | Zone Read + DNS Edit + Zone Settings Read + Transform Rules Edit | 不需要 |
| **模式 4 Reality + Gcore** | Zone Read + DNS Edit（另需 Gcore API Token、Globalping Token） | 不需要 |

> [!NOTE]
> **订阅访问密码（Owner Token）无需提前准备**：`easy_x install` 会提示输入；直接回车自动生成单个 Token。需要多用户时粘贴 `{"user1": "token1", "user2": "token2"}`（单行或多行均可；用户名 1-64 位字母/数字/`._-`，Token 8-128 位字母/数字/`._~-`）。该提示明文回显（便于粘贴与核对）；安装后增删改 Token 用 `easy_x edit-sub`（见[运维手册 §5](operations-guide.md)）。

---

## 1. 域名注册与 Cloudflare 托管

### 1.1 域名注册（Spaceship）

部署代理服务需要一个由你控制的顶级域名（根域名，例如 `example.xyz`），推荐使用 [Spaceship](https://www.spaceship.com/) 注册：

> [!TIP]
> **核心技巧：6 位数字及以上 `.xyz`（注册首年 + 续费 9 年）**
> - **必须是 6 位数字及以上纯数字**（例如 `123456.xyz`、`891234.xyz`）。这是 `.xyz` 注册局的专属特惠规则，**字母、英文单词或 5 位及以下数字不享受该优惠**。
> - **购买策略：注册首年，续费 9 年**。在 Spaceship 搜索未被注册的 6 位及以上纯数字 `.xyz`，加入购物车后选择注册 1 年并续费 9 年（一次性购满 10 年）。

注册完成后，保存好 Spaceship 账号、到期日与恢复邮箱。

![Spaceship 注册账号示例](img/spaceship/spaceship-signup.svg)

![Spaceship 搜索可注册域名示例](img/spaceship/spaceship-domain-search.svg)

### 1.2 在 Cloudflare 添加域名

`easy_x` 依赖 Cloudflare 权威 DNS 自动化管理解析记录及签发证书（免费计划即可满足全模式需求）：

1. 打开 [Cloudflare 注册页](https://dash.cloudflare.com/sign-up)，注册并登录账号。
2. 进入 [Cloudflare Dashboard](https://dash.cloudflare.com/)，点击 **Add a domain**，输入刚注册的根域名（例如 `example.com`）。
3. 方案选择 **Free**（免费计划即可）。

![Cloudflare 添加域名示例](img/cloudflare/cloudflare-add-domain.svg)

4. Cloudflare 会自动为该域名分配两条专属权威名称服务器（Nameservers，例如 `ns1.cloudflare.com` 与 `ns2.cloudflare.com`），复制这两条服务器地址。

![Cloudflare 名称服务器示例](img/cloudflare/cloudflare-nameservers.svg)

### 1.3 在域名注册商修改名称服务器（DNS 委派）

1. 回到你的域名注册商控制面板，找到域名的 **DNS / Nameservers** 管理页面。
2. 将默认的名称服务器修改为自定义，完整填入 Cloudflare 给出的两条名称服务器并保存。

![Spaceship 域名管理器中修改名称服务器示例](img/spaceship/spaceship-nameservers.svg)

3. 等待全球 DNS 传播生效，刷新 Cloudflare 控制台，直到域名状态出现绿色勾选并显示 **Active**（或提示 **Your domain is now protected by Cloudflare**）。必须确认状态变为 Active 后再继续后续步骤。

![Cloudflare 域名托管成功标记](img/cloudflare/cloudflare-domain-protected.svg)

### 1.4 本项目对域名的规划与要求

- **全模式使用同一 Zone 下的一级子域名**：所有模式都使用同一个 Zone 下的子域名（如 `node.example.com`、`cf.example.com`），根域名（apex）本身仅用于托管 Zone，不作为节点/直连/订阅/回源域名——`easy_x install` 会直接拒绝等于 Zone 顶点的域名（卸载按后缀作用域清理记录，顶点会把整个 Zone 算进作用域）。
- **各模式需要的子域名**：模式 1 需要两个（直连伪装域名 + 订阅域名，各一张 Let's Encrypt 证书）；模式 2 需要两个（直连域名 + 订阅域名，回源域名默认复用直连域名）；模式 3 需要两个（直连域名 + 橙云回源节点域名）。
- **模式 4（Gcore）**：需要两个域名，且订阅域名必须与 Gcore 节点域名相同（单入口），回源域名默认复用直连域名；另需在 Gcore 账号开启 Managed DNS（Free 计划即可）以便边缘证书走 DNS-01，`easy_x` 会自动把 `_acme-challenge.<节点域名>` 以 NS 委派给 `ns1.gcorelabs.net` / `ns2.gcdn.services`。安装时选择**不部署订阅**就不需要订阅域名：模式 1 减为一个（直连域名，只签一张证书），模式 2 仍需两个（订阅域名兼作 CloudFront 节点域名，但不再建订阅站），模式 3 仍为两个；模式 4 的订阅域名仍必填（它兼作 Gcore CDN 节点域名），只是不再建订阅站。
- **切勿提前在控制台手动添加同名子域名 DNS 记录**：`easy_x` 在创建/更新 DNS 记录时会检查记录归属注释（`easy_x-managed`），若存在非 `easy_x` 管理的同名记录则默认拒绝覆盖并报错中止；在交互终端运行 `install` / `apply-cloud` 时，会在该记录处列出内容并询问是否接管（见下一条）；没有终端时直接拒绝覆盖。
- **旧记录冲突清理**：若域名此前留有同名 A、AAAA 或 CNAME 记录（例如旧部署工具留下的），请在安装前先在 Cloudflare 控制台手动清理；也可以在安装/收敛进行到该记录时按终端提示现场选择是否接管并覆盖（接管后注释即变为 `easy_x-managed`，后续运行不再提示）。

---

## 2. Cloudflare API Token 准备（全模式）

部署时需提供已托管目标域名的 Cloudflare API Token，用于自动化 DNS 解析、证书签发与回源规则配置。

### 2.1 权限明细对照

请遵循最小权限原则，仅授予目标 Zone（`Specific zone`）所需的权限：

| 权限分类与项目 | 适用模式 | 作用说明 |
| :--- | :--- | :--- |
| `Zone / Zone / Read` | 全模式 (1-4) | 读取目标 Zone 状态与 ID |
| `DNS / Zone / Edit` | 全模式 (1-4) | 自动管理 A、CNAME、NS 及 ACM/Certbot DNS 验证记录 |
| `Zone Settings / Zone / Read` | 模式 3 | 校验 Zone SSL/TLS 是否为 `Full (strict)` |
| `Transform Rules / Zone / Edit` | 模式 3 | 写入 `X-Easy-X-Origin-Key` 请求头改写规则（`http_request_late_transform`） |

> [!NOTE]
> - **模式 1** 只用 Cloudflare 作权威 DNS 与 DNS-01 签发：两条灰云 `A` 记录（直连域名、订阅域名）指向本机，**只需 Zone Read 与 DNS Edit**。
> - **模式 2** 边缘证书由 AWS ACM 托管，Cloudflare 仅作权威 DNS，**只需 Zone Read 与 DNS Edit**。
> - **模式 3** 橙云回源仍走公网 `443`：Cloudflare 边缘通过请求头改写规则注入 `X-Easy-X-Origin-Key`，Xray 将非 Reality 握手回落给本机 Caddy 校验，不另开回源端口，也不需要 `WebSockets` 开关。`easy_x` 只读校验 `Full (strict)`，不会自动修改 Zone 级设置。
> - **模式 4** 除 A/CNAME 外还会写两条带 `easy_x-managed` 注释的 `_acme-challenge.<订阅域名>` **NS 委派**（指向 Gcore Managed DNS），因此 Token 仍需覆盖该 Zone 的 `DNS Edit`；不需要 Zone Settings 与 Transform Rules 权限。
> - Token 在安装时通过隐藏交互输入，以 `0600` 权限安全保存于 `/etc/easy_x/cloudflare.token`。

### 2.2 控制台创建步骤

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，进入右上角头像 → **My Profile** → **API Tokens** → **Create Token**。
2. 选择 **Start with a Zone policy**（或 Create Custom Token）。
3. **Scope 范围**：`Zone Resources` 选 `Include` → `Specific zone` → 选择本次部署使用的域名 Zone。
4. **Permissions 权限**：根据上表添加所选模式需要的权限项。
5. 点击 **Continue to summary** 并创建，妥善保存生成的 Token。

![Cloudflare Token Zone policy 配置示意图](img/cloudflare/cloudflare-api-token-easy-x.svg)

---

## 3. AWS 凭证准备（仅模式 2）

模式 2 使用 AWS CloudFront 分发与 AWS Certificate Manager (ACM) viewer 证书。模式 1、模式 3 与模式 4 无需 AWS 凭据。

### 3.1 注册与登录 AWS 账号

1. **注册使用根用户邮箱**：打开 [AWS 独立账号注册入口](https://signin.aws.amazon.com/signup?request_type=register) 完成注册（不适用于 AWS 中国区账号）。
2. **首次登录选 Root user**：打开 [AWS 管理控制台](https://console.aws.amazon.com/)，用根用户邮箱登录（如显示 IAM 登录页，点击 **Sign in using root user email** 切换）。

- **内存安全使用**：AWS 密钥在安装时通过交互输入，**仅暂存于当前进程内存，不落盘**（不写入 `state.json`、日志或订阅）。
- **费用保护**：本机内置 985 GiB 近似流量计量保护，达到阈值自动阻断 CDN 入口（直连、订阅与伪装站不受影响），降低超额扣费风险。

### 3.2 创建 IAM 策略与专用用户

#### 第一步：创建最小权限策略

1. 登录 AWS 控制台后，进入 **IAM** → **Policies（策略）** → **Create policy**。
2. 切换到 **JSON** 标签页，粘贴以下策略并命名为 `EasyXCloudFrontPolicy`：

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

#### 第二步：创建用户并附加策略

1. 在 IAM 中进入 **Users（用户）** → **Create user**，用户名填写 `easy_x-cloudfront-deployer`（**切勿勾选**提供控制台访问权限）。
2. 选择 **Attach policies directly（直接附加策略）**，搜索并勾选 `EasyXCloudFrontPolicy`，点击 **下一步**，在审核页面确认并创建用户。

   ![AWS IAM 添加权限：选择直接附加策略](img/aws/aws-iam-attach-policy.svg)

#### 第三步：创建并保存访问密钥

1. 在 **IAM → Users（用户）** 打开 `easy_x-cloudfront-deployer`，进入 **Security credentials（安全凭证）** → **Access keys（访问密钥）** → **Create access key（创建访问密钥）**。
2. 在 **使用案例** 中选 **在 AWS 之外运行的应用程序**，然后点击 **下一步**。

   ![AWS IAM 创建访问密钥：选择在 AWS 之外运行的应用程序](img/aws/aws-iam-create-access-key.svg)

3. **设置描述标签**可填 `easy_x-cloudfront`，点击 **创建访问密钥**。
4. 在 **检索访问密钥** 页面妥善保存 **Access Key ID** 与 **Secret Access Key**（仅创建时可查看，离开页面前保存），部署时按提示输入即可。

---

## 4. Gcore 与 Globalping 凭据准备（仅模式 4）

模式 4（`reality-gcore`）在 Cloudflare 之外还要两个凭据：**Gcore Permanent API Token**（CDN 编排与边缘证书）与 **Globalping API Token**（中国大陆三网优选探测）。两者都在安装问答里隐藏输入，也支持先用环境变量给出。

### 4.1 Gcore API Token

1. 登录 [Gcore 控制台](https://accounts.gcore.com/) → **Profile** → **API tokens** → **Create token**，类型选 **Permanent API token**（安装期一次性需要，**不是**临时 token）。
2. 权限勾选 **CDN + DNS**（CDN 用于读取资源、Origin Group、边缘证书并写入配置；DNS 只用于 `GET /dns/v2/platform/info` 读取账号 nameserver）；本工具不调用 Gcore 的云主机、存储等其它服务。若只给 CDN，`apply-cloud` / `install` 读取 nameserver 会 403 并回退到默认的 `ns1.gcorelabs.net` / `ns2.gcdn.services`，账号用的不是这两条时边缘证书会签不下来。
3. 复制生成的 Token 并妥善保存——控制台只在创建时显示一次。
4. **开启 Managed DNS**：进入 **CDN** → 目标 CDN 资源 → **SSL/TLS**，确认账号已启用 Managed DNS（Free 计划即可）。`easy_x` 会把 `_acme-challenge.<订阅域名>` 以 NS 记录委派给 `ns1.gcorelabs.net` / `ns2.gcdn.services`，由 Gcore 走 DNS-01 自动签发并续签边缘证书；未开启时安装会在云端阶段直接报「Gcore 账号未开启 Managed DNS」并停止。
5. **AUP 提示**：Gcore CDN 的服务条款对代理类流量有限制，模式 4 因此定位为「直连 Reality 为主、Gcore CDN 为备用」，请自行确认合规性。

> [!NOTE]
> Gcore Token 只存在于当前进程内存：不写入 `state.json`、日志或订阅产物，安装后如需再次收敛云端（`apply-cloud` / `uninstall` / `purge-cloud`）要重新通过环境变量 `EASY_X_GCORE_API_TOKEN` 或交互输入提供。

### 4.2 Globalping API Token

1. 打开 [Globalping Dashboard](https://dash.globalping.io/)，用 GitHub 账号登录，进入 **Tokens** 生成 API Token。
2. 认证后额度为 **500 探针测试（tests）/小时**，单次 measurement 最多 500 探针。`easy_x` 的默认一轮探测是 24 个候选 IP × 3 家运营商 × 2 探针 = **144 tests**，即每小时最多 3 个满轮，常规 2 小时定时刷新只占小时额度的约 14%。
3. 这个 Token 是**必填**的：没有它 `easy_x` 不做优选探测（订阅里只剩单节点回落）。安装时以 `0600` 权限落盘到 `/etc/easy_x/globalping.token`，供 `easy_x-gcore-ip-refresh.timer` 与手动 `sudo easy_x gcore-refresh-ips` 读取，卸载时删除。
4. 额度不足时 `gcore-refresh-ips` 会按运营商切片排队、保留上一份缓存并把待补运营商写进 `pending_carriers`，不会写残缺结果；报错与告警里会带上 `remaining` 与 `reset_seconds`，等窗口重置或下一次定时器再跑即可。
