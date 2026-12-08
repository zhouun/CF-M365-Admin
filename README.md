# CF-M365-Admin

一个面向社区用户与中小团队的 **Microsoft 365（Office 365）账号自助开通与轻量管理面板**，基于 **Cloudflare Workers + Microsoft Graph API** 实现。  
无需服务器、开箱即用，适合用于：测试租户管理、账号发放、内部自助开通、演示环境等。

> 友情提醒：该项目是技术工具，不是“账号分发服务”。部署与使用者需自行确保合规（详见文末免责声明）。

---

## 📸 截图 / 演示

### 示例 1：主界面 / 功能演示
![首页示例](img/首页示例.png)
*图注：这里是给用户展示的默认首页示例（邀请码注册界面）。

### 示例 2：后台界面 / 管理展示
![管理示例](img/管理示例.png)
*图注：这里是管理端示例，用于管理已有用户、全局、邀请码等功能。

---

## ✨ 主要特性（新版本）

### ✅ 前台（用户侧）
- 自助注册创建 Microsoft 365 用户
- **灵活的订阅展示模式**：后台可一键切换前台下拉框显示为“剩余数量”、“已注册人数”或“隐藏数量（仅显示订阅名称）”，例如：`E1（剩余总量：200）` 或 `E1（已注册：5）`。
- 订阅下拉列表按“剩余数量”或余量自动排序（余量最多默认在最上）
- **动态彩色页脚定制**：支持后台直接修改注册页底部的自定义文案 / 链接，文字会自动适应主色调并附带高级呼吸渐变动画效果。
- **密码规则**：大写 / 小写 / 数字 / 符号 **4 选 3**，且长度 ≥ 8  
  - 前端实时校验，不符合则红字提示并禁止提交（节省云端资源）
- **禁止注册敏感用户名**（local-part 级别，例如 `admin` / `root`）  
  - 命中时直接拒绝，并弹出强调色的强提示弹窗（“该用户名被禁止注册！请勿尝试注册非法用户名！”）
- 全站移动端适配：不出现页面横向滚动、表格溢出、弹窗超宽等问题

### ✅ 后台（管理侧）
- 自定义后台路径（避免被扫）
- 管理员 **用户名 + 密码** 登录（Session Cookie）
- 全局（Tenant）管理：Tenant / Client / Secret / 域名 / SKU 映射
- “点我获取 SKU”：填写 TenantId/ClientId/ClientSecret 后即可点（无需先保存）
- 用户管理：搜索/分页/排序、批量重置密码、批量删除
- 邀请码：生成/导出/删除、可限制可用全局+订阅、限制次数
- 订阅查看：显示总量/已用/剩余；如权限允许，显示订阅到期时间（生命周期时间）
- **额外保护账户**：统一改为“禁止注册用户名”（英文逗号分隔），并默认内置一组敏感名称，降低首次部署风险
- 受保护用户名对应账号：**禁止通过面板/API 删除**（防误删、防恶意）
- **界面定制中心**：后台支持修改前台的“订阅显示模式”以及一键开关/修改“动态彩色注册页脚”。
- **Telegram Bot**：内置对话式 Bot，用户在 Telegram 里 `/register` 注册、`/myaccounts` 管理（改密/删除）、`/claim` 认领旧账号，无需网页、无需人机验证；后台一键连接 Webhook，按 TG 用户限流防刷，可选邀请码校验。

---

## 🤖 Telegram Bot 注册（对外使用）

除了网页注册，本项目内置了一个 **Telegram Bot 对话式注册**，跑在同一个 Worker 里，无需额外服务器。

### 命令一览
- `/register` — 注册新账号：选订阅 → （可选邀请码）→ 输入用户名 → 选密码方式（自动生成 / 自行设置）→ 拿到账号密码。
- `/myaccounts` — 查看并管理你名下的账号：**改密**（自动生成或自设）、**删除**（带二次确认，不可逆）。
- `/claim` — 认领你在网页注册的旧账号（通过邮箱验证码验证归属，需开启，见下）。
- `/cancel` — 取消当前操作。

### 特点
- Webhook 使用随机密钥（`X-Telegram-Bot-Api-Secret-Token`）校验来源，只接受 Telegram 发来的请求，伪造请求一律静默丢弃。
- 按 **Telegram 用户 ID** 限流（可在后台设置每人最多注册几个），比 IP 限流更适合 Bot 场景（所有请求都来自 Telegram 服务器 IP）。
- 账号归属：Bot 注册的账号自动绑定到该 TG 用户；改密/删除前都会重新核对归属，防越权。
- 复用现有的“禁止注册用户名”保护名单，`admin` / `root` 等一律拦截，且受保护账号禁止通过 Bot 删除。

### 配置步骤
1. 找 [@BotFather](https://t.me/BotFather) 用 `/newbot` 创建一个 Bot，拿到 **Bot Token**。
2. 进入后台 → **设置 → Telegram Bot 注册**：
   - 勾选「启用 Telegram Bot 对话式注册」，填入 Bot Token
   - 设置「每个 Telegram 用户最大注册次数」
   - 按需勾选「允许用户自行设置密码」（关闭则一律自动生成合规密码）
  - 按需勾选「Bot 注册要求邀请码」（与网页共用同一邀请码池）
  - 点 **💾 保存**
3. 点 **🔗 连接 Webhook**：系统会自动生成密钥并把 Webhook 绑定到当前 Worker 域名的 `/tg/webhook`。
4. 在 Telegram 里给你的 Bot 发送 `/register` 测试。

### 强制加入频道/群组 + 自动发放邀请码（可选）
要求首次使用的用户先加入你指定的频道和群组才能使用 Bot，加入后自动发放一个专属邀请码（每人一次，可用 1 次，适用全部订阅），引导用户完成注册。

1. 把你的 Bot 添加为目标频道/群组的管理员（Bot 需要能调用 `getChatMember` 查询成员身份）。
2. 进入后台 → **设置 → Telegram Bot 注册**：
   - 勾选「强制用户加入指定频道/群组才能使用 Bot」
   - 在文本框中填写要求加入的频道/群组（每行一个），支持以下格式：
     - `@channelusername`（公开频道/群组）
     - `https://t.me/channelusername`（公开链接）
     - `-1001234567890`（数字 chat ID，私聊群组需单独提供邀请链接）
     - `https://t.me/+inviteLink|chatId`（私聊邀请链接 + 数字 chat ID，`|` 分隔）
   - 勾选「用户加入后自动发放一个专属邀请码」（默认开启）
   - 同时勾选「Bot 注册要求邀请码」以使自动发放的邀请码在注册时生效
   - 点 **💾 保存**
3. 用户体验：用户发任意命令 → Bot 提示「请先加入以下频道和群组」并附加入按钮 → 用户加入后点「✅ 我已加入」→ Bot 自动发放专属邀请码 → 用户 `/register` 输入邀请码完成注册。
4. 管理员（在「管理员 Telegram ID」中配置的用户）自动跳过强制加入检查。

### 认领旧账号（可选，需额外权限）
`/claim` 让用户认领网页注册的旧账号。验证方式是**给该账号的 M365 邮箱发验证码**，因此需要：
- 给 Azure 应用新增 **`Mail.Send`** 应用权限并执行管理员同意；
- 在后台「设置 → Telegram Bot 注册」里勾选「允许用户认领旧账号」；
- 在后台「全局管理」中，为每个需要支持认领功能的租户配置**发件人邮箱**（租户内有邮箱的账号，例如 `noreply@your.onmicrosoft.com`）。

**多租户场景**：每个租户可以配置不同的发件人邮箱，验证码将通过对应租户的发件人账号发送，适合多租户独立管理的场景。

若不方便加此权限，保持该开关关闭即可 —— 注册、改密、删除功能均不受影响。

### 说明
- 自动生成的密码会在 Telegram 对话里明文回复给用户（聊天注册的固有特性），建议提示用户登录后尽快改密。用户自设密码时，Bot 会尽力删除包含明文密码的那条消息。
- **删除账号不可逆**：Bot 会先弹出二次确认按钮，确认后才通过 Graph 删除，并从该用户的绑定列表移除。
- 关闭 Bot：在后台点 **✂️ 断开 Webhook**，或取消勾选启用开关后保存。

---

## 🧩 新旧版本区别 & 迁移指南（必读）

> 本区域专门说明：你从旧版升级到新版本会遇到哪些变化，如何迁移最省事。

### 1) 配置方式变化（旧版：环境变量为主 → 新版：KV 配置为主）
旧版通常通过 Workers 环境变量配置 `AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / DEFAULT_DOMAIN / ADMIN_TOKEN / SKU_MAP ...`  
新版本引入 **安装向导 + KV 持久化配置**（更适合多全局、多邀请码、多设置场景），并在后台维护全局与 SKU 映射。

**迁移建议：**
- 若你之前只维护一个租户：升级后在后台「全局管理」新建 1 个全局，把旧环境变量对应内容填进去即可。
- 若你旧版依赖 `SKU_MAP`：升级后可用“点我获取 SKU”重新拉取，然后用后台生成/维护 SKU Map（不再需要把大段 JSON 塞在环境变量里）。

### 2) 后台鉴权变化（旧版：token 查询参数 → 新版：用户名+密码登录）
旧版后台一般是：`/admin?token=你的ADMIN_TOKEN`  
新版本是：`/admin/login` 输入 **管理员用户名 + 密码**，并使用 Cookie Session。

**迁移建议：**
- 升级后首次访问会进入安装向导，按提示设置管理员账号与后台路径。
- 若你习惯“只要链接就能进后台”：建议搭配 Cloudflare Access / WAF 来做更强的后台访问控制（更安全也更专业）。

### 3) 保护策略变化（旧版：完整邮箱保护 HIDDEN_USER → 新版：禁止注册用户名 local-part）
旧版 `HIDDEN_USER` 以“完整邮箱匹配”为主，用于隐藏/防删特权账号  
新版本统一改为 **禁止注册用户名**（local-part，例如 `admin`），并默认内置敏感名单，避免“第一次部署没设防护，被人抢注 admin”。

**迁移建议：**
- 如果你原本依赖“保护某个完整邮箱”：请把其 `@` 前的用户名加入“额额外保护账户”里（例如 `admin@xxx.onmicrosoft.com` → 填 `admin`）。
- 如果你有多个域的同名管理员账号，新策略反而更省心（所有 `admin@*` 都会被保护）。

### 4) 前台订阅展示变化（旧版：仅显示类型 → 新版：显示余量并排序）
旧版强调可通过 SKU 映射隐藏真实 ID、并可查询订阅余量  
新版本在首页直接显示“剩余总量”，并将余量最多的置顶，降低误选与咨询成本。

**迁移建议：**
- 如果你不想在前台暴露余量：你现在**直接可以在后台“设置 -> 界面定制”中，一键切换**为“隐藏数量仅显示订阅名”，或者切换为只显示“已注册人数”。所有渲染均在服务端完成，极致安全，零 API 泄漏。

### 5) 移动端体验变化（旧版：表格/弹窗容易溢出 → 新版：强制响应式）
新版本对：用户页列表、订阅弹窗、所有 modal、工具栏/分页区域做了移动端压缩与卡片化，避免横向滚动。

---

## 🛠️ 部署前提（保持与旧版一致）

你需要准备（与旧版一致）：  
1. **Cloudflare 账号**：用于部署 Workers、配置 KV/变量  
2. **Microsoft 365 全局管理员权限**：用于注册 Azure AD 应用  
3. **Azure AD 应用（App Registration）**：
   - 获取 `Client ID`、`Tenant ID`
   - 创建 `Client Secret`（注意使用 Value，不是 Secret ID）  
   - 配置 Graph API 权限（Application permissions），并执行管理员同意（Admin consent）  

> 建议最小权限起步：`User.ReadWrite.All`；若你需要展示订阅到期时间，通常还需要 `Directory.Read.All` 或 `Organization.Read.All`（按你的租户策略为准）。

### 重置密码所需的额外授权

本项目使用应用凭据调用 Graph。重置普通用户密码时，除了用户管理权限，还需要核对以下两项：

1. 在对应租户的 **Microsoft Entra → 应用注册 → 本项目应用 → API 权限** 中，添加 Microsoft Graph 的 **应用程序权限** `User-PasswordProfile.ReadWrite.All`，并点击 **授予管理员同意**。
2. 给该应用的 **服务主体（企业应用）** 分配 **User Administrator（用户管理员）** 目录角色。该角色需要授予应用本身；登录后台或执行授权的管理员拥有此角色并不能代替应用授权。

可使用 Microsoft Graph PowerShell 为服务主体分配角色。以该租户的全局管理员或特权角色管理员登录，将下面的 Tenant ID / Client ID 替换为面板中该全局使用的值：

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
Connect-MgGraph -TenantId '填写 Tenant ID' -Scopes 'Application.Read.All','RoleManagement.ReadWrite.Directory'
$m365ServicePrincipal = Get-MgServicePrincipal -Filter "appId eq '填写 Client ID'"
if (-not $m365ServicePrincipal) { throw '当前租户中未找到此 Client ID 对应的服务主体' }
$m365UserAdminRole = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'User Administrator'"
New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $m365ServicePrincipal.Id -RoleDefinitionId $m365UserAdminRole.Id -DirectoryScopeId '/'
```

如果服务主体已经拥有该角色，无需重复分配。这里的 Principal ID 必须来自服务主体，不能使用应用注册的对象 ID。授权后等待权限传播，再重试重置；Worker 会为每次请求重新获取访问令牌。

以上配置适用于普通用户；管理员账号受额外角色层级限制。微软文档：[更新用户 passwordProfile 的权限要求](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0#request-body)、[分配 Microsoft Entra 目录角色](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/manage-roles-portal)。

---

## ⚙️ Cloudflare Workers 部署（新版本）

### 1）创建 KV
Workers → KV → Create namespace  
建议命名：
- `CONFIG_KV`

### 2）创建 / 更新 Worker
将新版本脚本粘贴到 Worker 编辑器中并部署。

### 3）绑定 KV
Worker Settings → Bindings  
- KV namespace bindings：
  - `CONFIG_KV` → 选择你的 KV

### 4）可选：环境变量（高级用法）
- `HIDDEN_USER`：可选“静默保护”名单（英文逗号分隔，仅匹配用户名 @ 前缀）  
  - 例：`admin,root,superadmin`  
  - 适合放置最关键的用户名（无法在后台误改）

> 旧版大量依赖环境变量（如 `SKU_MAP`、`ADMIN_TOKEN` 等）  
> 新版本推荐通过安装向导和后台设置完成配置，环境变量仅作为“更强硬的兜底保护”。

---

## 🚀 快速开始（从 0 到可用）

1. 部署 Worker 并绑定 `CONFIG_KV`
2. 访问你的 Worker 域名，进入安装向导
3. 设置：
   - 管理员用户名
   - 管理员密码
   - 后台路径（例如 `/admin` 或 `/console`）
4. 进入后台 → 新建全局（Tenant），填写 Tenant/Client/Secret/默认域
5. 点击“点我获取 SKU”，生成 SKU Map
6. （可选）开启邀请码模式并生成邀请码
7. 回到首页测试注册流程（建议用手机也测一遍）

---

## 📖 使用指南

### 用户端
访问你的 Worker 主页：
- 选择订阅（会显示剩余量并排序）
- 输入用户名、密码（4 选 3 规则）
- 若用户名被保护，会被强提示拒绝注册

### 管理端
访问：
- `https://你的域名/{adminPath}/login`

在后台可进行：
- 全局管理、用户管理、邀请码管理、设置与安全策略调整

---

## 🧯 排错建议（Troubleshooting）

- **后台 404 / 进不去**：大概率是你修改了后台路径，请使用新的路径访问
- **“点我获取 SKU”不可点**：先确认 TenantId / ClientId / ClientSecret 三项已填写
- **订阅到期时间不显示**：通常是权限不足，检查 Graph 权限并确认已 Admin consent
- **前台显示余量不更新**：切换全局会触发服务端刷新；若仍异常请检查租户接口权限与网络连通
- **重置密码提示 `Insufficient privileges to complete the operation`**：检查密码重置应用权限、管理员同意和应用服务主体的用户管理员角色，详见上方「重置密码所需的额外授权」。旧版脚本曾忽略微软接口错误并显示成功，请更新 Worker 后重试。

---

## ⚠️ 免责声明

本项目以开源形式提供，仅作为技术参考与管理工具使用。部署者/使用者应确保其使用方式符合所在地法律法规以及 Microsoft、Cloudflare 等服务提供方的条款与政策。  
作者与贡献者不对因使用、误用或滥用本项目造成的任何直接或间接损失承担责任，包括但不限于账号封禁、租户限制、服务中断、数据丢失、许可/合规风险与法律责任。  
如你正在将其用于组织/商业环境，建议在上线前进行安全评估、权限最小化配置，并启用额外的访问控制（如 Cloudflare Access）。

---

## License

MIT License
