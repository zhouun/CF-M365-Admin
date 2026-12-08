const KV = {
  CONFIG: 'config',
  INSTALL_LOCK: 'install_lock',
  SESS_PREFIX: 'sess:',
  INVITES: 'invites', // JSON array
  COMPAT_CARDS: 'cards', // backward compatibility
  TG_STATE_PREFIX: 'tg_state:', // per-chat conversation state
  TG_TRACK_PREFIX: 'tg_track:', // per-user registration counter
  TG_OWNER_PREFIX: 'tg_owner:', // per-user owned accounts list: [{email, globalId}]
  TG_VERIFY_PREFIX: 'tg_verify:', // per-user pending claim verification code
  TG_UPDATE_PREFIX: 'tg_update:', // processed Telegram update ids
  TG_OP_PREFIX: 'tg_op:', // short-lived Telegram operation locks
  TG_AUTO_INVITE_PREFIX: 'tg_auto_invite:', // per-user auto-granted invite code
};

const DEFAULT_CONFIG = {
  adminPath: '/admin',
  adminUsername: 'admin',
  adminPasswordHash: '',
  turnstile: { siteKey: '', secretKey: '' },
  globals: [], // [{id,label,tenantId,clientId,clientSecret,defaultDomain,skuMap (object),senderEmail}]
  // 额外保护账户：仅按用户名（@ 前缀 / local-part）匹配。
  // - 用途：1) 禁止前台注册这些敏感用户名；2) 若这些账号已存在，禁止通过面板/API 删除。
  // - 默认内置常见高危用户名，避免首次部署未设置防护导致全局被盗。
  // 兼容字段 protectedUsers（旧版按完整邮箱保护）仍保留读取，但不再在 UI 中展示/保存。
  protectedUsers: [], // legacy: full UPN list (deprecated)
  protectedPrefixes: ['admin', 'superadmin', 'root', 'administrator', 'sysadmin', 'owner', 'support', 'helpdesk'],
  invite: { enabled: false, ipLimit: false, ipLimitCount: 1 },
  directIpLimit: false,
  directIpLimitCount: 1,
  customFooter: { enabled: false, content: '' },
  skuDisplayMode: 'remaining', // 'remaining' | 'used' | 'none'
  inviteCodePrefix: '', // 邀请码前缀，例如 "CF-M365-"
  // Telegram Bot 对话式注册（对外使用）：
  // - enabled: 总开关
  // - botToken: BotFather 颁发的 token
  // - webhookSecret: 校验 webhook 来源的随机串（后台一键设置时自动生成）
  // - perUserLimit: 每个 Telegram 用户最多可注册的账号数（防刷，按 TG userId 计数）
  // - allowSelfPassword: 是否允许用户自行设置密码（否则仅自动生成）
  // - requireInvite: Bot 注册是否要求邀请码（独立于网页邀请码开关，共用同一邀请码池）
  // - allowClaim: 是否允许通过邮箱验证码认领网页注册的旧账号（依赖 Mail.Send 权限）
  // - senderEmail: (已弃用) 发送认领验证码的发件人邮箱 - 现在在每个租户独立配置
  // - adminTgIds: 管理员 Telegram 用户 ID 列表（可使用 /geninvite 生成邀请码）
  telegram: {
    enabled: false, botToken: '', webhookSecret: '', perUserLimit: 1, allowSelfPassword: true,
    requireInvite: false, allowClaim: false, senderEmail: '', adminTgIds: [], // 向后兼容，优先使用租户级配置
    forceJoin: false, forceJoinChats: [], autoInviteOnJoin: true, // 强制加入频道/群组 + 自动发放邀请码
  },
};

const GITHUB_LINK = 'https://github.com/zixiwangluo/CF-M365-Admin';

/* -------------------- Utility -------------------- */
const enc = new TextEncoder();

async function sha256(txt) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(txt));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function jsonResponse(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function redirect(location, status = 302) {
  return new Response(null, { status, headers: { Location: location } });
}

function parseCookies(req) {
  const raw = req.headers.get('Cookie') || '';
  return Object.fromEntries(
    raw.split(';').map((c) => {
      const [k, ...v] = c.trim().split('=');
      return [k, v.join('=')];
    }),
  );
}

function mergeConfig(raw) {
  const base = structuredClone(DEFAULT_CONFIG);
  if (!raw || typeof raw !== 'object') return base;

  const cfg = { ...base, ...raw };

  cfg.turnstile = { ...base.turnstile, ...(raw.turnstile || {}) };
  cfg.invite = { ...base.invite, ...(raw.invite || {}) };
  cfg.customFooter = { ...base.customFooter, ...(raw.customFooter || {}) };
  cfg.telegram = { ...base.telegram, ...(raw.telegram || {}) };
  cfg.inviteCodePrefix = (raw.inviteCodePrefix || '').toString().trim();
  cfg.telegram.enabled = !!cfg.telegram.enabled;
  cfg.telegram.botToken = (cfg.telegram.botToken || '').toString().trim();
  cfg.telegram.webhookSecret = (cfg.telegram.webhookSecret || '').toString().trim();
  cfg.telegram.perUserLimit = parseInt(cfg.telegram.perUserLimit) || 1;
  cfg.telegram.allowSelfPassword = cfg.telegram.allowSelfPassword !== false;
  cfg.telegram.requireInvite = !!cfg.telegram.requireInvite;
  cfg.telegram.allowClaim = !!cfg.telegram.allowClaim;
  cfg.telegram.senderEmail = (cfg.telegram.senderEmail || '').toString().trim();
  cfg.telegram.adminTgIds = Array.isArray(raw.telegram?.adminTgIds) ? raw.telegram.adminTgIds.map(id => String(id).trim()).filter(Boolean) : [];
  cfg.telegram.forceJoin = !!cfg.telegram.forceJoin;
  cfg.telegram.forceJoinChats = Array.isArray(raw.telegram?.forceJoinChats) ? raw.telegram.forceJoinChats.map(s => String(s).trim()).filter(Boolean) : [];
  cfg.telegram.autoInviteOnJoin = cfg.telegram.autoInviteOnJoin !== false;

  cfg.globals = Array.isArray(raw.globals) ? raw.globals : base.globals;
  cfg.protectedUsers = Array.isArray(raw.protectedUsers) ? raw.protectedUsers : base.protectedUsers;
  cfg.protectedPrefixes = Array.isArray(raw.protectedPrefixes) ? raw.protectedPrefixes : base.protectedPrefixes;

  cfg.adminUsername = (raw.adminUsername || base.adminUsername || 'admin').toString().trim() || 'admin';
  cfg.adminPath = (raw.adminPath || base.adminPath || '/admin').toString().trim() || '/admin';
  cfg.adminPasswordHash = (raw.adminPasswordHash || base.adminPasswordHash || '').toString();
  cfg.skuDisplayMode = ['remaining', 'used', 'none'].includes(raw.skuDisplayMode) ? raw.skuDisplayMode : 'remaining';
  cfg.directIpLimit = !!raw.directIpLimit;
  cfg.directIpLimitCount = parseInt(raw.directIpLimitCount) || 1;

  return cfg;
}

async function getConfig(env) {
  const cfg = await env.CONFIG_KV.get(KV.CONFIG, 'json');
  return mergeConfig(cfg);
}
async function setConfig(env, cfg) {
  await env.CONFIG_KV.put(KV.CONFIG, JSON.stringify(cfg));
}

async function ensureInvites(env) {
  let data = await env.CONFIG_KV.get(KV.INVITES, 'json');
  if (!data) {
    const compat = await env.CONFIG_KV.get(KV.COMPAT_CARDS, 'json');
    if (compat) {
      await env.CONFIG_KV.put(KV.INVITES, JSON.stringify(compat));
      data = compat;
    } else {
      await env.CONFIG_KV.put(KV.INVITES, JSON.stringify([]));
      data = [];
    }
  }
  return data;
}
async function getInvites(env) {
  const data = await env.CONFIG_KV.get(KV.INVITES, 'json');
  if (data) return data;
  return await ensureInvites(env);
}
async function saveInvites(env, list) {
  await env.CONFIG_KV.put(KV.INVITES, JSON.stringify(list));
}
// Append a successful-registration record to an invite. Historical uses before this
// field was introduced cannot be reconstructed from the old aggregate counters.
async function recordInviteUsage(env, code, { channel, globalId, globalLabel, skuName, email, ip = null }) {
  const invites = await getInvites(env);
  const index = invites.findIndex(invite => invite.code === code);
  if (index === -1) return;
  const logs = Array.isArray(invites[index].usageLogs) ? invites[index].usageLogs : [];
  logs.push({ usedAt: Date.now(), channel, globalId, globalLabel, skuName, email, ip });
  invites[index].usageLogs = logs.slice(-200);
  await saveInvites(env, invites);
}
async function refundInviteUse(env, code, clientIp = null) {
  const invites = await getInvites(env);
  const idx = invites.findIndex(x => x.code === code);
  if (idx === -1) return;
  invites[idx].used = Math.max(0, (invites[idx].used || 0) - 1);
  if (clientIp && Array.isArray(invites[idx].usedIps)) {
    const ipIdx = invites[idx].usedIps.lastIndexOf(clientIp);
    if (ipIdx !== -1) invites[idx].usedIps.splice(ipIdx, 1);
  }
  await saveInvites(env, invites);
}

async function createSession(env) {
  const token = crypto.randomUUID();
  await env.CONFIG_KV.put(KV.SESS_PREFIX + token, Date.now().toString(), { expirationTtl: 60 * 60 * 6 });
  return token;
}
async function verifySession(env, req) {
  const cookies = parseCookies(req);
  const token = cookies.ADMIN_SESSION;
  if (!token) return false;
  const val = await env.CONFIG_KV.get(KV.SESS_PREFIX + token);
  return !!val;
}

function htmlResponse(html, status = 200) {
  return new Response(html, { status, headers: { 'Content-Type': 'text/html;charset=UTF-8' } });
}

function sanitizeSkuMap(str) {
  try {
    const obj = typeof str === 'string' ? JSON.parse(str || '{}') : {};
    if (typeof obj !== 'object' || Array.isArray(obj)) return {};
    return obj;
  } catch {
    return {};
  }
}

function disableSelectIfSingle(arr) {
  return arr.length <= 1;
}

function checkPasswordComplexity(pwd) {
  if (!pwd || pwd.length < 8) return false;
  let s = 0;
  if (/[a-z]/.test(pwd)) s++;
  if (/[A-Z]/.test(pwd)) s++;
  if (/\d/.test(pwd)) s++;
  if (/[^a-zA-Z0-9]/.test(pwd)) s++;
  return s >= 3;
}

/* -------------------- HTML Templates -------------------- */
const baseStyles = `
    :root {
        --primary: #4f46e5;
        --primary-hover: #4338ca;
        --bg-gradient: linear-gradient(-45deg, #ee7752, #e73c7e, #23a6d5, #23d5ab);
        --glass-bg: rgba(255, 255, 255, 0.9);
        --glass-border: rgba(255, 255, 255, 0.4);
        --text-main: #1f2937;
        --text-sub: #6b7280;
    }
    * { box-sizing: border-box; }
    body {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: var(--bg-gradient);
        background-size: 400% 400%;
        animation: gradient 15s ease infinite;
        margin: 0; padding: 0;
        color: var(--text-main);
    }
    @keyframes gradient { 0% {background-position:0% 50%} 50% {background-position:100% 50%} 100% {background-position:0% 50%} }
    @keyframes fadeInUp { from {opacity:0; transform: translateY(20px);} to {opacity:1; transform: translateY(0);} }
    a { color: var(--primary); text-decoration: none; }
    .custom-footer-text { margin-top: 16px; text-align: center; font-size: 14px; line-height: 1.6; }
    .custom-footer-text, .custom-footer-text a {
        background: var(--bg-gradient);
        background-size: 400% 400%;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: gradient 15s ease infinite;
        font-weight: 600;
    }
    .card {
        background: var(--glass-bg);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        padding: 32px;
        border-radius: 18px;
        border: 1px solid var(--glass-border);
        box-shadow: 0 15px 35px rgba(0,0,0,0.1), 0 5px 15px rgba(0,0,0,0.05);
        animation: fadeInUp 0.6s;
    }
    button {
        padding: 12px 14px;
        background: var(--primary);
        color: #fff;
        border: none;
        border-radius: 12px;
        font-weight: 600;
        cursor: pointer;
        transition: all .2s;
        box-shadow: 0 6px 14px rgba(79, 70, 229, 0.25);
    }
    button:hover { background: var(--primary-hover); transform: translateY(-1px); }
    button:disabled { background: #9ca3af; cursor: not-allowed; box-shadow: none; }
    input, select, textarea {
        width: 100%;
        padding: 12px 14px;
        border: 2px solid #e5e7eb;
        border-radius: 12px;
        background: rgba(255,255,255,0.7);
        font-size: 14px;
        transition: all .2s;
    }
    input:focus, select:focus, textarea:focus {
        outline: none;
        border-color: var(--primary);
        box-shadow: 0 0 0 4px rgba(79,70,229,0.12);
        background: #fff;
    }
    .label { display:block; margin-bottom:6px; font-size:13px; font-weight:700; color:#6b7280; }
    .row, .input-group { margin-bottom:14px; }
    .tag { padding: 4px 10px; border-radius: 12px; background: #e0e7ff; color: #4338ca; font-size: 12px; display:inline-block; margin: 2px 4px 2px 0;}
    .table { width: 100%; border-collapse: separate; border-spacing: 0 8px; }
    .table th { text-align: left; color: #6b7280; font-size: 12px; text-transform: uppercase; letter-spacing: .5px; cursor: pointer; user-select: none; }
    .table th .arrow { margin-left:6px; color:#9ca3af; }
    .table th.active .arrow { color: var(--primary); }
    .table td { background: #fff; padding: 14px; border-radius: 12px; box-shadow: 0 1px 4px rgba(0,0,0,0.06); }
    .toolbar { display:flex; gap:10px; flex-wrap: wrap; margin-bottom: 14px; }
    .pill { padding: 6px 10px; border: 1px solid #e5e7eb; border-radius: 999px; font-size: 12px; background:#fff; cursor:pointer; }
    .pill.active { border-color: var(--primary); color: var(--primary); background: #eef2ff; }
    .chip { padding:4px 8px; border-radius:10px; background:#eef2ff; color:#4338ca; font-size:12px; }
    .input-compact {max-width:220px;}
    .flex-row {display:flex; gap:10px; flex-wrap:wrap; align-items:center;}

    @media (max-width: 480px) {
        body { padding: 12px; }
        .card { padding: 20px; border-radius: 16px; }
        button { width: 100%; }
    }
`;

const GITHUB_ICON = `<svg viewBox="0 0 16 16" version="1.1" width="18" height="18" aria-hidden="true" fill="currentColor" style="vertical-align:middle;"><path d="M8 0C3.58 0 0 3.58 0 8a8 8 0 0 0 5.47 7.59c.4.07.55-.17.55-.38l-.01-1.49C3.99 14.91 3.48 13.5 3.48 13.5c-.36-.92-.88-1.17-.88-1.17-.72-.5.06-.49.06-.49.79.06 1.2.82 1.2.82.71 1.21 1.86.86 2.31.66.07-.52.28-.86.5-1.06-2-.22-4.1-1-4.1-4.43 0-.98.35-1.78.92-2.41-.09-.22-.4-1.11.09-2.31 0 0 .76-.24 2.49.92a8.64 8.64 0 0 1 4.53 0c1.72-1.16 2.48-.92 2.48-.92.5 1.2.19 2.09.1 2.31.57.63.92 1.43.92 2.41 0 3.44-2.1 4.2-4.11 4.42.29.25.54.73.54 1.48l-.01 2.2c0 .21.15.46.55.38A8 8 0 0 0 16 8c0-4.42-3.58-8-8-8z"></path></svg>`;

/* Public register page (no admin-query APIs exposed) */
function renderRegisterPage({
  globals,
  selectedGlobalId,
  skuDisplayList,
  protectedPrefixes,
  turnstileSiteKey,
  inviteMode,
  adminPath,
  customFooter,
}) {
  const disableGlobal = disableSelectIfSingle(globals);
  const selectedGlobal = globals.find(g => g.id === selectedGlobalId) || globals[0] || null;
  const disableSku = disableSelectIfSingle(skuDisplayList);

  const globalOptions = globals
    .map((g) => {
      const sel = selectedGlobal && g.id === selectedGlobal.id ? 'selected' : '';
      return `<div class="option ${sel}" data-id="${g.id}">${g.label}</div>`;
    })
    .join('');

  const skuOptions = (list) =>
    (list || [])
      .map((x) => `<div class="option" data-value="${x.name}">${x.label}</div>`)
      .join('');

  const siteKeyScript = turnstileSiteKey
    ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
    : '';

  const initialSkuName = skuDisplayList?.[0]?.name || '';
  const initialSkuLabel = skuDisplayList?.[0]?.label || '暂无 SKU';

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>${inviteMode ? 'Office365 邀请码自助注册' : 'Office 365 自助开通'}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>${baseStyles}
html,body{max-width:100%;overflow-x:hidden;}
body{display:flex;justify-content:center;align-items:center;min-height:100vh;padding:20px;}
.card{max-width:520px;width:100%;position:relative;}
.header-row{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;gap:10px;flex-wrap:wrap;}
h2{margin:0;font-weight:800;color:#111;font-size:20px;}
.hint{margin-top:6px;font-size:12px;line-height:1.5;color:#6b7280;}
.hint.error{color:#b91c1c;font-weight:800;}
.custom-select{position:relative;}
.select-trigger{border:2px solid #e5e7eb;border-radius:12px;padding:12px 14px;display:flex;justify-content:space-between;align-items:center;background:rgba(255,255,255,0.7);cursor:pointer;gap:10px;}
.select-trigger span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.select-trigger.disabled{cursor:not-allowed;opacity:0.6;}
.select-arrow{flex:0 0 auto;width:10px;height:10px;border-right:2px solid #6b7280;border-bottom:2px solid #6b7280;transform:rotate(45deg) translateY(-2px);}
.options-container{position:absolute;top:105%;left:0;right:0;background:white;border-radius:12px;box-shadow:0 10px 25px rgba(0,0,0,0.1);opacity:0;visibility:hidden;transform:translateY(-6px);transition:all .2s;z-index:50;overflow:hidden;max-height:48vh;overflow-y:auto;}
.options-container.open{opacity:1;visibility:visible;transform:translateY(0);}
.option{padding:12px 14px;font-size:14px;cursor:pointer;word-break:break-word;}
.option:hover{background:#f3f4f6;color:var(--primary);}
.option.selected{background:#e0e7ff;color:var(--primary);font-weight:800;}
.message{margin-top:14px;padding:12px;border-radius:10px;font-size:13px;display:none;}
.error{background:#fee2e2;color:#991b1b;border:1px solid #fecaca;}
.success{background:#dcfce7;color:#166534;border:1px solid #bbf7d0;}
.cf-turnstile{display:flex;justify-content:center;margin:16px 0;}
.footer{margin-top:16px;font-size:12px;color:#6b7280;display:flex;gap:6px;align-items:center;justify-content:center;flex-wrap:wrap;text-align:center;}
.icon-link{display:flex;gap:6px;align-items:center;color:#6b7280;}

/* 威慑性弹窗 */
.danger-modal{position:fixed;top:0;left:0;width:100%;height:100%;display:none;align-items:center;justify-content:center;background:rgba(0,0,0,0.55);backdrop-filter:blur(4px);z-index:2000;padding:14px;}
.danger-modal .dlg{width:92vw;max-width:520px;background:#fff;border-radius:18px;box-shadow:0 18px 50px rgba(0,0,0,0.35);overflow:hidden;}
.danger-modal .bar{background:#b91c1c;color:#fff;padding:14px 16px;font-weight:900;display:flex;align-items:center;justify-content:space-between;}
.danger-modal .bar .x{width:34px;height:34px;border-radius:12px;background:rgba(255,255,255,0.18);display:flex;align-items:center;justify-content:center;font-weight:900;cursor:pointer;}
.danger-modal .content{padding:16px;line-height:1.7;color:#111827;}
.danger-modal .content strong{color:#b91c1c;}
.danger-modal .actions{padding:0 16px 16px;display:flex;gap:10px;}
.danger-modal .actions button{width:100%;background:#b91c1c;}
.danger-modal .actions button:hover{background:#991b1b;transform:none;}

@media (max-width: 480px) {
  body{padding:12px;}
  .card{padding:20px;border-radius:16px;}
  button{width:100%;}
}
</style>
${siteKeyScript}
</head>
<body>

<div class="danger-modal" id="banModal" role="dialog" aria-modal="true">
  <div class="dlg">
    <div class="bar">
      <span>⚠️ 安全拦截</span>
      <span class="x" onclick="hideBan()">✕</span>
    </div>
    <div class="content">
      <div style="font-size:16px;font-weight:900;margin-bottom:8px;">该用户名被<strong>禁止注册</strong>！</div>
      <div>请勿尝试注册<strong>非法/敏感</strong>用户名，否则系统将持续拦截并记录行为。</div>
      <div style="margin-top:10px;color:#6b7280;font-size:12px;">建议更换一个普通用户名（仅字母/数字）。</div>
    </div>
    <div class="actions">
      <button type="button" onclick="hideBan()">我已知晓</button>
    </div>
  </div>
</div>

<div class="card">
  <div class="header-row">
    <h2>${inviteMode ? 'Office365 邀请码自助注册' : 'Office 365 自助开通'}</h2>
    <a class="icon-link" href="${GITHUB_LINK}" target="_blank" title="View Source">${GITHUB_ICON}</a>
  </div>

  <form id="regForm">
    <input type="hidden" name="globalId" id="globalId" value="${selectedGlobal ? selectedGlobal.id : ''}">
    <input type="hidden" name="skuName" id="skuName" value="${initialSkuName}">

    <div class="input-group">
      <span class="label">选择全局</span>
      <div class="custom-select">
        <div class="select-trigger ${disableGlobal ? 'disabled' : ''}" id="globalTrigger">
          <span>${selectedGlobal ? selectedGlobal.label : '无可用全局'}</span>
          <div class="select-arrow"></div>
        </div>
        <div class="options-container" id="globalOptions">${globalOptions}</div>
      </div>
      <div class="hint">切换全局会自动刷新页面以获取对应订阅余量。</div>
    </div>

    <div class="input-group">
      <span class="label">选择订阅类型</span>
      <div class="custom-select">
        <div class="select-trigger ${disableSku ? 'disabled' : ''}" id="skuTrigger">
          <span>${initialSkuLabel}</span>
          <div class="select-arrow"></div>
        </div>
        <div class="options-container" id="skuOptions">${skuOptions(skuDisplayList)}</div>
      </div>
    </div>

    <div class="input-group">
      <span class="label">用户名 (仅字母和数字)</span>
      <input type="text" id="username" required pattern="[a-zA-Z0-9]+" placeholder="例如: user123" autocomplete="off">
      <div class="hint" id="userHint"></div>
    </div>
    <div class="input-group">
      <span class="label">密码（8位+，大写/小写/数字/符号：4选3）</span>
      <input type="password" id="password" required placeholder="设置强密码" autocomplete="new-password">
      <div class="hint" id="pwdHint">密码需满足：长度 ≥ 8，且大写/小写/数字/符号四类中满足任意三类。</div>
    </div>

    ${inviteMode
      ? `<div class="input-group">
            <span class="label">邀请码</span>
            <input type="text" id="inviteCode" required placeholder="请输入有效邀请码">
           </div>`
      : ''
    }

    ${turnstileSiteKey ? `<div class="cf-turnstile" data-sitekey="${turnstileSiteKey}"></div>` : ''}

    <button type="submit" id="btn">立即创建账号</button>
    <div id="msg" class="message"></div>
  </form>

  ${customFooter?.enabled && customFooter?.content ? `<div class="custom-footer-text">${customFooter.content}</div>` : ''}

  <div class="footer">
    <span>Powered by Cloudflare Workers</span>
    <a class="icon-link" href="${GITHUB_LINK}" target="_blank">${GITHUB_ICON} CF-M365-Admin</a>
    <a class="icon-link" href="${adminPath}/login"> | ⭐后台管理⭐</a>
  </div>
</div>

<script>
  const globals = ${JSON.stringify(globals)};
  const selectedGlobalId = ${JSON.stringify(selectedGlobal ? selectedGlobal.id : '')};
  const protectedPrefixes = ${JSON.stringify((protectedPrefixes || []).map(s => String(s).toLowerCase()))};
  const inviteMode = ${inviteMode ? 'true' : 'false'};
  const turnstileOn = ${turnstileSiteKey ? 'true' : 'false'};

  function openSelect(triggerId, containerId, disabled) {
    const trigger = document.getElementById(triggerId);
    const container = document.getElementById(containerId);
    if (disabled) { trigger.classList.add('disabled'); return; }
    trigger.addEventListener('click', (e) => {
      e.stopPropagation();
      container.classList.toggle('open');
    });
    document.addEventListener('click', () => container.classList.remove('open'));
  }

  openSelect('globalTrigger', 'globalOptions', ${disableGlobal ? 'true' : 'false'});
  openSelect('skuTrigger', 'skuOptions', ${disableSku ? 'true' : 'false'});

  // 切换全局：直接刷新页面（避免暴露后台查询 API）
  document.querySelectorAll('#globalOptions .option').forEach(opt => {
    opt.addEventListener('click', () => {
      const gid = opt.getAttribute('data-id');
      if (!gid || gid === selectedGlobalId) return;
      const u = new URL(location.href);
      u.searchParams.set('g', gid);
      location.href = u.toString();
    });
  });

  // SKU 选择
  document.querySelectorAll('#skuOptions .option').forEach(opt => {
    opt.addEventListener('click', () => {
      const v = opt.getAttribute('data-value');
      document.getElementById('skuName').value = v || '';
      document.getElementById('skuTrigger').querySelector('span').innerText = opt.innerText;
      document.getElementById('skuOptions').classList.remove('open');
    });
  });

  function showBan(){ document.getElementById('banModal').style.display='flex'; }
  function hideBan(){ document.getElementById('banModal').style.display='none'; }

  function checkComplexity(pwd) {
    if(!pwd || pwd.length < 8) return false;
    let s=0; if(/[a-z]/.test(pwd))s++; if(/[A-Z]/.test(pwd))s++; if(/\\d/.test(pwd))s++; if(/[^a-zA-Z0-9]/.test(pwd))s++;
    return s>=3;
  }

  function isBannedUsername(name){
    const u = (name||'').trim().toLowerCase();
    if(!u) return false;
    return protectedPrefixes.includes(u);
  }

  const btn = document.getElementById('btn');
  const userEl = document.getElementById('username');
  const pwdEl = document.getElementById('password');
  const userHint = document.getElementById('userHint');
  const pwdHint = document.getElementById('pwdHint');

  function validateForm(){
    const username = userEl.value.trim();
    const password = pwdEl.value || '';
    let ok = true;

    // username format
    if(username && !/^[a-zA-Z0-9]+$/.test(username)){
      userHint.className='hint error';
      userHint.innerText='用户名只能包含字母和数字。';
      ok=false;
    } else if(isBannedUsername(username)){
      userHint.className='hint error';
      userHint.innerText='该用户名属于敏感/高危用户名，禁止注册。';
      ok=false;
    } else {
      userHint.className='hint';
      userHint.innerText='';
    }

    // password complexity
    if(password && !checkComplexity(password)){
      pwdHint.className='hint error';
      pwdHint.innerText='密码不符合要求：长度≥8，且大写/小写/数字/符号四类中满足任意三类。';
      ok=false;
    } else {
      pwdHint.className='hint';
      pwdHint.innerText='密码需满足：长度 ≥ 8，且大写/小写/数字/符号四类中满足任意三类。';
    }

    // password contains username
    if(username && password && password.toLowerCase().includes(username.toLowerCase())){
      pwdHint.className='hint error';
      pwdHint.innerText='密码不能包含用户名（大小写不敏感）。';
      ok=false;
    }

    // required selections
    const globalId = document.getElementById('globalId').value;
    const skuName = document.getElementById('skuName').value;
    if(!globalId || !skuName) ok=false;

    btn.disabled = !ok;
    return ok;
  }

  userEl.addEventListener('input', validateForm);
  pwdEl.addEventListener('input', validateForm);
  validateForm();

  document.getElementById('regForm').addEventListener('submit', async (e)=>{
    e.preventDefault();
    const msg = document.getElementById('msg');

    const username = userEl.value.trim();
    if(isBannedUsername(username)){
      showBan();
      msg.className='message error';
      msg.style.display='block';
      msg.innerText='❌ 该用户名被禁止注册！请勿尝试注册非法用户名！';
      return;
    }
    if(!validateForm()){
      msg.className='message error';
      msg.style.display='block';
      msg.innerText='❌ 请先修正表单错误后再提交。';
      return;
    }

    const password = pwdEl.value;
    const skuName = document.getElementById('skuName').value;
    const globalId = document.getElementById('globalId').value;
    const inviteCode = inviteMode ? document.getElementById('inviteCode').value.trim() : '';

    if(inviteMode && !inviteCode){ msg.className='message error'; msg.style.display='block'; msg.innerText='请填写邀请码'; return; }

    btn.disabled = true; btn.innerText = '正在创建...';
    msg.style.display='none';

    const form = new FormData();
    form.append('username', username);
    form.append('password', password);
    form.append('skuName', skuName);
    form.append('globalId', globalId);
    if(inviteMode) form.append('inviteCode', inviteCode);
    if(turnstileOn){
      const v = document.querySelector('[name="cf-turnstile-response"]');
      form.append('cf-turnstile-response', v ? v.value : '');
    }

    try{
      const res = await fetch('/', { method:'POST', body: form });
      const data = await res.json();
      msg.style.display='block';
      if(data.success){
        msg.className='message success';
        msg.innerHTML = '🎉 开通成功！<br>账号: '+data.email+'<br>密码: (您刚才设置的)<br><a href="https://portal.office.com" target="_blank" style="color:#166534;font-weight:900;">前往 Office.com 登录</a>';
        document.getElementById('regForm').reset();
      }else{
        msg.className='message error';
        msg.innerText = '❌ '+(data.message||'失败');
        if((data.message||'').includes('禁止注册')){ showBan(); }
      }
      if(turnstileOn && typeof turnstile!=='undefined') turnstile.reset();
    }catch(err){
      msg.className='message error'; msg.style.display='block'; msg.innerText='网络异常，请稍后重试';
    }finally{ btn.disabled=false; btn.innerText='立即创建账号'; validateForm(); }
  });

  // Expose for inline handler
  window.hideBan = hideBan;
</script>
</body></html>`;
}

/* Admin layout */
function adminLayout({ title, content, adminPath, active }) {
  return `<!DOCTYPE html><html lang="zh-CN"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>${baseStyles}
html,body{max-width:100%;overflow-x:hidden;}
body{background:#f4f5fb;padding:0;margin:0;}
.nav{background:#fff;box-shadow:0 2px 10px rgba(0,0,0,0.05);padding:10px 18px;display:flex;align-items:center;justify-content:space-between;}
.nav-left{display:flex;align-items:center;gap:10px;}
.nav a{color:#4b5563;font-weight:600;}
.tabs{display:flex;gap:8px;}
.tab{padding:8px 12px;border-radius:10px;background:#f3f4f6;color:#374151;text-decoration:none;font-weight:600;}
.tab.active{background:var(--primary);color:#fff;box-shadow:0 6px 14px rgba(79,70,229,0.18);}
.container{max-width:1200px;margin:16px auto;padding:0 16px;}
.section{background:#fff;border-radius:16px;box-shadow:0 12px 30px rgba(0,0,0,0.08);padding:18px;margin-bottom:14px;}
.badge{padding:4px 8px;border-radius:8px;background:#eef2ff;color:#4338ca;font-weight:700;font-size:12px;}
.table-wrap{overflow-x:auto;}
input[type=checkbox]{width:16px;height:16px;}
.section button{padding:9px 11px;font-size:13px;}
.section input:not([type="checkbox"]),.section select,.section textarea{padding:9px 10px;font-size:13px;}
.section .table{border-spacing:0 5px;}
.section .table td{padding:10px;border-radius:10px;}
.section .tag{padding:3px 8px;margin:1px 3px 1px 0;}
.modal{position:fixed;top:0;left:0;width:100%;height:100%;display:none;align-items:center;justify-content:center;background:rgba(0,0,0,0.35);backdrop-filter:blur(3px);z-index:1000;}
.modal .dialog{background:#fff;border-radius:16px;padding:16px;min-width:320px;max-width:92vw;max-height:85vh;overflow:auto;box-shadow:0 15px 40px rgba(0,0,0,0.2);animation:fadeInUp .25s;}
.modal .header{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;}
.modal .header h3{min-width:0;overflow-wrap:anywhere;}
.modal .footer{display:flex;justify-content:flex-end;flex-wrap:wrap;gap:8px;margin-top:12px;}
.modal-close{width:32px;height:32px;flex:0 0 32px;padding:0;border-radius:10px;background:#e5e7eb;color:#374151;display:flex;align-items:center;justify-content:center;font-weight:900;line-height:1;}
.modal-close:hover{background:#d1d5db;transform:none;}
.btn-ghost{background:#e5e7eb;color:#374151;}
.btn-danger{background:#d13438;}
label.inline{display:flex;align-items:center;gap:8px;margin:6px 0;min-width:0;overflow-wrap:anywhere;}
label.inline input[type=checkbox]{flex:0 0 16px;margin:0;padding:0;}
#modalPwd label.inline{justify-content:flex-start;cursor:pointer;}
#modalPwd input[type=radio]{width:16px;height:16px;flex:0 0 16px;margin:0;padding:0;accent-color:var(--primary);}
#modalPwd input[type=radio]:focus{box-shadow:none;outline:2px solid var(--primary);outline-offset:2px;}
.pagination{display:flex;align-items:center;gap:6px;flex-wrap:wrap;}
.page-input{width:90px;}
.search-box{display:flex;gap:8px;flex-wrap:nowrap;align-items:center;}
.toolbar>.search-box{margin-left:4px;}
.search-box input.input-compact{width:220px;flex:0 0 220px;}
.search-box button{width:auto;flex:0 0 auto;}
.invite-actions{display:flex;align-items:center;flex-wrap:wrap;gap:8px;}
.invite-actions button{width:auto;padding:8px 10px;font-size:12px;box-shadow:0 3px 8px rgba(0,0,0,0.1);}
.invite-table .invite-center{text-align:center;}
.invite-table .invite-actions-cell{text-align:right;}
.invite-table .invite-actions{justify-content:flex-end;}
.invite-table{table-layout:auto;}
.invite-table .invite-center{white-space:nowrap;}
.invite-table th:nth-child(1),.invite-table td:nth-child(1){width:44px;}
.invite-table th:nth-child(3),.invite-table td:nth-child(3),.invite-table th:nth-child(4),.invite-table td:nth-child(4),.invite-table th:nth-child(5),.invite-table td:nth-child(5){white-space:nowrap;}
.user-table .user-center,.globals-table .globals-center{text-align:center;}
.globals-table .globals-actions{text-align:right;}
.invite-controls{display:flex;align-items:flex-start;justify-content:flex-start;gap:10px;flex-wrap:wrap;margin:2px 0 8px;}
.invite-control-group{display:inline-flex;width:fit-content;max-width:100%;align-items:center;gap:6px;flex-wrap:nowrap;padding:6px 8px;border:1px solid #e5e7eb;border-radius:10px;background:#fafafa;}
.invite-control-group+.invite-control-group{border-left:1px solid #e5e7eb;padding-left:12px;}
.invite-control-group .label{margin:0;white-space:nowrap;}
.invite-control-group select,.invite-control-group input{width:auto;flex:0 0 auto;}
.invite-control-group #searchField,.invite-control-group #iSearchField{width:140px;}
.invite-control-group #searchText,.invite-control-group #iSearchText{width:200px;}
.invite-control-group #pageSize,.invite-control-group #pageSizeInvite{width:88px;}
.invite-control-group #pageInfo,.invite-control-group #pageInfoInvite{white-space:nowrap;}
.invite-control-group .page-input{width:70px;}
.invite-control-group button{width:auto;flex:0 0 auto;}
.user-search-controls{margin-bottom:6px;}
.user-pagination-controls,.invite-pagination-controls{margin-top:0;}
.globals-toolbar{align-items:center;}
.globals-search-box{border-left:1px solid #e5e7eb;padding-left:12px;}
.invite-sort-select{max-width:180px;}
.invite-gen-numbers{display:flex;gap:12px;margin:12px 0;}
.invite-gen-numbers label{flex:1;min-width:0;display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:700;color:#374151;}
.invite-gen-numbers input{margin-top:auto;}
.invite-gen-numbers small{font-size:11px;font-weight:400;color:#6b7280;}
.invite-scope-group{display:flex;align-items:flex-start;gap:12px;margin:8px 0;}
.invite-scope-title{flex:0 0 120px;min-width:0;padding-top:6px;font-size:13px;color:#374151;overflow-wrap:anywhere;}
.invite-scope-options{display:flex;flex:1;min-width:0;gap:6px 12px;flex-wrap:wrap;}
.invite-scope-options label.inline{margin:0;max-width:100%;white-space:normal;}

/* -------- Responsive (mobile) -------- */
@media (max-width: 720px){
  .nav{flex-direction:column;align-items:flex-start;gap:10px;padding:12px 14px;}
  .nav-left{flex-wrap:wrap;gap:10px;}
  .tabs{width:100%;flex-wrap:wrap;gap:8px;}
  .tab{flex:1 1 auto;text-align:center;padding:10px 12px;}
  .container{margin:16px auto;padding:0 12px;}
  .section{padding:16px;}
  .input-compact{max-width:100%;}
  .modal .dialog{min-width:unset;width:92vw;}
  .toolbar{gap:8px;}
  .toolbar button{padding:10px 12px;font-size:13px;}
  .toolbar input,.toolbar select{padding:10px 12px;font-size:13px;}
  .search-box{width:100%;flex-wrap:wrap;}
  .search-box input.input-compact{width:auto;flex:1 1 180px;}
  .pagination{gap:6px;}
  .page-input{width:78px;}
  .invite-actions{gap:6px;}
  .invite-actions button{width:auto;padding:8px 9px;font-size:12px;}
  .invite-table .invite-center,.invite-table .invite-actions-cell{text-align:initial;}
  .invite-table .invite-actions{justify-content:flex-start;}
  .user-table .user-center,.globals-table .globals-center,.globals-table .globals-actions{text-align:initial;}
  .invite-controls{gap:10px;}
  .invite-control-group{width:100%;flex-wrap:wrap;padding:0;border:0;border-radius:0;background:transparent;}
  .invite-control-group+.invite-control-group{border-left:0;padding-left:0;}
  .invite-control-group #searchField,.invite-control-group #iSearchField{width:auto;}
  .invite-control-group #searchText,.invite-control-group #iSearchText{width:auto;flex:1 1 180px;}
  .invite-control-group #pageSize,.invite-control-group #pageSizeInvite{width:auto;}
  .globals-search-box{border-left:0;padding-left:0;margin-left:0;}
  .invite-gen-numbers{flex-wrap:wrap;gap:10px;}
  .invite-gen-numbers label{min-width:calc(50% - 5px);}
  .invite-scope-group{display:block;}
  .invite-scope-title{display:block;min-width:0;padding:0;margin-bottom:6px;}
}

/* Responsive tables -> stack rows into cards */
@media (max-width: 720px){
  .table-wrap{overflow-x:visible;}
  .table{display:block;border-spacing:0 12px;}
  .table tbody{display:block;width:100%;}
  .table thead{display:none;}
  .table tr{display:block;margin-bottom:12px;background:#fff;border-radius:14px;box-shadow:0 1px 6px rgba(0,0,0,0.08);overflow:hidden;}
  .table td{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;width:100%;background:transparent;box-shadow:none;border-radius:0;padding:10px 14px;word-break:break-word;}
  .table td:nth-child(n){width:100%;white-space:normal;}
  .table td input[type=checkbox]{flex:0 0 16px;margin:0;padding:0;}
  .table td>*{min-width:0;max-width:100%;}
  .globals-table .globals-actions{flex-wrap:wrap;justify-content:flex-start;}
  .globals-table .globals-actions button{width:auto;}
  .table td:not(:last-child){border-bottom:1px solid #f3f4f6;}
  .table td::before{content:attr(data-label);font-weight:800;color:#6b7280;font-size:12px;min-width:92px;}
  .table td:first-child{justify-content:flex-start;}
  .table td:first-child::before{content:'';min-width:0;}
  .table td code{word-break:break-all;}
  .tag{white-space:normal;}
}
</style>
</head><body>
<div class="nav">
  <div class="nav-left">
    <span style="font-weight:800;font-size:16px;">⚡ Office 365 Admin</span>
    <span class="badge">安全模式</span>
    <a href="https://github.com/zixiwangluo/CF-M365-Admin" target="_blank" style="display:flex;align-items:center;gap:6px;">${GITHUB_ICON}<span>GitHub CF-M365-Admin</span></a>
  </div>
  <div class="tabs">
    <a class="tab ${active === 'users' ? 'active' : ''}" href="${adminPath}/users">用户</a>
    <a class="tab ${active === 'globals' ? 'active' : ''}" href="${adminPath}/globals">全局账户</a>
    <a class="tab ${active === 'invites' ? 'active' : ''}" href="${adminPath}/invites">邀请码</a>
    <a class="tab ${active === 'settings' ? 'active' : ''}" href="${adminPath}/settings">设置</a>
  </div>
</div>
<div class="container">
${content}
</div>
</body></html>`;
}

/* Setup page */
function renderSetup(adminPath) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>初始化安装</title>
<style>${baseStyles}
body{display:flex;justify-content:center;align-items:center;min-height:100vh;padding:20px;}
.card{width:100%;max-width:520px;}
h2{margin:0 0 12px 0;}
.desc{color:#6b7280;font-size:14px;margin-bottom:16px;}
.row{margin-bottom:14px;}
.helper{font-size:12px;color:#6b7280;margin-top:6px;line-height:1.5;}
</style></head><body>
<div class="card">
  <h2>首次安装</h2>
  <div class="desc">设置后台用户名、密码与自定义后台路径。保存后会写入 KV 并上锁。</div>
  <form id="setupForm">
    <div class="row">
      <span class="label">管理员用户名</span>
      <input type="text" id="user" required placeholder="例如：admin" pattern="[a-zA-Z0-9_\-]{3,32}">
      <div class="helper">3-32 位，仅字母/数字/_/-</div>
    </div>
    <div class="row">
      <span class="label">管理员密码</span>
      <input type="password" id="pwd" required placeholder="至少 8 位强密码">
    </div>
    <div class="row">
      <span class="label">后台路径 (例如 /admin)</span>
      <input type="text" id="path" value="${adminPath}" required pattern="\/[a-zA-Z0-9\-_/]+">
    </div>
    <button type="submit" id="btn">保存并进入后台</button>
  </form>
  <div id="msg" class="message" style="display:none;"></div>
  <div class="footer" style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;">${GITHUB_ICON}<a href="https://github.com/zixiwangluo/CF-M365-Admin" target="_blank">CF-M365-Admin</a></div>
</div>
<script>
document.getElementById('setupForm').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const username = (document.getElementById('user').value || '').trim();
  const pwd = document.getElementById('pwd').value;
  const path = (document.getElementById('path').value || '/admin').trim();
  const btn = document.getElementById('btn');
  const msg = document.getElementById('msg');

  if(!/^[a-zA-Z0-9_\-]{3,32}$/.test(username)){
    msg.innerText='用户名格式不正确（3-32位，仅字母/数字/_/-）';
    msg.className='message error'; msg.style.display='block'; return;
  }
  if(!pwd || pwd.length<8){
    msg.innerText='密码至少 8 位';
    msg.className='message error'; msg.style.display='block'; return;
  }
  btn.disabled=true; btn.innerText='正在保存...';
  msg.style.display='none';

  const res = await fetch('${adminPath}/setup',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username, password:pwd, adminPath:path})
  });
  const data = await res.json();
  if(data.success){ window.location.href = path + '/login'; }
  else {
    msg.className='message error'; msg.style.display='block';
    msg.innerText=data.message||'保存失败';
    btn.disabled=false; btn.innerText='保存并进入后台';
  }
});
</script>
</body></html>`;
}

/* Login page */
function renderLogin(adminPath) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录后台</title>
<style>${baseStyles}
body{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px;}
.card{max-width:440px;width:100%;}
.row{margin-bottom:12px;}
</style></head><body>
<div class="card">
  <div class="header-row" style="margin-bottom:10px;">
    <h2>后台登录</h2>
    <a href="https://github.com/zixiwangluo/CF-M365-Admin" class="icon-link" target="_blank">${GITHUB_ICON}</a>
  </div>
  <form id="loginForm">
    <div class="row">
      <span class="label">用户名</span>
      <input type="text" id="user" required placeholder="请输入后台用户名">
    </div>
    <div class="row">
      <span class="label">密码</span>
      <input type="password" id="pwd" required placeholder="请输入后台密码">
    </div>
    <button type="submit" id="btn" style="margin-top:8px;">登录</button>
  </form>
  <div id="msg" class="message" style="display:none;"></div>
</div>
<script>
document.getElementById('loginForm').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const username = (document.getElementById('user').value||'').trim();
  const pwd = document.getElementById('pwd').value;
  const btn = document.getElementById('btn');
  const msg = document.getElementById('msg');
  btn.disabled=true; btn.innerText='验证中...';
  msg.style.display='none';
  const res = await fetch('${adminPath}/login',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username, password:pwd})
  });
  const data = await res.json();
  if(data.success){ window.location.href='${adminPath}/users'; }
  else {
    msg.className='message error'; msg.style.display='block';
    msg.innerText=data.message||'登录失败';
    btn.disabled=false; btn.innerText='登录';
  }
});
</script>
</body></html>`;
}

/* Admin pages */
function renderUsersPage(adminPath) {
  return adminLayout({
    title: '用户管理',
    adminPath,
    active: 'users',
    content: `
<div class="section">
  <div class="toolbar">
    <button id="btnRefresh">🔄 刷新</button>
    <button id="btnLic">📊 查看订阅</button>
    <button id="btnPwd">🔑 重置密码</button>
    <button id="btnDel" class="btn-danger">🗑️ 批量删除</button>
  </div>
  <div class="toolbar" id="globalFilters"></div>
  <div class="invite-controls user-search-controls">
    <div class="invite-control-group">
    <span class="label" style="margin:0;">筛选/搜索：</span>
    <select id="searchField" class="input-compact">
      <option value="displayName">用户名</option>
      <option value="userPrincipalName">账号</option>
      <option value="license">订阅</option>
      <option value="_globalLabel">全局</option>
    </select>
    <input id="searchText" class="input-compact" placeholder="输入关键词，支持模糊">
    <button id="btnSearch" class="btn-ghost">搜索</button>
    <button id="btnClear" class="btn-ghost">清空</button>
    </div>
  </div>
  <div class="invite-controls user-pagination-controls">
    <div class="invite-control-group">
    <span class="label" style="margin:0;">分页:</span>
    <select id="pageSize">
      <option value="20" selected>20/页</option>
      <option value="30">30/页</option>
      <option value="50">50/页</option>
      <option value="100">100/页</option>
    </select>
    <span id="pageInfo"></span>
    <button id="prevPage">上一页</button>
    <button id="nextPage">下一页</button>
    <input class="page-input" id="jumpPage" type="number" min="1" placeholder="页码">
    <button id="goPage">跳转</button>
    </div>
  </div>
  <div id="status" style="color:#107c10;font-weight:700;margin-bottom:6px;"></div>
  <div class="table-wrap">
    <table class="table user-table" id="userTable">
      <thead>
        <tr>
          <th class="user-center"><input type="checkbox" id="chkAll"></th>
          <th data-sort="displayName">用户名 <span class="arrow" id="arr-displayName">↕</span></th>
          <th data-sort="userPrincipalName">账号 <span class="arrow" id="arr-userPrincipalName">↕</span></th>
          <th data-sort="_licSort">订阅 <span class="arrow" id="arr-_licSort">↕</span></th>
          <th class="user-center" data-sort="createdDateTime">创建时间 <span class="arrow" id="arr-createdDateTime">↕</span></th>
          <th data-sort="_globalLabel">全局 <span class="arrow" id="arr-_globalLabel">↕</span></th>
          <th>UUID</th>
        </tr>
      </thead>
      <tbody id="userBody"></tbody>
    </table>
  </div>
</div>

<div class="modal" id="modalPwd">
  <div class="dialog" style="max-width:420px;">
    <div class="header"><h3 style="margin:0;">重置密码</h3><button class="modal-close" onclick="closeModal('modalPwd')" aria-label="Close">✕</button></div>
    <div>
      <label class="inline"><input type="radio" name="pwdType" value="auto" checked> 自动生成高强度密码</label>
      <label class="inline"><input type="radio" name="pwdType" value="custom"> 自定义密码</label>
      <input type="text" id="customPwd" style="display:none;margin-top:8px;" placeholder="输入新密码">
    </div>
    <div class="footer">
      <button class="btn-ghost" onclick="closeModal('modalPwd')">取消</button>
      <button id="confirmPwd">确认</button>
    </div>
    <div id="pwdResult" style="font-size:12px;color:#1f2937;margin-top:10px;"></div>
  </div>
</div>

<div class="modal" id="modalLic">
  <div class="dialog" style="max-width:520px;">
    <div class="header"><h3 style="margin:0;">订阅余量</h3><button class="modal-close" onclick="closeModal('modalLic')" aria-label="Close">✕</button></div>
    <div id="licContent">加载中...</div>
  </div>
</div>

<script>
const adminPath = '${adminPath}';
let globalsCache = [];
let usersCache = [];
${checkPasswordComplexity.toString()}
let sortKey = 'displayName';
let sortDir = 1; // asc by default
let currentPage = 1;
let pageSize = 20;
let filterGlobal = 'ALL';
let searchField = 'displayName';
let searchText = '';

function closeModal(id){ document.getElementById(id).style.display='none'; }
function openModal(id){ document.getElementById(id).style.display='flex'; }

function updateArrows(){
  document.querySelectorAll('#userTable th[data-sort]').forEach(th=>{
    const key=th.getAttribute('data-sort');
    th.classList.remove('active');
    const arrow = document.getElementById('arr-'+key);
    if(arrow) arrow.innerText='↕';
    if(key===sortKey){
      th.classList.add('active');
      if(arrow) arrow.innerText = sortDir===1 ? '↑' : '↓';
    }
  });
}

function renderGlobalsFilter(){
  const wrap = document.getElementById('globalFilters');
  wrap.innerHTML = '<span class="label" style="margin:0;">按全局筛选：</span>';
  const allPill = document.createElement('div');
  allPill.className='pill active'; allPill.innerText='全部';
  allPill.onclick=()=>{ filterGlobal='ALL'; document.querySelectorAll('.pill').forEach(p=>p.classList.remove('active')); allPill.classList.add('active'); renderUserRows(); };
  wrap.appendChild(allPill);
  globalsCache.forEach(g=>{
    const pill=document.createElement('div'); pill.className='pill'; pill.innerText=g.label;
    pill.onclick=()=>{ filterGlobal=g.id; document.querySelectorAll('.pill').forEach(p=>p.classList.remove('active')); pill.classList.add('active'); renderUserRows(); };
    wrap.appendChild(pill);
  });
}

function applyFilterSort(list){
  let data = [...list];
  if(filterGlobal!=='ALL') data = data.filter(u=>u._globalId===filterGlobal);
  if(searchText){
    const txt = searchText.toLowerCase();
    data = data.filter(u=>{
      if(searchField==='displayName') return (u.displayName||'').toLowerCase().includes(txt);
      if(searchField==='userPrincipalName') return (u.userPrincipalName||'').toLowerCase().includes(txt);
      if(searchField==='_globalLabel') return (u._globalLabel||'').toLowerCase().includes(txt);
      if(searchField==='license'){
        return (u._licSort||'').toLowerCase().includes(txt);
      }
      return true;
    });
  }
  data.sort((a,b)=>{
    const va = a[sortKey] || '';
    const vb = b[sortKey] || '';
    if(typeof va === 'string') return sortDir * va.localeCompare(vb, 'zh-CN');
    return sortDir * ((va>vb)-(va<vb));
  });
  return data;
}

function renderUserRows(){
  updateArrows();
  const body=document.getElementById('userBody');
  const data = applyFilterSort(usersCache);
  const total = data.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  currentPage = Math.min(currentPage, totalPages);
  const start = (currentPage-1)*pageSize;
  const pageData = data.slice(start, start+pageSize);

  if(!pageData.length){ body.innerHTML='<tr><td colspan="7" style="text-align:center;">暂无数据</td></tr>'; }
  else {
    body.innerHTML=pageData.map(u=>{
      const lic = (u.assignedLicenses||[]).map(l=>'<span class="tag">'+(l.name||l.skuId)+'</span>').join('') || '<span style="color:#9ca3af;">无</span>';
      return '<tr>'+
        '<td class="user-center" data-label="选择"><input type="checkbox" class="chk" data-g="'+u._globalId+'" value="'+u.id+'"></td>'+
        '<td data-label="用户名"><strong>'+ (u.displayName||'') +'</strong></td>'+
        '<td data-label="账号">'+u.userPrincipalName+'</td>'+
        '<td data-label="订阅">'+lic+'</td>'+
        '<td class="user-center" data-label="创建时间">'+new Date(u.createdDateTime).toLocaleString()+'</td>'+
        '<td data-label="全局">'+u._globalLabel+'</td>'+
        '<td data-label="UUID" style="font-size:11px;color:#9ca3af;">'+u.id+'</td>'+
      '</tr>';
    }).join('');
  }
  document.getElementById('pageInfo').innerText = '第 '+currentPage+' / '+totalPages+' 页 · 共 '+total+' 条';
}

async function fetchGlobals(){
  const res = await fetch(adminPath + '/api/globals');
  const data = await res.json();
  globalsCache = data;
  renderGlobalsFilter();
}

async function fetchUsers(){
  document.getElementById('status').innerText='正在加载用户...';
  try {
    const res = await fetch(adminPath + '/api/users');
    const data = await res.json();
    if(!res.ok || !data.success) throw new Error(data.message || '加载用户失败');
    usersCache = data.users || [];
    renderUserRows();
    const failed = data.failedGlobals || [];
    if(failed.length){
      document.getElementById('status').style.color='#b45309';
      document.getElementById('status').innerText='加载完成，但以下全局未加载：'+failed.map(item=>item.label).join('、');
    } else {
      document.getElementById('status').style.color='#107c10';
      document.getElementById('status').innerText='加载完成';
      setTimeout(()=>document.getElementById('status').innerText='', 2000);
    }
  } catch(e) {
    usersCache=[];
    renderUserRows();
    document.getElementById('status').style.color='#b91c1c';
    document.getElementById('status').innerText=e.message||'加载用户失败';
  }
}

document.getElementById('btnRefresh').onclick=fetchUsers;
document.getElementById('btnPwd').onclick=()=>{
  if(getSelected().length===0) return alert('请选择用户');
  if(!document.getElementById('confirmPwd').disabled) document.getElementById('pwdResult').innerText='';
  openModal('modalPwd');
};
document.getElementById('btnLic').onclick=async()=>{
  openModal('modalLic');
  document.getElementById('licContent').innerText='查询中...';
  const res = await fetch(adminPath + '/api/licenses');
  const data = await res.json();
  document.getElementById('licContent').innerHTML = data.map(i=>{
    const remain=i.total-i.used;
    const pct=i.total?Math.round(i.used/i.total*100):0;
    const exp = i.expiresAt ? new Date(i.expiresAt).toLocaleString() : '-';
    return '<div style="margin:8px 0;">'
      + '<strong>'+i.globalLabel+' / '+i.skuPartNumber+'</strong>'
      + '<div style="color:#6b7280;font-size:12px;margin-top:4px;line-height:1.6;">总量 '+i.total+'，已用 '+i.used+'，剩余 '+remain+'，使用率 '+pct+'%</div>'
      + '<div style="color:#6b7280;font-size:12px;margin-top:2px;line-height:1.6;">订阅到期时间：'+exp+'</div>'
      + '<div style="margin-top:6px;height:6px;background:#e5e7eb;border-radius:8px;overflow:hidden;">'
      + '<div style="width:'+pct+'%;height:100%;background:var(--primary);"></div>'
      + '</div>'
      + '</div>';
  }).join('') || '暂无数据';
};
document.getElementById('btnDel').onclick=async()=>{
  const sel=getSelected(); if(!sel.length) return alert('请选择用户');
  if(!confirm('确认删除选中的 '+sel.length+' 个用户？不可恢复')) return;
  document.getElementById('status').innerText='删除中...';
  for (const item of sel){
    await fetch(adminPath + '/api/users/'+item.g+'/'+item.id,{method:'DELETE'});
  }
  fetchUsers();
};

function getSelected(){
  return Array.from(document.querySelectorAll('.chk:checked')).map(c=>({id:c.value,g:c.getAttribute('data-g')}));
}
document.getElementById('chkAll').onchange=(e)=>{
  document.querySelectorAll('.chk').forEach(c=>c.checked=e.target.checked);
};

document.querySelectorAll('input[name="pwdType"]').forEach(r=>{
  r.onchange=()=>{ document.getElementById('customPwd').style.display = r.value==='custom' ? 'block' : 'none'; };
});
document.getElementById('confirmPwd').onclick=async()=>{
  const button=document.getElementById('confirmPwd');
  if(button.disabled) return;
  const sel=getSelected(); if(!sel.length) return alert('请选择用户');
  const type=document.querySelector('input[name="pwdType"]:checked').value;
  let pwd='';
  if(type==='custom'){
    pwd=document.getElementById('customPwd').value;
    if(!checkPasswordComplexity(pwd)) return alert('密码需至少 8 位，且大小写字母/数字/符号中满足任意 3 类');
  }
  button.disabled=true;
  button.innerText='重置中…';
  const output=document.getElementById('pwdResult');
  const result=[];
  let succeeded=0;
  try {
    for(const s of sel){
      output.innerText='正在重置 '+(result.length+1)+' / '+sel.length+'…\\n'+result.join('\\n');
      const user=usersCache.find(u=>u.id===s.id && u._globalId===s.g);
      const account=user?.userPrincipalName || s.id;
      const finalPwd = type==='auto' ? generatePass() : pwd;
      try {
        const res=await fetch(adminPath + '/api/users/'+s.g+'/'+s.id+'/password',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:finalPwd})});
        const data=await res.json().catch(()=>({}));
        if(!res.ok || data.success!==true){
          const message=data.message || (res.status===401 ? '后台登录已过期，请重新登录' : (data.error || '重置失败（HTTP '+res.status+'）'));
          result.push('❌ '+account+'：'+message);
          continue;
        }
        succeeded++;
        result.push('✅ '+account+' => '+finalPwd);
      } catch(e) {
        result.push('❌ '+account+'：请求异常，无法确认是否重置成功，请重新操作');
      }
    }
    output.innerText='重置成功 '+succeeded+' 个，失败或未确认 '+(sel.length-succeeded)+' 个：\\n'+result.join('\\n');
  } finally {
    button.disabled=false;
    button.innerText='确认';
  }
};
function generatePass(){
  const chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
  let p=""; for(let i=0;i<12;i++) p+=chars[Math.floor(Math.random()*chars.length)];
  return p+"Aa1!";
}

// sorting
document.querySelectorAll('#userTable th[data-sort]').forEach(th=>{
  th.onclick=()=>{
    const key=th.getAttribute('data-sort');
    if(sortKey===key) sortDir*=-1; else {sortKey=key; sortDir=1;}
    renderUserRows();
  };
});
updateArrows();

// pagination controls
document.getElementById('pageSize').onchange=(e)=>{ pageSize=parseInt(e.target.value)||20; currentPage=1; renderUserRows(); };
document.getElementById('prevPage').onclick=()=>{ if(currentPage>1){ currentPage--; renderUserRows(); } };
document.getElementById('nextPage').onclick=()=>{
  const data=applyFilterSort(usersCache);
  const totalPages=Math.max(1,Math.ceil(data.length/pageSize));
  if(currentPage<totalPages){ currentPage++; renderUserRows(); }
};
document.getElementById('goPage').onclick=()=>{ const val=parseInt(document.getElementById('jumpPage').value)||1; const data=applyFilterSort(usersCache); const totalPages=Math.max(1,Math.ceil(data.length/pageSize)); currentPage=Math.min(Math.max(1,val),totalPages); renderUserRows(); };

// search
document.getElementById('btnSearch').onclick=()=>{
  searchField=document.getElementById('searchField').value;
  searchText=document.getElementById('searchText').value.trim();
  currentPage=1;
  renderUserRows();
};
document.getElementById('btnClear').onclick=()=>{
  document.getElementById('searchText').value='';
  searchText='';
  currentPage=1;
  renderUserRows();
};

(async()=>{ await fetchGlobals(); await fetchUsers(); })();
</script>
    `,
  });
}

function renderGlobalsPage(adminPath) {
  return adminLayout({
    title: '全局账户',
    adminPath,
    active: 'globals',
    content: `
<div class="section">
  <div class="toolbar globals-toolbar">
    <button id="btnAdd">➕ 新增全局</button>
    <div class="search-box globals-search-box">
      <span class="label" style="margin:0;">搜索：</span>
      <input id="gSearch" class="input-compact" placeholder="名称/域/租户">
      <button id="gSearchBtn" class="btn-ghost">搜索</button>
      <button id="gClearBtn" class="btn-ghost">清空</button>
    </div>
  </div>
  <div class="table-wrap">
    <table class="table globals-table" id="gTable">
      <thead><tr>
        <th data-sort="label">名称 <span class="arrow" id="garr-label">↕</span></th>
        <th data-sort="defaultDomain">域 <span class="arrow" id="garr-defaultDomain">↕</span></th>
        <th data-sort="tenantId">租户 <span class="arrow" id="garr-tenantId">↕</span></th>
        <th class="globals-center" data-sort="skuCount">SKU 数 <span class="arrow" id="garr-skuCount">↕</span></th>
        <th class="globals-actions">操作</th>
      </tr></thead>
      <tbody id="gBody"></tbody>
    </table>
  </div>
</div>

<div class="modal" id="modalG">
  <div class="dialog" style="max-width:720px;">
    <div class="header"><h3 id="gTitle" style="margin:0;">新增全局</h3><button class="modal-close" onclick="closeModal('modalG')" aria-label="Close">✕</button></div>
    <div class="row"><span class="label">展示名称（用户可见）</span><input id="gLabel"></div>
    <div class="row"><span class="label">默认邮箱后缀 (不含 @)</span><input id="gDomain"></div>
    <div class="row"><span class="label">租户 ID</span><input id="gTenant"></div>
    <div class="row"><span class="label">客户端 ID</span><input id="gClientId"></div>
    <div class="row"><span class="label">客户端密钥</span><input id="gSecret"></div>
    <div class="row"><span class="label">Telegram 认领验证码发件人邮箱（选填）</span><input id="gSenderEmail" placeholder="例如：noreply@your.onmicrosoft.com"><span style="color:#6b7280;font-size:12px;display:block;margin-top:4px;">用于 /claim 命令发送验证码，需有 Mail.Send 权限</span></div>
    <div class="row"><span class="label">SKU JSON (键为展示名, 值为 SKU ID)</span><textarea id="gSku" rows="4" placeholder='例如 {"E5开发版":"xxx","A1教育":"yyy"}'></textarea>
    <div class="toolbar" style="margin-top:6px;">
      <button id="btnFetchSku" class="btn-ghost" disabled>点我获取SKU</button>
      <span style="color:#6b7280;font-size:12px;line-height:1.4;">填入租户ID/客户端ID/客户端密钥后即可获取</span>
    </div>
    <div class="footer">
      <button class="btn-ghost" onclick="closeModal('modalG')">取消</button>
      <button id="btnSaveG">保存</button>
    </div>
  </div>
</div>

<script>
const adminPath='${adminPath}';
let editingId=null;
let gSortKey='label', gSortDir=1;
let gSearchText='';
let globalsData=[];

function closeModal(id){ document.getElementById(id).style.display='none'; }
function openModal(id){ document.getElementById(id).style.display='flex'; }

function updateGArrows(){
  ['label','defaultDomain','tenantId','skuCount'].forEach(k=>{
    const th=document.querySelector('#gTable th[data-sort="'+k+'"]');
    const arr=document.getElementById('garr-'+k);
    if(th){ th.classList.remove('active'); if(arr) arr.innerText='↕'; }
    if(k===gSortKey){ if(th) th.classList.add('active'); if(arr) arr.innerText=gSortDir===1?'↑':'↓'; }
  });
}

function renderGlobals(){
  updateGArrows();
  let list=[...globalsData];
  if(gSearchText){
    const t=gSearchText.toLowerCase();
    list=list.filter(x=>(x.label||'').toLowerCase().includes(t)||(x.defaultDomain||'').toLowerCase().includes(t)||(x.tenantId||'').toLowerCase().includes(t));
  }
  list.sort((a,b)=>{
    const va=a[gSortKey]||''; const vb=b[gSortKey]||'';
    if(typeof va==='string') return gSortDir*va.localeCompare(vb);
    return gSortDir*((va>vb)-(va<vb));
  });
  const body=document.getElementById('gBody');
  body.innerHTML=list.map(g=>{
    return '<tr>'+
      '<td data-label="名称"><strong>'+g.label+'</strong></td>'+
      '<td data-label="域">'+g.defaultDomain+'</td>'+
      '<td data-label="租户ID">'+g.tenantId+'</td>'+
      '<td class="globals-center" data-label="SKU数">'+g.skuCount+'</td>'+
      '<td class="globals-actions" data-label="操作"><button class="btn" onclick="editG(\\\''+g.id+'\\\')">编辑</button> <button class="btn-danger" onclick="delG(\\\''+g.id+'\\\')">删除</button></td>'+
    '</tr>';
  }).join('') || '<tr><td colspan="5" style="text-align:center;">暂无全局</td></tr>';
}

async function loadGlobals(){
  const res = await fetch(adminPath+'/api/globals');
  const data = await res.json();
  globalsData = data.map(g=>({...g, skuCount:Object.keys(g.skuMap||{}).length}));
  renderGlobals();
}

document.getElementById('btnAdd').onclick=()=>{editingId=null; document.getElementById('gTitle').innerText='新增全局'; openModal('modalG');};

window.editG=async(id)=>{
  const res=await fetch(adminPath+'/api/globals/'+id);
  const g=await res.json();
  editingId=id;
  document.getElementById('gTitle').innerText='编辑全局';
  document.getElementById('gLabel').value=g.label||'';
  document.getElementById('gDomain').value=g.defaultDomain||'';
  document.getElementById('gTenant').value=g.tenantId||'';
  document.getElementById('gClientId').value=g.clientId||'';
  document.getElementById('gSecret').value=g.clientSecret||'';
  document.getElementById('gSenderEmail').value=g.senderEmail||'';
  document.getElementById('gSku').value=JSON.stringify(g.skuMap||{}, null, 2);
  openModal('modalG');
};

window.delG=async(id)=>{
  if(!confirm('删除该全局？')) return;
  await fetch(adminPath+'/api/globals/'+id,{method:'DELETE'});
  loadGlobals();
};

document.getElementById('btnSaveG').onclick=async()=>{
  const payload={
    label:document.getElementById('gLabel').value.trim(),
    defaultDomain:document.getElementById('gDomain').value.trim(),
    tenantId:document.getElementById('gTenant').value.trim(),
    clientId:document.getElementById('gClientId').value.trim(),
    clientSecret:document.getElementById('gSecret').value.trim(),
    senderEmail:document.getElementById('gSenderEmail').value.trim(),
    skuMap:document.getElementById('gSku').value
  };
  const method = editingId ? 'PATCH' : 'POST';
  const url = adminPath+'/api/globals'+(editingId?'/'+editingId:'');
  const res = await fetch(url,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const d = await res.json();
  if(d.success){ closeModal('modalG'); loadGlobals(); }
  else alert(d.message||'保存失败');
};

function canFetchSku(){
  const t=(document.getElementById('gTenant').value||'').trim();
  const c=(document.getElementById('gClientId').value||'').trim();
  const s=(document.getElementById('gSecret').value||'').trim();
  return !!(t && c && s);
}
function refreshFetchBtn(){
  const btn=document.getElementById('btnFetchSku');
  btn.disabled = !canFetchSku();
}
['gTenant','gClientId','gSecret'].forEach(id=>{
  const el=document.getElementById(id);
  if(el) el.addEventListener('input', refreshFetchBtn);
});
refreshFetchBtn();

document.getElementById('btnFetchSku').onclick=async()=>{
  if(!canFetchSku()){ alert('请先填写租户ID、客户端ID、客户端密钥'); return; }
  const payload={
    tenantId:(document.getElementById('gTenant').value||'').trim(),
    clientId:(document.getElementById('gClientId').value||'').trim(),
    clientSecret:(document.getElementById('gSecret').value||'').trim()
  };
  const res=await fetch(adminPath+'/api/fetch_skus',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const data=await res.json();
  if(data.success){ document.getElementById('gSku').value=JSON.stringify(data.map||{},null,2); }
  else alert(data.message||'获取失败');
};

document.querySelectorAll('#gTable th[data-sort]').forEach(th=>{
  th.onclick=()=>{
    const k=th.getAttribute('data-sort');
    if(gSortKey===k) gSortDir*=-1; else {gSortKey=k; gSortDir=1;}
    renderGlobals();
  };
});
document.getElementById('gSearchBtn').onclick=()=>{ gSearchText=document.getElementById('gSearch').value.trim(); renderGlobals(); };
document.getElementById('gClearBtn').onclick=()=>{ document.getElementById('gSearch').value=''; gSearchText=''; renderGlobals(); };

loadGlobals();
</script>
    `,
  });
}

function renderInvitesPage(adminPath, globals) {
  return adminLayout({
    title: '邀请码管理',
    adminPath,
    active: 'invites',
    content: `
<div class="section">
  <div class="toolbar">
    <button id="btnGen">🎲 生成邀请码</button>
    <button id="btnRepairInviteScopes" class="btn-ghost">🔧 批量修复失效范围</button>
    <button id="btnDelInvites" class="btn-danger">🗑️ 删除所选</button>
    <button id="btnExport">⬇️ 导出所选</button>
    <button id="btnRefreshInvites">🔄 刷新</button>
  </div>
  <div class="invite-controls invite-search-sort-controls">
    <div class="invite-control-group">
      <span class="label">筛选/搜索：</span>
      <select id="iSearchField" class="input-compact">
        <option value="code">邀请码</option>
        <option value="status">状态</option>
        <option value="scope">限制范围</option>
      </select>
      <input id="iSearchText" class="input-compact" placeholder="输入关键词，支持模糊">
      <button id="iSearchBtn" class="btn-ghost">搜索</button>
      <button id="iClearBtn" class="btn-ghost">清空</button>
    </div>
    <div class="invite-control-group">
      <span class="label">排序：</span>
      <select id="sortKey" class="invite-sort-select">
        <option value="code">邀请码首字母</option>
        <option value="createdAt" selected>生成时间（最新优先）</option>
        <option value="usedAt">使用时间</option>
        <option value="status">使用状态</option>
        <option value="scope">限制范围</option>
      </select>
    </div>
  </div>
  <div class="invite-controls invite-pagination-controls">
    <div class="invite-control-group">
      <span class="label">分页：</span>
      <select id="pageSizeInvite">
        <option value="20" selected>20/页</option>
        <option value="30">30/页</option>
        <option value="50">50/页</option>
        <option value="100">100/页</option>
      </select>
      <span id="pageInfoInvite"></span>
      <button id="prevInvite">上一页</button>
      <button id="nextInvite">下一页</button>
      <input class="page-input" id="jumpInvite" type="number" min="1" placeholder="页码">
      <button id="goInvite">跳转</button>
    </div>
  </div>
  <div class="table-wrap">
    <table class="table invite-table">
      <thead><tr>
        <th><input type="checkbox" id="chkInviteAll"></th>
        <th data-sort="code">邀请码 <span class="arrow" id="iarr-code">↕</span></th>
        <th class="invite-center" data-sort="limit">限制次数 <span class="arrow" id="iarr-limit">↕</span></th>
        <th class="invite-center" data-sort="used">已用 <span class="arrow" id="iarr-used">↕</span></th>
        <th class="invite-center" data-sort="status">状态 <span class="arrow" id="iarr-status">↕</span></th>
        <th data-sort="scope">限制范围 <span class="arrow" id="iarr-scope">↕</span></th>
        <th class="invite-center" data-sort="createdAt">生成时间 <span class="arrow" id="iarr-createdAt">↕</span></th>
        <th class="invite-center" data-sort="usedAt">最近使用 <span class="arrow" id="iarr-usedAt">↕</span></th>
        <th class="invite-actions-cell">操作</th>
      </tr></thead>
      <tbody id="inviteBody"></tbody>
    </table>
  </div>
</div>

<div class="modal" id="modalRepairScopes">
  <div class="dialog" style="max-width:620px;">
    <div class="header"><h3 style="margin:0;">批量修复失效邀请码范围</h3><button class="modal-close" onclick="closeModal('modalRepairScopes')" aria-label="Close">✕</button></div>
    <div style="color:#6b7280;font-size:13px;line-height:1.5;margin-bottom:12px;">
      将修复 <strong id="brokenInviteCount">0</strong> 个范围失效且尚未使用的邀请码，并统一替换为以下范围。已使用、已删除及范围正常的邀请码不会被修改。
    </div>
    <div class="row">
      <span class="label">新的允许注册全局+订阅</span>
      <div id="repairScopeWrap" style="max-height:300px;overflow:auto;border:1px solid #e5e7eb;border-radius:12px;padding:10px;background:#fafafa;"></div>
    </div>
    <div class="footer">
      <button class="btn-ghost" onclick="closeModal('modalRepairScopes')">取消</button>
      <button id="confirmRepairInviteScopes">确认批量修复</button>
    </div>
  </div>
</div>

<div class="modal" id="modalEditScope">
  <div class="dialog" style="max-width:620px;">
    <div class="header"><h3 style="margin:0;">编辑邀请码租户范围</h3><button class="modal-close" onclick="closeModal('modalEditScope')" aria-label="Close">✕</button></div>
    <div class="row"><span class="label">邀请码</span><code id="editInviteCode"></code></div>
    <div class="row">
      <span class="label">允许注册的全局+订阅（全部取消即不限制范围）</span>
      <div id="editScopeWrap" style="max-height:300px;overflow:auto;border:1px solid #e5e7eb;border-radius:12px;padding:10px;background:#fafafa;"></div>
    </div>
    <div class="footer">
      <button class="btn-ghost" onclick="closeModal('modalEditScope')">取消</button>
      <button id="saveInviteScope">保存范围</button>
    </div>
  </div>
</div>

<div class="modal" id="modalInviteUsageLogs">
  <div class="dialog" style="max-width:820px;">
    <div class="header"><h3 style="margin:0;">邀请码使用记录</h3><button class="modal-close" onclick="closeModal('modalInviteUsageLogs')" aria-label="Close">✕</button></div>
    <div style="color:#6b7280;font-size:13px;line-height:1.5;margin-bottom:12px;">邀请码：<code id="usageLogsInviteCode"></code>。仅记录本功能上线后的成功注册，不含密码；网页注册记录客户端 IP，Telegram 无法获取用户真实 IP；每个邀请码最多保留最近 200 条。</div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>使用时间</th><th>注册方式</th><th>IP</th><th>租户</th><th>订阅</th><th>注册账号</th></tr></thead>
        <tbody id="usageLogsBody"></tbody>
      </table>
    </div>
    <div class="footer"><button class="btn-ghost" onclick="closeModal('modalInviteUsageLogs')">关闭</button></div>
  </div>
</div>

<div class="modal" id="modalGen">
  <div class="dialog" style="max-width:620px;">
    <div class="header"><h3 style="margin:0;">生成邀请码</h3><button class="modal-close" onclick="closeModal('modalGen')" aria-label="Close">✕</button></div>
    <div class="row"><span class="label">选择字符集 (至少选一项)</span>
      <label class="inline"><input type="checkbox" id="cUpper" checked> 大写</label>
      <label class="inline"><input type="checkbox" id="cLower" checked> 小写</label>
      <label class="inline"><input type="checkbox" id="cDigit" checked> 数字</label>
      <label class="inline"><input type="checkbox" id="cSym"> 特殊符号</label>
    </div>
    <div class="invite-gen-numbers">
      <label>邀请码长度 <small>(6-32位)</small><input id="cLen" type="number" value="12" min="6" max="32"></label>
      <label>生成数量 <small>(最多100个)</small><input id="cQty" type="number" value="10" min="1" max="100"></label>
      <label>每个邀请码可使用次数<input id="cLimit" type="number" value="1" min="1"></label>
    </div>
    <div style="color:#6b7280;font-size:12px;line-height:1.4;margin:8px 0;">
      提示：为避免混淆，已移除易混淆字符（如 0/O、1/I/l）。生成的邀请码使用加密安全的随机数，并自动去重。
    </div>
    <div class="row">
      <span class="label">限制可注册的全局+订阅 (至少选一项)</span>
      <div id="scopeWrap" style="max-height:200px;overflow:auto;border:1px solid #e5e7eb;border-radius:12px;padding:10px;background:#fafafa;"></div>
    </div>
    <div class="footer">
      <button class="btn-ghost" onclick="closeModal('modalGen')">取消生成</button>
      <button id="doGen">确定生成</button>
    </div>
  </div>
</div>

<script>
const adminPath='${adminPath}';
const globalsList = ${JSON.stringify(globals)};
function closeModal(id){ document.getElementById(id).style.display='none'; }
function openModal(id){ document.getElementById(id).style.display='flex'; }

let invitesCache=[];
let sortKey='createdAt'; // 默认按创建时间排序
let sortDir=-1; // 默认倒序（最新的在前）
let invitePage=1;
let invitePageSize=20;
let iSearchField='code';
let iSearchText='';

function updateIArrows(){
  ['code','limit','used','status','scope','createdAt','usedAt'].forEach(k=>{
    const th=document.querySelector('th[data-sort="'+k+'"]');
    const arr=document.getElementById('iarr-'+k);
    if(th){ th.classList.remove('active'); if(arr) arr.innerText='↕'; }
    if(k===sortKey){ if(th) th.classList.add('active'); if(arr) arr.innerText=sortDir===1?'↑':'↓'; }
  });
}

function buildScopeOptions(){
  const wrap=document.getElementById('scopeWrap');
  wrap.innerHTML = globalsList.map(g=>{
    const sku = Object.keys(g.skuMap||{});
    if(!sku.length) return '';
    return '<div style="margin-bottom:8px;"><strong>'+g.label+'</strong><br>'+sku.map(s=>{
      return '<label class="inline" style="margin-left:8px;"><input type="checkbox" class="scopeChk" data-g="'+g.id+'" data-sku="'+s+'"> '+g.label+' / '+s+'</label>';
    }).join('')+'</div>';
  }).join('') || '<div style="color:#9ca3af;">暂无全局/订阅</div>';
}

function scopeKey(scope){ return scope.globalId+'\u0000'+scope.skuName; }

function buildEditScopeOptions(allowed){
  const selected=new Set((allowed||[]).map(scopeKey));
  const wrap=document.getElementById('editScopeWrap');
  wrap.innerHTML = globalsList.map(g=>{
    const sku = Object.keys(g.skuMap||{});
    if(!sku.length) return '';
    return '<div class="invite-scope-group"><strong class="invite-scope-title">'+g.label+'</strong><div class="invite-scope-options">'+sku.map(s=>{
      const value=g.id+'|'+s;
      return '<label class="inline"><input type="checkbox" class="editScopeChk" value="'+value+'"'+(selected.has(g.id+'\u0000'+s)?' checked':'')+'> '+s+'</label>';
    }).join('')+'</div></div>';
  }).join('') || '<span style="color:#9ca3af;">请先在全局管理中配置订阅</span>';
}

function hasBrokenScope(invite){
  return (invite.allowed||[]).some(scope=>!globalsList.some(global=>global.id===scope.globalId && Object.prototype.hasOwnProperty.call(global.skuMap||{},scope.skuName)));
}

function canRepairBrokenScope(invite){
  return (invite.used||0) < (invite.limit||1) && hasBrokenScope(invite);
}

function buildRepairScopeOptions(){
  const wrap=document.getElementById('repairScopeWrap');
  wrap.innerHTML = globalsList.map(g=>{
    const sku=Object.keys(g.skuMap||{});
    if(!sku.length) return '';
    return '<div class="invite-scope-group"><strong class="invite-scope-title">'+g.label+'</strong><div class="invite-scope-options">'+sku.map(s=>
      '<label class="inline"><input type="checkbox" class="repairScopeChk" value="'+g.id+'|'+s+'"> '+s+'</label>'
    ).join('')+'</div></div>';
  }).join('') || '<span style="color:#9ca3af;">请先在全局管理中配置订阅</span>';
}

function openRepairInviteScopes(){
  const count=invitesCache.filter(canRepairBrokenScope).length;
  if(!count) return alert('没有检测到范围失效且尚未使用的邀请码');
  document.getElementById('brokenInviteCount').innerText=count;
  buildRepairScopeOptions();
  openModal('modalRepairScopes');
}

function openEditScope(code){
  const invite=invitesCache.find(c=>c.code===code);
  if(!invite) return alert('未找到邀请码，请刷新后重试');
  document.getElementById('editInviteCode').innerText=code;
  buildEditScopeOptions(invite.allowed);
  openModal('modalEditScope');
}

function escapeHtml(value){
  return String(value||'').replace(/[&<>'"]/g,char=>({ '&':'&amp;', '<':'&lt;', '>':'&gt;', "'":'&#39;', '"':'&quot;' })[char]);
}

function openInviteUsageLogs(code){
  const invite=invitesCache.find(c=>c.code===code);
  if(!invite) return alert('未找到邀请码，请刷新后重试');
  document.getElementById('usageLogsInviteCode').innerText=code;
  const logs=[...(invite.usageLogs||[])].sort((a,b)=>(b.usedAt||0)-(a.usedAt||0));
  document.getElementById('usageLogsBody').innerHTML=logs.map(log=>{
    const global=globalsList.find(item=>item.id===log.globalId);
    return '<tr>'+
      '<td data-label="使用时间">'+(log.usedAt?new Date(log.usedAt).toLocaleString():'-')+'</td>'+
      '<td data-label="注册方式">'+(log.channel==='telegram'?'Telegram Bot':'网页')+'</td>'+
      '<td data-label="IP">'+escapeHtml(log.ip||(log.channel==='telegram'?'不可获取':'-'))+'</td>'+
      '<td data-label="租户">'+escapeHtml(global?global.label:(log.globalLabel||'?'))+'</td>'+
      '<td data-label="订阅">'+escapeHtml(log.skuName)+'</td>'+
      '<td data-label="注册账号"><code>'+escapeHtml(log.email)+'</code></td>'+
    '</tr>';
  }).join('') || '<tr><td colspan="6" style="text-align:center;color:#6b7280;">暂无可用记录；历史使用明细无法从原有汇总数据还原</td></tr>';
  openModal('modalInviteUsageLogs');
}

document.getElementById('btnGen').onclick=()=>{buildScopeOptions(); openModal('modalGen');};
document.getElementById('btnRepairInviteScopes').onclick=openRepairInviteScopes;
document.getElementById('btnRefreshInvites').onclick=loadInvites;
document.getElementById('chkInviteAll').onchange=(e)=>{ document.querySelectorAll('.inviteChk').forEach(c=>c.checked=e.target.checked); };

document.getElementById('doGen').onclick=async()=>{
  const chars=[];
  if(document.getElementById('cUpper').checked) chars.push('upper');
  if(document.getElementById('cLower').checked) chars.push('lower');
  if(document.getElementById('cDigit').checked) chars.push('digit');
  if(document.getElementById('cSym').checked) chars.push('sym');
  if(!chars.length) return alert('至少选择一个字符集');
  const scopes = Array.from(document.querySelectorAll('.scopeChk:checked')).map(c=>({globalId:c.getAttribute('data-g'), skuName:c.getAttribute('data-sku')}));
  if(!scopes.length) return alert('至少选择一个可用范围');
  const payload={
    sets:chars,
    length:parseInt(document.getElementById('cLen').value)||16,
    quantity:parseInt(document.getElementById('cQty').value)||1,
    limit:parseInt(document.getElementById('cLimit').value)||1,
    scopes
  };
  const res=await fetch(adminPath+'/api/invites/generate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const data=await res.json();
  if(data.success){ alert('生成完成，新增 '+data.count+' 条'); closeModal('modalGen'); loadInvites(); }
  else alert(data.message||'生成失败');
};

document.getElementById('saveInviteScope').onclick=async()=>{
  const code=document.getElementById('editInviteCode').innerText;
  const scopes=[...document.querySelectorAll('.editScopeChk:checked')].map(x=>{
    const [globalId,skuName]=x.value.split('|');
    return {globalId,skuName};
  });
  const res=await fetch(adminPath+'/api/invites/'+encodeURIComponent(code),{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({scopes})});
  const data=await res.json();
  if(!data.success) return alert(data.message||'保存失败');
  closeModal('modalEditScope');
  await loadInvites();
};

document.getElementById('confirmRepairInviteScopes').onclick=async()=>{
  const scopes=[...document.querySelectorAll('.repairScopeChk:checked')].map(x=>{
    const [globalId,skuName]=x.value.split('|');
    return {globalId,skuName};
  });
  if(!scopes.length) return alert('请至少选择一个新的全局+订阅');
  const count=invitesCache.filter(canRepairBrokenScope).length;
  if(!count) return alert('没有检测到需要修复的邀请码');
  if(!confirm('确认将 '+count+' 个范围失效且尚未使用的邀请码统一替换为所选范围？已使用的邀请码不会被修改。')) return;
  const res=await fetch(adminPath+'/api/invites/repair-scopes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scopes})});
  const data=await res.json();
  if(!data.success) return alert(data.message||'批量修复失败');
  alert('已修复 '+data.updated+' 个邀请码');
  closeModal('modalRepairScopes');
  await loadInvites();
};

document.getElementById('btnDelInvites').onclick=async()=>{
  const sel = Array.from(document.querySelectorAll('.inviteChk:checked')).map(c=>c.value);
  if(!sel.length) return alert('请选择邀请码');
  if(!confirm('确认删除选中邀请码？')) return;
  await fetch(adminPath+'/api/invites/bulk',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({codes:sel})});
  loadInvites();
};

document.getElementById('btnExport').onclick=()=>{
  const sel = Array.from(document.querySelectorAll('.inviteChk:checked')).map(c=>c.value);
  if(!sel.length) return alert('请选择邀请码');
  const blob = new Blob([sel.join('\\n')], {type:'text/plain'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href=url; a.download='invites.txt'; a.click();
  URL.revokeObjectURL(url);
};

document.getElementById('sortKey').onchange=()=>{ sortKey=document.getElementById('sortKey').value; renderInvites(); };
document.querySelectorAll('th[data-sort]').forEach(th=>{
  th.onclick=()=>{ const k=th.getAttribute('data-sort'); if(k===sortKey) sortDir*=-1; else {sortKey=k; sortDir=1;} renderInvites(); };
});

document.getElementById('pageSizeInvite').onchange=(e)=>{ invitePageSize=parseInt(e.target.value)||20; invitePage=1; renderInvites(); };
document.getElementById('prevInvite').onclick=()=>{ if(invitePage>1){ invitePage--; renderInvites(); } };
document.getElementById('nextInvite').onclick=()=>{ const total=Math.max(1,Math.ceil(invitesCache.length/invitePageSize)); if(invitePage<total){ invitePage++; renderInvites(); } };
document.getElementById('goInvite').onclick=()=>{ const val=parseInt(document.getElementById('jumpInvite').value)||1; const total=Math.max(1,Math.ceil(invitesCache.length/invitePageSize)); invitePage=Math.min(Math.max(1,val), total); renderInvites(); };

document.getElementById('iSearchBtn').onclick=()=>{ iSearchField=document.getElementById('iSearchField').value; iSearchText=document.getElementById('iSearchText').value.trim(); invitePage=1; renderInvites(); };
document.getElementById('iClearBtn').onclick=()=>{ document.getElementById('iSearchText').value=''; iSearchText=''; invitePage=1; renderInvites(); };

function renderInvites(){
  updateIArrows();
  let list=[...invitesCache];
  if(iSearchText){
    const t=iSearchText.toLowerCase();
    list=list.filter(c=>{
      if(iSearchField==='code') return (c.code||'').toLowerCase().includes(t);
      if(iSearchField==='status'){
        const st = c.used>=c.limit ? '已用完' : '可用';
        return st.toLowerCase().includes(t);
      }
      if(iSearchField==='scope'){
        const scopeText = (c.allowed||[]).map(s=>{
          const g=globalsList.find(x=>x.id===s.globalId);
          return (g?g.label:'')+' '+s.skuName;
        }).join(' ');
        return scopeText.toLowerCase().includes(t);
      }
      return true;
    });
  }
  list.sort((a,b)=>{
    if(sortKey==='status'){
      return sortDir * (((a.used>=a.limit)?1:0) - ((b.used>=b.limit)?1:0));
    }
    if(sortKey==='scope'){
      const sa=(a.allowed||[]).map(s=>s.globalId+s.skuName).join(','); 
      const sb=(b.allowed||[]).map(s=>s.globalId+s.skuName).join(',');
      return sortDir * sa.localeCompare(sb);
    }
    const va=a[sortKey]||0, vb=b[sortKey]||0;
    if(typeof va==='string') return sortDir*va.localeCompare(vb);
    return sortDir*((va>vb)-(va<vb));
  });
  const total=list.length;
  const totalPages=Math.max(1,Math.ceil(total/invitePageSize));
  invitePage=Math.min(invitePage,totalPages);
  const start=(invitePage-1)*invitePageSize;
  const pageData=list.slice(start,start+invitePageSize);
  const body=document.getElementById('inviteBody');
  body.innerHTML = pageData.map(c=>{
    const status = c.used >= c.limit ? '<span class="tag" style="background:#fee2e2;color:#991b1b;">已用完</span>' : '<span class="tag" style="background:#dcfce7;color:#166534;">可用</span>';
    const scope = (c.allowed||[]).map(s=>{
      const g = globalsList.find(x=>x.id===s.globalId);
      return '<span class="tag">'+(g?g.label:'?')+' / '+s.skuName+'</span>';
    }).join('') || '<span style="color:#9ca3af;">未设置</span>';
    return '<tr>'+
      '<td data-label="选择"><input type="checkbox" class="inviteChk" value="'+c.code+'"></td>'+
      '<td data-label="邀请码"><code>'+c.code+'</code></td>'+
      '<td class="invite-center" data-label="限制次数">'+c.limit+'</td>'+
      '<td class="invite-center" data-label="已用">'+c.used+'</td>'+
      '<td class="invite-center" data-label="状态">'+status+'</td>'+
      '<td data-label="限制范围">'+scope+'</td>'+
      '<td class="invite-center" data-label="生成时间">'+new Date(c.createdAt).toLocaleString()+'</td>'+
      '<td class="invite-center" data-label="最近使用">'+ (c.usedAt?new Date(c.usedAt).toLocaleString():'-') +'</td>'+
      '<td class="invite-actions-cell" data-label="操作"><div class="invite-actions"><button class="btn-ghost usageLogsBtn" data-code="'+encodeURIComponent(c.code)+'">使用记录</button><button class="btn-ghost editScopeBtn" data-code="'+encodeURIComponent(c.code)+'">编辑范围</button></div></td>'+
    '</tr>';
  }).join('') || '<tr><td colspan="9" style="text-align:center;">暂无邀请码</td></tr>';
  body.querySelectorAll('.editScopeBtn').forEach(button=>{
    button.onclick=()=>openEditScope(decodeURIComponent(button.dataset.code));
  });
  body.querySelectorAll('.usageLogsBtn').forEach(button=>{
    button.onclick=()=>openInviteUsageLogs(decodeURIComponent(button.dataset.code));
  });
  document.getElementById('pageInfoInvite').innerText='第 '+invitePage+' / '+totalPages+' 页 · 共 '+total+' 条';
}

async function loadInvites(){
  const res = await fetch(adminPath+'/api/invites?sort='+sortKey);
  const data = await res.json();
  invitesCache = data;
  renderInvites();
}

loadInvites();
</script>
    `,
  });
}

function renderSettingsPage(adminPath, cfg) {
  const protectedPrefixes = (cfg.protectedPrefixes || []).join(',');
  return adminLayout({
    title: '设置',
    adminPath,
    active: 'settings',
    content: `
<div class="section">
  <h3 style="margin-top:0;">后台账号</h3>
  <div class="row"><span class="label">后台用户名</span><input id="sAdminUser" value="${cfg.adminUsername || 'admin'}" placeholder="例如：admin"></div>
  <div class="row"><span class="label">后台新密码</span><input id="sAdminPwd" type="password" placeholder="留空不修改（至少 8 位）"></div>
  <div style="color:#6b7280;font-size:12px;line-height:1.6;margin-top:6px;">
    说明：修改用户名/密码后，当前会话不受影响，下次登录按新账号登录。
  </div>
</div>

<div class="section">
  <h3 style="margin-top:0;">基础设置</h3>
  <div class="row"><span class="label">后台路径</span><input id="sPath" value="${cfg.adminPath}" placeholder="/admin"></div>
  <div class="row"><span class="label">Turnstile Site Key (留空关闭)</span><input id="sSite" value="${cfg.turnstile.siteKey || ''}"></div>
  <div class="row"><span class="label">Turnstile Secret Key (留空关闭)</span><input id="sSecret" value="${cfg.turnstile.secretKey || ''}"></div>
  
  <div class="row"><label class="inline" style="font-weight:bold;margin-top:10px;"><input type="checkbox" id="sDirectIpLimit" ${cfg.directIpLimit ? 'checked' : ''}> 全局限制每个 IP 的最高注册次数（无邀请码时）</label></div>
  <div class="row" style="margin-top:2px;margin-bottom:10px;"><span class="label">全局单个 IP 最大主注册次数</span><input type="number" id="sDirectIpLimitCount" value="${cfg.directIpLimitCount || 1}" min="1" max="999" style="max-width:120px;"></div>

  <div class="row"><label class="inline"><input type="checkbox" id="sInvite" ${cfg.invite?.enabled ? 'checked' : ''}> 启用邀请码注册</label></div>
  <div class="row" style="margin-top:6px;"><label class="inline" style="color:#6b7280;font-size:13px;"><input type="checkbox" id="sInviteIpLimit" ${cfg.invite?.ipLimit ? 'checked' : ''}> 启用同一网络 IP 次数防刷限制（仅对邀请码模式）</label></div>
  <div class="row" style="margin-top:6px;"><span class="label">单个邀请码下单 IP 最大注册次数</span><input type="number" id="sInviteIpLimitCount" value="${cfg.invite?.ipLimitCount || 1}" min="1" max="999" style="max-width:120px;"></div>
</div>

<div class="section">
  <h3 style="margin-top:0;">界面定制</h3>
  <div class="row">
    <span class="label">前台注册页订阅数量显示方式</span>
    <select id="sSkuDisplayMode">
      <option value="remaining" ${cfg.skuDisplayMode === 'remaining' ? 'selected' : ''}>显示剩余总量（默认）</option>
      <option value="used" ${cfg.skuDisplayMode === 'used' ? 'selected' : ''}>显示已注册人数</option>
      <option value="none" ${cfg.skuDisplayMode === 'none' ? 'selected' : ''}>隐藏数量仅显示订阅名</option>
    </select>
    </div>
  <div class="row">
    <span class="label">邀请码前缀（选填）</span>
    <input id="sInvitePrefix" value="${cfg.inviteCodePrefix || ''}" placeholder="例如：CF-M365-" style="max-width:200px;">
    <span style="color:#6b7280;font-size:12px;display:block;margin-top:4px;">生成邀请码时自动添加前缀，例如：CF-M365-Hk7m9XpN</span>
  </div>
  <div class="row" style="margin-top:8px;"><label class="inline"><input type="checkbox" id="sFooterOn" ${cfg.customFooter?.enabled ? 'checked' : ''}> 启用注册页底部自定义内容</label></div>
  <div class="row" style="margin-top:8px;">
    <span class="label">自定义内容 (支持普通文本与 HTML 标签，如 &lt;a&gt;)</span>
    <textarea id="sFooterContent" rows="3" placeholder="例如：&lt;a href='https://example.com' target='_blank' style='color:var(--primary);font-weight:600;text-decoration:none;'&gt;联系我们&lt;/a&gt;">${cfg.customFooter?.content || ''}</textarea>
  </div>
</div>

<div class="section">
  <h3 style="margin-top:0;">Telegram Bot 注册</h3>
  <div class="row"><label class="inline" style="font-weight:bold;"><input type="checkbox" id="sTgEnabled" ${cfg.telegram?.enabled ? 'checked' : ''}> 启用 Telegram Bot 对话式注册</label></div>
  <div class="row" style="margin-top:8px;"><span class="label">Bot Token（BotFather 颁发）</span><input id="sTgToken" value="${cfg.telegram?.botToken || ''}" placeholder="123456:ABC-DEF..."></div>
  <div class="row" style="margin-top:8px;"><span class="label">每个 Telegram 用户最大注册次数</span><input type="number" id="sTgPerUser" value="${cfg.telegram?.perUserLimit || 1}" min="1" max="999" style="max-width:120px;"></div>
  <div class="row" style="margin-top:8px;"><label class="inline"><input type="checkbox" id="sTgSelfPwd" ${cfg.telegram?.allowSelfPassword !== false ? 'checked' : ''}> 允许用户自行设置密码（关闭则仅自动生成）</label></div>
  <div class="row" style="margin-top:8px;"><label class="inline"><input type="checkbox" id="sTgRequireInvite" ${cfg.telegram?.requireInvite ? 'checked' : ''}> Bot 注册要求邀请码（与网页共用同一邀请码池）</label></div>
  <div class="row" style="margin-top:8px;"><label class="inline"><input type="checkbox" id="sTgAllowClaim" ${cfg.telegram?.allowClaim ? 'checked' : ''}> 允许用户认领网页注册的旧账号（需 Mail.Send 权限）</label></div>
  <div class="row" style="margin-top:8px;"><label class="inline" style="font-weight:bold;"><input type="checkbox" id="sTgForceJoin" ${cfg.telegram?.forceJoin ? 'checked' : ''}> 强制用户加入指定频道/群组才能使用 Bot</label></div>
  <div class="row" style="margin-top:8px;">
    <span class="label">要求加入的频道/群组（每行一个，支持 @username / t.me 链接 / 数字 chat ID / 邀请链接|chatId）</span>
    <textarea id="sTgForceJoinChats" rows="3" placeholder="例如：&#10;@mychannel&#10;https://t.me/mygroup&#10;-1001234567890">${(cfg.telegram?.forceJoinChats || []).join('\n')}</textarea>
    <span style="color:#6b7280;font-size:12px;display:block;margin-top:4px;">Bot 需为目标频道/群组的管理员（用于 getChatMember 验证成员身份）。支持格式：@username、https://t.me/username、数字 chat ID、私聊邀请链接|chatId。</span>
  </div>
  <div class="row" style="margin-top:8px;"><label class="inline"><input type="checkbox" id="sTgAutoInvite" ${cfg.telegram?.autoInviteOnJoin !== false ? 'checked' : ''}> 用户加入后自动发放一个专属邀请码（每人一次，可用 1 次，适用全部订阅）</label></div>
  <div class="row" style="margin-top:8px;">
    <span class="label">管理员 Telegram ID（英文逗号分隔，可使用 /geninvite 生成邀请码）</span>
    <input id="sTgAdminIds" value="${(cfg.telegram?.adminTgIds || []).join(', ')}" placeholder="例如：123456789, 987654321">
    <span style="color:#6b7280;font-size:12px;display:block;margin-top:4px;">如何获取你的 Telegram ID：发送 /start 给 @userinfobot</span>
  </div>
  <div style="color:#6b7280;font-size:12px;line-height:1.6;margin-top:8px;">
    说明：<br/>
    1) 填写 Bot Token 后点 <strong>💾 保存</strong>，再点 <strong>连接 Webhook</strong> 即可让 Bot 上线（自动绑定到本 Worker 域名）。<br/>
    2) Webhook 使用随机密钥校验来源，仅接受 Telegram 的请求。<br/>
    3) 用户在 Telegram 里发送 <code>/register</code> 注册、<code>/myaccounts</code> 管理账号（改密/删除）、<code>/claim</code> 认领旧账号、<code>/cancel</code> 取消。<br/>
    4) 管理员可使用 <code>/geninvite</code> 在 Telegram 中生成邀请码（需配置管理员 ID）。<br/>
   5) 认领功能需给 Azure 应用授予 <strong>Mail.Send</strong> 应用权限并管理员同意，并在<strong>全局管理</strong>中为每个租户配置发件人邮箱（多租户场景下每个租户可使用不同的发件人）。<br/>
   6) 强制加入：开启后非管理员用户必须加入所有指定频道/群组才能使用 Bot；加入后可自动获得一个专属邀请码（需配合 Bot 注册要求邀请码 使用）。<br/>
   7) Webhook 当前状态：<strong>${cfg.telegram?.webhookSecret ? '已连接 ✅' : '未连接 ⚪'}</strong>
  </div>
  <div class="toolbar" style="margin-top:12px;">
    <button id="btnTgSetWebhook" type="button">🔗 连接 Webhook</button>
    <button id="btnTgDelWebhook" type="button" style="background:#6b7280;">✂️ 断开 Webhook</button>
  </div>
</div>

<div class="section">
  <h3 style="margin-top:0;">额外保护账户（禁止注册）</h3>
  <div class="row">
    <span class="label">额外保护账户（英文逗号,分隔）</span>
    <textarea id="sProtectPrefixes" rows="3" placeholder="例如：admin,superadmin,root">${protectedPrefixes}</textarea>
  </div>
  <div style="color:#6b7280;font-size:12px;line-height:1.6;">
    说明：<br/>
    1) 此处仅匹配邮箱的 <strong>@ 前缀（local-part）</strong>，例如 <code>admin@abc.onmicrosoft.com</code> 只需配置 <code>admin</code>。<br/>
    2) 命中的用户名将 <strong>禁止在前台注册</strong>，并且若账号已存在，将 <strong>禁止通过面板或 API 删除</strong>（防误删/防篡改）。<br/>
    3) 默认已内置常见敏感用户名（如 admin/root 等），建议不要清空。
  </div>

  <div class="toolbar" style="margin-top:14px;">
    <button id="btnSaveSetting">💾 保存</button>
  </div>
</div>

<script>
const adminPath='${adminPath}';
function parseCommaList(v){
  return (v||'')
    .split(',')
    .map(s=>s.trim())
    .filter(Boolean);
}
document.getElementById('btnSaveSetting').onclick=async()=>{
  const adminUsername = (document.getElementById('sAdminUser').value || '').trim();
  const adminPassword = document.getElementById('sAdminPwd').value || '';
  const payload={
    adminPath: (document.getElementById('sPath').value || '/admin').trim(),
    adminUsername,
    adminPassword: adminPassword ? adminPassword : undefined,
    turnstile: { siteKey: (document.getElementById('sSite').value||'').trim(), secretKey: (document.getElementById('sSecret').value||'').trim() },
    protectedPrefixes: parseCommaList(document.getElementById('sProtectPrefixes').value),
    directIpLimit: document.getElementById('sDirectIpLimit').checked,
    directIpLimitCount: parseInt(document.getElementById('sDirectIpLimitCount').value) || 1,
    inviteEnabled: document.getElementById('sInvite').checked,
    inviteIpLimit: document.getElementById('sInviteIpLimit').checked,
    inviteIpLimitCount: parseInt(document.getElementById('sInviteIpLimitCount').value) || 1,
    customFooter: {
      enabled: document.getElementById('sFooterOn').checked,
      content: document.getElementById('sFooterContent').value
    },
    skuDisplayMode: document.getElementById('sSkuDisplayMode').value,
    inviteCodePrefix: document.getElementById('sInvitePrefix').value.trim(),
    telegram: {
      enabled: document.getElementById('sTgEnabled').checked,
      botToken: (document.getElementById('sTgToken').value||'').trim(),
      perUserLimit: parseInt(document.getElementById('sTgPerUser').value) || 1,
      allowSelfPassword: document.getElementById('sTgSelfPwd').checked,
      requireInvite: document.getElementById('sTgRequireInvite').checked,
      allowClaim: document.getElementById('sTgAllowClaim').checked,
      adminTgIds: (document.getElementById('sTgAdminIds').value||'').split(',').map(s=>s.trim()).filter(Boolean),
      forceJoin: document.getElementById('sTgForceJoin').checked,
      forceJoinChats: (document.getElementById('sTgForceJoinChats').value||'').split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean),
      autoInviteOnJoin: document.getElementById('sTgAutoInvite').checked
    }
  };
  const res=await fetch(adminPath+'/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const data=await res.json();
  if(data.success){
    alert('保存成功');
    if(data.newPath && data.newPath !== adminPath){ location.href = data.newPath + '/settings'; }
  } else alert(data.message||'保存失败');
};

const btnTgSet=document.getElementById('btnTgSetWebhook');
if(btnTgSet) btnTgSet.onclick=async()=>{
  if(!confirm('将使用当前保存的 Bot Token 连接 Webhook。请确保已先点击“保存”。是否继续？')) return;
  const res=await fetch(adminPath+'/api/tg/setwebhook',{method:'POST'});
  const data=await res.json();
  if(data.success){ alert('Webhook 已连接：\\n'+data.webhookUrl); location.reload(); }
  else alert(data.message||'连接失败');
};
const btnTgDel=document.getElementById('btnTgDelWebhook');
if(btnTgDel) btnTgDel.onclick=async()=>{
  if(!confirm('断开后 Bot 将停止接收消息，确定继续？')) return;
  const res=await fetch(adminPath+'/api/tg/deletewebhook',{method:'POST'});
  const data=await res.json();
  if(data.success){ alert('已断开 Webhook'); location.reload(); }
  else alert(data.message||'断开失败');
};
</script>
    `,
  });
}

/* -------------------- Core Logic -------------------- */
async function getAccessTokenForGlobal(global, fetcher) {
  const params = new URLSearchParams();
  params.append('client_id', global.clientId);
  params.append('scope', 'https://graph.microsoft.com/.default');
  params.append('client_secret', global.clientSecret);
  params.append('grant_type', 'client_credentials');
  const res = await fetcher(`https://login.microsoftonline.com/${global.tenantId}/oauth2/v2.0/token`, {
    method: 'POST',
    body: params,
  });
  const data = await res.json();
  if (!data.access_token) throw new Error('获取令牌失败');
  return data.access_token;
}

async function fetchSubscribedSkus(global, fetcher) {
  const token = await getAccessTokenForGlobal(global, fetcher);
  const resp = await fetcher('https://graph.microsoft.com/v1.0/subscribedSkus', {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err?.error?.message || '获取订阅 SKU 失败');
  }
  const data = await resp.json();
  return Array.isArray(data.value) ? data.value : [];
}

function remainingFromSubscribedSku(sku) {
  const enabled = Number(sku?.prepaidUnits?.enabled ?? 0);
  const consumed = Number(sku?.consumedUnits ?? 0);
  const remaining = enabled - consumed;
  return Number.isFinite(remaining) ? Math.max(0, remaining) : 0;
}
function getEnvHiddenList(env) {
  if (!env.HIDDEN_USER) return [];
  return env.HIDDEN_USER.split(/[;,]/).map(s => s.trim()).filter(Boolean);
}

function normalizeLower(v) {
  return (v || '').toString().trim().toLowerCase();
}

function getLocalPartFromUpn(upn) {
  const v = normalizeLower(upn);
  const at = v.indexOf('@');
  return at >= 0 ? v.slice(0, at) : v;
}

function buildProtectionSets(env, cfg) {
  const emailSet = new Set();
  (cfg.protectedUsers || []).forEach(u => {
    const x = normalizeLower(u);
    if (x) emailSet.add(x);
  });
  getEnvHiddenList(env).forEach(u => {
    const x = normalizeLower(u);
    if (x) emailSet.add(x);
  });

  const prefixSet = new Set();
  (cfg.protectedPrefixes || []).forEach(p => {
    const x = normalizeLower(p);
    if (x) prefixSet.add(x);
  });

  return { emailSet, prefixSet };
}

function isProtectedUpn(upn, env, cfg) {
  const { emailSet, prefixSet } = buildProtectionSets(env, cfg);
  const v = normalizeLower(upn);
  if (!v) return false;
  if (emailSet.has(v)) return true;
  const local = getLocalPartFromUpn(v);
  if (prefixSet.has(local)) return true;
  return false;
}
function filterProtectedUsers(list, env, cfg) {
  const { emailSet, prefixSet } = buildProtectionSets(env, cfg);
  return list.filter(u => {
    const upn = normalizeLower(u.userPrincipalName || '');
    if (emailSet.has(upn)) return false;
    const local = getLocalPartFromUpn(upn);
    if (prefixSet.has(local)) return false;
    return true;
  });
}

// Generate a password that always satisfies checkPasswordComplexity (4-select-3, length>=8).
function generatePassword(len = 14) {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnpqrstuvwxyz';
  const digit = '23456789';
  const symbol = '!@#$%^&*-_=+';
  const all = upper + lower + digit + symbol;
  const rand = (set) => set[crypto.getRandomValues(new Uint32Array(1))[0] % set.length];
  // guarantee one of each category (covers 4-of-4, well above the 3 required)
  const chars = [rand(upper), rand(lower), rand(digit), rand(symbol)];
  while (chars.length < Math.max(8, len)) chars.push(rand(all));
  // Fisher-Yates shuffle so the guaranteed chars aren't always at the front
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

async function rollbackM365User(token, userId) {
  if (!userId) return { ok: false, message: 'missing user id' };
  try {
    const resp = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(userId)}`, {
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${token}` }
    });
    if (resp.ok || resp.status === 404) return { ok: true };
    const body = await resp.text().catch(() => '');
    return { ok: false, message: body.slice(0, 200) || `HTTP ${resp.status}` };
  } catch (e) {
    return { ok: false, message: e?.message || 'unknown error' };
  }
}

// Core M365 user creation, shared by web form and Telegram bot.
// Performs: protected-username check, password validation, Graph create + license assign.
// Returns { success, email } or { success:false, message, status }.
async function createM365User(env, cfg, { global, username, password, skuId }) {
  const userEmail = `${username}@${global.defaultDomain}`;
  if (isProtectedUpn(userEmail, env, cfg)) {
    return { success: false, message: '该用户名被禁止注册！请勿尝试注册非法用户名！', status: 403 };
  }

  if (password.toLowerCase().includes(username.toLowerCase())) return { success: false, message: '密码不能包含用户名', status: 400 };
  if (!checkPasswordComplexity(password)) return { success: false, message: '密码不符合复杂度', status: 400 };

  const token = await getAccessTokenForGlobal(global, fetch);
  // create user
  const createResp = await fetch('https://graph.microsoft.com/v1.0/users', {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      accountEnabled: true,
      displayName: username,
      mailNickname: username,
      userPrincipalName: userEmail,
      passwordProfile: { forceChangePasswordNextSignIn: false, password },
      usageLocation: "CN"
    })
  });
  if (!createResp.ok) {
    const err = await createResp.json().catch(() => ({}));
    return { success: false, message: err.error?.message || '创建失败', status: 400 };
  }
  const newUser = await createResp.json();

  // assign license
  let licResp;
  try {
    licResp = await fetch(`https://graph.microsoft.com/v1.0/users/${newUser.id}/assignLicense`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ addLicenses: [{ disabledPlans: [], skuId }], removeLicenses: [] })
    });
  } catch (e) {
    const rollback = await rollbackM365User(token, newUser.id);
    const cleanup = rollback.ok ? '已自动删除刚创建的账号。' : `自动回滚删除失败：${rollback.message}`;
    return { success: false, message: `订阅分配请求失败：${e?.message || '未知错误'}；${cleanup}`, status: rollback.ok ? 400 : 500, accountMayExist: !rollback.ok };
  }
  if (!licResp.ok) {
    const err = await licResp.json().catch(() => ({}));
    const rollback = await rollbackM365User(token, newUser.id);
    const cleanup = rollback.ok ? '已自动删除刚创建的账号。' : `自动回滚删除失败：${rollback.message}`;
    return { success: false, message: `订阅分配失败：${err.error?.message || '未知错误'}；${cleanup}`, status: rollback.ok ? 400 : 500, accountMayExist: !rollback.ok };
  }

  return { success: true, email: userEmail };
}

async function handleRegister(env, req, cfg) {
  const form = await req.formData();
  const username = (form.get('username') || '').trim();
  const password = form.get('password') || '';
  const skuName = form.get('skuName');
  const globalId = form.get('globalId');
  const inviteCode = form.get('inviteCode');
  const turnstileToken = form.get('cf-turnstile-response');
  const clientIp = req.headers.get('CF-Connecting-IP');

  const global = (cfg.globals || []).find(g => g.id === globalId);
  if (!global) return jsonResponse({ success: false, message: '请选择有效全局' }, 400);
  const skuMap = global.skuMap || {};
  const skuId = skuMap[skuName];
  if (!skuId) return jsonResponse({ success: false, message: '请选择有效订阅' }, 400);
  if (!/^[a-zA-Z0-9]+$/.test(username)) return jsonResponse({ success: false, message: '用户名格式错误' }, 400);

  // Global IP limit verification (if inviteMode is disabled or it's a general protection layer)
  if (!cfg.invite?.enabled && cfg.directIpLimit && clientIp) {
    const rawIpRecord = await env.CONFIG_KV.get(`ip_track:${clientIp}`);
    const ipUsesCount = parseInt(rawIpRecord) || 0;
    const globalIpLimitCount = cfg.directIpLimitCount || 1;
    if (ipUsesCount >= globalIpLimitCount) {
      return jsonResponse({ success: false, message: `您的网络 IP 已达系统最大注册次数限制（${globalIpLimitCount}次），不可再注册` }, 403);
    }
  }

  let webInviteConsumed = false;
  let webInviteIpConsumed = false;

  // invitation check
  if (cfg.invite?.enabled) {
    const invites = await getInvites(env);
    const idx = invites.findIndex(c => c.code === inviteCode);
    if (idx === -1) return jsonResponse({ success: false, message: '邀请码无效' }, 400);
    const c = invites[idx];
    if (c.used >= c.limit) return jsonResponse({ success: false, message: '邀请码已用完' }, 400);

    // IP limit verification
    if (cfg.invite?.ipLimit && clientIp) {
      if (!c.usedIps) c.usedIps = [];
      const ipUses = c.usedIps.filter(ip => ip === clientIp).length;
      const limitCount = cfg.invite?.ipLimitCount || 1;
      if (ipUses >= limitCount) {
        return jsonResponse({ success: false, message: `您的网络 IP 已达最大注册次数限制（${limitCount}次），不可再注册` }, 403);
      }
    }

    const allowed = c.allowed || [];
    const matched = !allowed.length || allowed.some(a => a.globalId === globalId && a.skuName === skuName);
    if (!matched) return jsonResponse({ success: false, message: '邀请码不允许当前全局/订阅' }, 400);

    c.used += 1; c.usedAt = Date.now();
    webInviteConsumed = true;
    if (cfg.invite?.ipLimit && clientIp) {
      c.usedIps.push(clientIp);
      webInviteIpConsumed = true;
    }
    invites[idx] = c; await saveInvites(env, invites);
  }

  // turnstile verify
  if (cfg.turnstile?.secretKey && turnstileToken) {
    const ver = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: cfg.turnstile.secretKey, response: turnstileToken, remoteip: clientIp })
    });
    const verData = await ver.json();
    if (!verData.success) {
      if (webInviteConsumed) await refundInviteUse(env, inviteCode, webInviteIpConsumed ? clientIp : null);
      return jsonResponse({ success: false, message: '人机验证失败' }, 400);
    }
  }

  const result = await createM365User(env, cfg, { global, username, password, skuId });
  if (!result.success) {
    if (webInviteConsumed && !result.accountMayExist) await refundInviteUse(env, inviteCode, webInviteIpConsumed ? clientIp : null);
    return jsonResponse({ success: false, message: result.message }, result.status || 400);
  }
  if (webInviteConsumed) {
    await recordInviteUsage(env, inviteCode, {
      channel: 'web', globalId: global.id, globalLabel: global.label, skuName, email: result.email, ip: clientIp,
    });
  }

  // Increment Global IP usage counter
  if (!cfg.invite?.enabled && cfg.directIpLimit && clientIp) {
    const existing = await env.CONFIG_KV.get(`ip_track:${clientIp}`);
    await env.CONFIG_KV.put(`ip_track:${clientIp}`, ((parseInt(existing) || 0) + 1).toString());
  }

  return jsonResponse({ success: true, email: result.email });
}

/* -------------------- Telegram Bot -------------------- */
// Escape text for Telegram HTML parse_mode.
function tgHtmlEsc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Call the Telegram Bot API. Returns parsed JSON (or {} on failure).
async function tgApi(token, method, payload) {
  try {
    const resp = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return await resp.json().catch(() => ({}));
  } catch {
    return {};
  }
}

// Per-chat conversation state (KV, short TTL so stale flows auto-expire).
async function getTgState(env, chatId) {
  const raw = await env.CONFIG_KV.get(KV.TG_STATE_PREFIX + chatId, 'json');
  return raw || { step: 'idle' };
}
async function setTgState(env, chatId, state, userId) {
  const ownerId = userId != null ? String(userId) : (state?.userId != null ? String(state.userId) : null);
  const next = ownerId ? { ...state, userId: ownerId } : state;
  await env.CONFIG_KV.put(KV.TG_STATE_PREFIX + chatId, JSON.stringify(next), { expirationTtl: 900 });
}
async function clearTgState(env, chatId) {
  await env.CONFIG_KV.delete(KV.TG_STATE_PREFIX + chatId);
}
function tgStateBelongsTo(state, userId) {
  if (!state?.userId) return true;
  return userId != null && String(state.userId) === String(userId);
}
async function rejectTgStateOwnerMismatch(env, cfg, chatId) {
  await clearTgState(env, chatId);
  await tgApi(cfg.telegram.botToken, 'sendMessage', {
    chat_id: chatId,
    text: '当前会话已失效，请重新发送 /start 后继续。',
  });
}
async function acquireTgOpLock(env, key, ttl = 120) {
  const fullKey = KV.TG_OP_PREFIX + key;
  const existing = await env.CONFIG_KV.get(fullKey);
  if (existing) return null;
  await env.CONFIG_KV.put(fullKey, Date.now().toString(), { expirationTtl: ttl });
  return fullKey;
}
async function releaseTgOpLock(env, fullKey) {
  if (fullKey) await env.CONFIG_KV.delete(fullKey);
}

// -------- Ownership binding (which M365 accounts a TG user owns) --------
// Stored as [{ email, globalId }] under tg_owner:<userId>. No TTL (persistent).
async function getTgOwned(env, userId) {
  if (!userId) return [];
  const raw = await env.CONFIG_KV.get(KV.TG_OWNER_PREFIX + userId, 'json');
  return Array.isArray(raw) ? raw : [];
}
async function addTgOwned(env, userId, email, globalId) {
  if (!userId) return;
  const list = await getTgOwned(env, userId);
  const em = (email || '').toLowerCase();
  if (list.some(x => (x.email || '').toLowerCase() === em && x.globalId === globalId)) return;
  list.push({ email, globalId });
  await env.CONFIG_KV.put(KV.TG_OWNER_PREFIX + userId, JSON.stringify(list));
}
async function removeTgOwned(env, userId, email, globalId) {
  if (!userId) return;
  const em = (email || '').toLowerCase();
  const list = (await getTgOwned(env, userId)).filter(
    x => !((x.email || '').toLowerCase() === em && x.globalId === globalId)
  );
  await env.CONFIG_KV.put(KV.TG_OWNER_PREFIX + userId, JSON.stringify(list));
}

// -------- Graph helpers for account management --------
// Look up a user by UPN in a specific global. Returns { id, userPrincipalName } or null.
async function graphFindUser(global, email) {
  try {
    const token = await getAccessTokenForGlobal(global, fetch);
    const resp = await fetch(
      `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(email)}?$select=id,userPrincipalName`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    if (!resp.ok) return null;
    return await resp.json();
  } catch { return null; }
}

// Reset a user's password. Returns { success, message }.
async function graphResetPassword(global, email, newPassword) {
  const user = await graphFindUser(global, email);
  if (!user?.id) return { success: false, message: '账号不存在或无法访问' };
  try {
    const token = await getAccessTokenForGlobal(global, fetch);
    const resp = await fetch(`https://graph.microsoft.com/v1.0/users/${user.id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ passwordProfile: { forceChangePasswordNextSignIn: false, password: newPassword } }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      return { success: false, message: err.error?.message || '改密失败' };
    }
    return { success: true };
  } catch (e) { return { success: false, message: e.message }; }
}

// Delete a user (with protected pre-check). Returns { success, message }.
async function graphDeleteUser(env, cfg, global, email) {
  if (isProtectedUpn(email, env, cfg)) return { success: false, message: '该账号受保护，禁止删除' };
  const user = await graphFindUser(global, email);
  if (!user?.id) return { success: false, message: '账号不存在或无法访问' };
  try {
    const token = await getAccessTokenForGlobal(global, fetch);
    const resp = await fetch(`https://graph.microsoft.com/v1.0/users/${user.id}`, {
      method: 'DELETE', headers: { Authorization: `Bearer ${token}` },
    });
    if (!resp.ok) {
      const t = await resp.text().catch(() => '');
      return { success: false, message: '删除失败：' + t.slice(0, 200) };
    }
    return { success: true };
  } catch (e) { return { success: false, message: e.message }; }
}

// Send a claim verification code to the account's own M365 mailbox via Graph sendMail.
// Requires Mail.Send application permission and a configured sender mailbox.
async function graphSendClaimCode(cfg, global, toEmail, code) {
  // 优先使用租户级配置的发件人邮箱，向后兼容全局配置
  const sender = (global.senderEmail || cfg.telegram?.senderEmail || '').trim();
  if (!sender) return { success: false, message: '未配置发件人邮箱，无法发送验证码' };
  try {
    const token = await getAccessTokenForGlobal(global, fetch);
    const resp = await fetch(
      `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(sender)}/sendMail`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: {
            subject: 'Telegram 账号认领验证码',
            body: { contentType: 'Text', content: `你的验证码是：${code}\n\n10 分钟内有效。如非本人操作请忽略。` },
            toRecipients: [{ emailAddress: { address: toEmail } }],
          },
          saveToSentItems: false,
        }),
      }
    );
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      return { success: false, message: err.error?.message || '邮件发送失败' };
    }
    return { success: true };
  } catch (e) { return { success: false, message: e.message }; }
}

// Validate an invite code against a chosen global+sku. Returns { ok, message }.
async function validateBotInvite(env, code, globalId, skuName) {
  const invites = await getInvites(env);
  const c = invites.find(x => x.code === code);
  if (!c) return { ok: false, message: '邀请码无效' };
  if (c.used >= c.limit) return { ok: false, message: '邀请码已用完' };
  const allowed = c.allowed || [];
  const matched = !allowed.length || allowed.some(a => a.globalId === globalId && a.skuName === skuName);
  if (!matched) return { ok: false, message: '邀请码不允许当前订阅' };
  return { ok: true };
}
// Consume one use of an invite code (called just before account creation).
async function consumeBotInvite(env, code) {
  const invites = await getInvites(env);
  const idx = invites.findIndex(x => x.code === code);
  if (idx === -1) return;
  invites[idx].used = (invites[idx].used || 0) + 1;
  invites[idx].usedAt = Date.now();
  await saveInvites(env, invites);
}
// Refund one use of an invite code (called when account creation fails after consuming).
async function refundBotInvite(env, code) {
  await refundInviteUse(env, code);
}

// ---- Force-join & auto-invite helpers ----

// Parse a force-join chat entry string into { id, url }.
// Supported: @username, https://t.me/username, inviteLink|chatId, -100xxx.
function parseTgChatEntry(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (s.includes('|')) {
    const [link, cid] = s.split('|').map(x => (x || '').trim());
    return { id: cid || null, url: link || null };
  }
  if (s.startsWith('@')) return { id: s, url: `https://t.me/${s.slice(1)}` };
  if (/^https?:\/\/t\.me\//i.test(s)) {
    const m = s.match(/t\.me\/([a-zA-Z0-9_]+)/i);
    return { id: m ? `@${m[1]}` : null, url: s };
  }
  if (/^-?\d+$/.test(s)) return { id: s, url: null };
  return { id: `@${s}`, url: `https://t.me/${s}` };
}

// Check whether a Telegram user is a member of all required chats.
// Returns { joined: boolean, missing: [{ id, url, title }] }.
async function checkTgMembership(token, userId, chats) {
  const missing = [];
  for (const entry of chats) {
    const parsed = parseTgChatEntry(entry);
    if (!parsed) continue;
    if (!parsed.id) { missing.push({ ...parsed, title: '频道/群组' }); continue; }
    const res = await tgApi(token, 'getChatMember', { chat_id: parsed.id, user_id: userId });
    const status = res?.result?.status;
    if (status === 'member' || status === 'administrator' || status === 'creator' || status === 'restricted') continue;
    let title = parsed.id;
    let chatType = null;
    let error = null;
    if (!res?.ok) error = res?.description || 'Bot 无权查询此频道/群组（请将 Bot 添加为管理员）';
    const chatRes = await tgApi(token, 'getChat', { chat_id: parsed.id });
    if (chatRes?.ok && chatRes?.result) {
      if (chatRes.result.title) title = chatRes.result.title;
      chatType = chatRes.result.type || null;
    }
    missing.push({ ...parsed, title, chatType, error });
  }
  return { joined: missing.length === 0, missing };
}

// Show (or edit) the force-join gate: list chats to join + re-check button.
async function showTgJoinGate(env, cfg, chatId, missing, msgId) {
  const token = cfg.telegram.botToken;
  await clearTgState(env, chatId);
  const lines = ['🔒 请先加入以下频道和群组后使用本 Bot：', ''];
  const buttons = [];
  for (const m of missing) {
    const label = m.title || '频道/群组';
    const icon = m.chatType === 'channel' ? '📢' : (m.chatType === 'group' || m.chatType === 'supergroup') ? '👥' : '📢';
    lines.push(`${icon} ${tgHtmlEsc(label)}`);
    if (m.error) lines.push(`    ⚠️ ${tgHtmlEsc(m.error)}`);
    if (m.url) buttons.push([{ text: `${icon} 加入 ${label}`, url: m.url }]);
  }
  lines.push('', '加入后点击下方按钮重新验证：');
  buttons.push([{ text: '✅ 我已加入', callback_data: 'join:check' }]);
  await tgSendOrEdit(token, chatId, msgId, {
    text: lines.join('\n'),
    reply_markup: { inline_keyboard: buttons },
  });
}

// Generate a personal 1-use invite code for auto-grant. allowed=[] means all scopes.
async function grantAutoInvite(env, cfg, userId) {
  const prefix = (cfg.inviteCodePrefix || '').trim();
  const length = 12;
  const dict = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  await ensureInvites(env);
  const invites = await getInvites(env);
  const existingCodes = new Set(invites.map(x => x.code));
  let code = '';
  for (let attempt = 0; attempt < 50; attempt++) {
    let candidate = prefix;
    const randomBytes = new Uint8Array(length);
    crypto.getRandomValues(randomBytes);
    for (let j = 0; j < length; j++) candidate += dict[randomBytes[j] % dict.length];
    if (!existingCodes.has(candidate)) { code = candidate; break; }
  }
  if (!code) return null;
  invites.push({ code, limit: 1, used: 0, createdAt: Date.now(), usedAt: null, allowed: [], autoFor: String(userId) });
  await saveInvites(env, invites);
  return code;
}

// Auto-grant a personal invite code to a user (once per user). Returns true if a new code was granted.
async function tgAutoGrantInvite(env, cfg, chatId, userId) {
  const token = cfg.telegram.botToken;
  const autoKey = KV.TG_AUTO_INVITE_PREFIX + userId;
  const existing = await env.CONFIG_KV.get(autoKey, 'json');
  if (existing?.code) return false;
  const code = await grantAutoInvite(env, cfg, userId);
  if (!code) return false;
  await env.CONFIG_KV.put(autoKey, JSON.stringify({ code, at: Date.now() }));
  await tgApi(token, 'sendMessage', {
    chat_id: chatId,
    text: `🎉 感谢加入！这是你的专属邀请码：\n\n<code>${tgHtmlEsc(code)}</code>\n\n发送 /register 开始注册，注册时输入此邀请码即可。`,
    parse_mode: 'HTML',
  });
  return true;
}

// Force-join gate for message/callback handlers. Returns true if blocked (gate message shown).
async function tgForceJoinCheck(env, cfg, chatId, userId, msgId) {
  if (!cfg.telegram.forceJoin || !(cfg.telegram.forceJoinChats || []).length) return false;
  const isAdmin = (cfg.telegram.adminTgIds || []).includes(String(userId));
  if (isAdmin) return false;
  const result = await checkTgMembership(cfg.telegram.botToken, userId, cfg.telegram.forceJoinChats);
  if (!result.joined) {
    await showTgJoinGate(env, cfg, chatId, result.missing, msgId);
    return true;
  }
  if (cfg.telegram.autoInviteOnJoin !== false) {
    await tgAutoGrantInvite(env, cfg, chatId, userId);
  }
  return false;
}

// Build the flat list of selectable subscriptions across all globals (with remaining counts).
async function buildTgSkuOptions(cfg) {
  const options = [];
  for (const g of (cfg.globals || [])) {
    let bySkuId = new Map();
    try {
      const subscribed = await fetchSubscribedSkus(g, fetch);
      bySkuId = new Map(subscribed.map(s => [String(s.skuId).toLowerCase(), s]));
    } catch { /* fail open: still list names without counts */ }
    const skuMap = g.skuMap || {};
    for (const name of Object.keys(skuMap)) {
      const skuId = String(skuMap[name] || '').toLowerCase();
      const sku = bySkuId.get(skuId);
      const rem = sku ? remainingFromSubscribedSku(sku) : 0;
      const used = sku ? Number(sku.consumedUnits ?? 0) : 0;
      let label = g.label ? `${g.label} · ${name}` : name;
      if (cfg.skuDisplayMode === 'used') label += `（已注册：${used}）`;
      else if (cfg.skuDisplayMode !== 'none') label += `（剩余：${rem}）`;
      options.push({ globalId: g.id, skuName: name, label, remaining: rem });
    }
  }
  options.sort((a, b) => (b.remaining - a.remaining));
  return options;
}

function tgBackMarkup(callbackData, text = '◀️ 返回上一步') {
  return { inline_keyboard: [[{ text, callback_data: callbackData }]] };
}

async function tgSendOrEdit(token, chatId, msgId, payload) {
  if (msgId) {
    return tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, ...payload });
  }
  return tgApi(token, 'sendMessage', { chat_id: chatId, ...payload });
}

function tgSelectedSkuLabel(state) {
  const opt = (state.options || []).find(o => o.globalId === state.globalId && o.skuName === state.skuName);
  return opt?.label || state.skuName || '当前订阅';
}

async function showTgMainMenu(env, cfg, chatId, userId, msgId) {
  const token = cfg.telegram.botToken;
  await clearTgState(env, chatId);
  const isAdmin = (cfg.telegram.adminTgIds || []).includes(String(userId));
  const lines = [
    '欢迎使用 Microsoft 365 自助管理 Bot 👋',
    '',
    '可用命令：',
    '/register — 注册新账号',
    '/myaccounts — 查看并管理我的账号（改密 / 删除）',
  ];
  if (cfg.telegram.allowClaim) lines.push('/claim — 认领我在网页注册的旧账号');
  if (isAdmin) lines.push('/geninvite — 生成邀请码（管理员专用）');
  lines.push('/cancel — 取消当前操作');
  await tgSendOrEdit(token, chatId, msgId, { text: lines.join('\n') });
}

async function showTgSkuPicker(env, cfg, chatId, msgId, userId) {
  const token = cfg.telegram.botToken;
  const options = await buildTgSkuOptions(cfg);
  if (!options.length) {
    await clearTgState(env, chatId);
    await tgSendOrEdit(token, chatId, msgId, { text: '暂无可用订阅，请稍后再试或联系管理员。' });
    return;
  }
  await setTgState(env, chatId, { step: 'awaiting_sku', options }, userId);
  const keyboard = options.map((o, i) => [{ text: o.label, callback_data: `sku:${i}` }]);
  keyboard.push([{ text: '◀️ 返回主菜单', callback_data: 'nav:home' }]);
  await tgSendOrEdit(token, chatId, msgId, {
    text: '欢迎使用 Microsoft 365 自助注册 👋\n请选择要开通的订阅：',
    reply_markup: { inline_keyboard: keyboard },
  });
}

async function showTgInvitePrompt(env, cfg, chatId, state, msgId, userId) {
  const token = cfg.telegram.botToken;
  if (!state.globalId || !state.skuName) {
    await showTgSkuPicker(env, cfg, chatId, msgId, userId);
    return;
  }
  const next = { ...state, step: 'awaiting_invite' };
  delete next.inviteCode;
  delete next.username;
  await setTgState(env, chatId, next, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: `已选择：${tgSelectedSkuLabel(next)}\n\n请输入邀请码：`,
    reply_markup: tgBackMarkup('reg:back:sku', '◀️ 返回订阅选择'),
  });
}

async function showTgUsernamePrompt(env, cfg, chatId, state, msgId, prefix = '', userId) {
  const token = cfg.telegram.botToken;
  if (!state.globalId || !state.skuName) {
    await showTgSkuPicker(env, cfg, chatId, msgId, userId);
    return;
  }
  const next = { ...state, step: 'awaiting_username' };
  delete next.username;
  await setTgState(env, chatId, next, userId);
  const backData = cfg.telegram.requireInvite ? 'reg:back:invite' : 'reg:back:sku';
  const backText = cfg.telegram.requireInvite ? '◀️ 返回邀请码输入' : '◀️ 返回订阅选择';
  await tgSendOrEdit(token, chatId, msgId, {
    text: `${prefix}已选择：${tgSelectedSkuLabel(next)}\n\n请输入你想要的用户名（仅字母和数字，例如 johnsmith）：`,
    reply_markup: tgBackMarkup(backData, backText),
  });
}

async function showTgPasswordModePrompt(env, cfg, chatId, state, msgId, userId) {
  const token = cfg.telegram.botToken;
  if (!state.username) {
    await showTgUsernamePrompt(env, cfg, chatId, state, msgId, '', userId);
    return;
  }
  const next = { ...state, step: 'awaiting_pwmode' };
  await setTgState(env, chatId, next, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: `用户名：${next.username}\n请选择密码方式：`,
    reply_markup: { inline_keyboard: [
      [
        { text: '🎲 自动生成', callback_data: 'pw:auto' },
        { text: '✏️ 自己设置', callback_data: 'pw:self' },
      ],
      [{ text: '◀️ 返回用户名输入', callback_data: 'reg:back:username' }],
    ] },
  });
}

async function showTgRegisterPasswordPrompt(env, cfg, chatId, state, msgId, userId) {
  const token = cfg.telegram.botToken;
  const next = { ...state, step: 'awaiting_password' };
  await setTgState(env, chatId, next, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: '请输入你想设置的密码（大小写字母/数字/符号任选 3 类，长度 ≥ 8）：',
    reply_markup: tgBackMarkup('reg:back:pwmode', '◀️ 返回密码方式'),
  });
}

async function showTgClaimEmailPrompt(env, cfg, chatId, msgId, userId) {
  const token = cfg.telegram.botToken;
  await setTgState(env, chatId, { step: 'claim_email' }, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: '请输入你要认领的账号邮箱（完整，例如 name@your.onmicrosoft.com）：',
    reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
  });
}

async function showTgGenInviteScopePicker(env, cfg, chatId, userId, msgId) {
  const token = cfg.telegram.botToken;
  const isAdmin = (cfg.telegram.adminTgIds || []).includes(String(userId));
  if (!isAdmin) {
    await clearTgState(env, chatId);
    await tgSendOrEdit(token, chatId, msgId, { text: '⛔ 此命令仅限管理员使用。' });
    return;
  }
  const options = await buildTgSkuOptions(cfg);
  if (!options.length) {
    await clearTgState(env, chatId);
    await tgSendOrEdit(token, chatId, msgId, { text: '暂无可用的订阅，请先在后台配置全局和 SKU。' });
    return;
  }
  await setTgState(env, chatId, { step: 'geninvite_scope', options }, userId);
  const buttons = options.map((opt, idx) => [{ text: opt.label, callback_data: `geninvite_scope:${idx}` }]);
  buttons.push([{ text: '◀️ 返回主菜单', callback_data: 'nav:home' }]);
  await tgSendOrEdit(token, chatId, msgId, {
    text: '🎫 生成邀请码\n\n请选择邀请码允许注册的订阅：',
    reply_markup: { inline_keyboard: buttons }
  });
}

async function showTgGenInviteQtyPrompt(env, cfg, chatId, state, msgId, userId) {
  const token = cfg.telegram.botToken;
  if (!Array.isArray(state.scopes) || !state.scopes.length) {
    await showTgGenInviteScopePicker(env, cfg, chatId, userId, msgId);
    return;
  }
  const next = { ...state, step: 'geninvite_qty' };
  delete next.quantity;
  await setTgState(env, chatId, next, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: `✅ 已选择：${tgSelectedSkuLabel(next)}\n\n请输入要生成的邀请码数量（1-100）：`,
    reply_markup: tgBackMarkup('gen:back:scope', '◀️ 返回订阅选择'),
  });
}

async function showTgGenInviteLimitPrompt(env, cfg, chatId, state, msgId, userId) {
  const token = cfg.telegram.botToken;
  const next = { ...state, step: 'geninvite_limit' };
  await setTgState(env, chatId, next, userId);
  await tgSendOrEdit(token, chatId, msgId, {
    text: '✅ 数量已设置\n\n请输入每个邀请码的使用次数（1-999）：',
    reply_markup: tgBackMarkup('gen:back:qty', '◀️ 返回数量输入'),
  });
}

// Entry: /start or /register — present the subscription picker.
async function startTgRegister(env, cfg, chatId, userId) {
  await showTgSkuPicker(env, cfg, chatId, null, userId);
}

// Actually create the account and reply with credentials. password=null means auto-generate.
async function finishTgRegister(env, cfg, chatId, userId, state, password) {
  const token = cfg.telegram.botToken;
  const global = (cfg.globals || []).find(g => g.id === state.globalId);
  if (!global) { await clearTgState(env, chatId); await tgApi(token, 'sendMessage', { chat_id: chatId, text: '会话已过期，请发送 /register 重新开始。' }); return; }
  const skuId = (global.skuMap || {})[state.skuName];
  if (!skuId) { await clearTgState(env, chatId); await tgApi(token, 'sendMessage', { chat_id: chatId, text: '订阅无效，请发送 /register 重新开始。' }); return; }

  const lockOwner = userId != null ? `user:${userId}` : `chat:${chatId}`;
  const opLock = await acquireTgOpLock(env, `register:${lockOwner}`, 180);
  if (!opLock) {
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '当前注册正在处理中，请稍候。' });
    return;
  }
  try {
  // Per Telegram-user registration limit (bot requests all originate from Telegram's IPs,
  // so we count by userId rather than IP). This is a CUMULATIVE lifetime counter: it is
  // never decremented, so deleting an account does NOT free up a registration slot.
  const limit = cfg.telegram.perUserLimit || 1;
  const trackKey = KV.TG_TRACK_PREFIX + userId;
  const usedCount = parseInt(await env.CONFIG_KV.get(trackKey)) || 0;
  if (userId && usedCount >= limit) {
    await clearTgState(env, chatId);
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: `你已达到最大注册次数限制（${limit} 个），无法继续注册。` });
    return;
  }

  // Consume the invite BEFORE creating the account, so the used-counter reflects the
  // reservation immediately (narrows the multi-turn overuse window). Re-validate here
  // because the code was checked several turns ago and may now be exhausted.
  if (state.inviteCode) {
    const recheck = await validateBotInvite(env, state.inviteCode, state.globalId, state.skuName);
    if (!recheck.ok) {
      await clearTgState(env, chatId);
      await tgApi(token, 'sendMessage', { chat_id: chatId, text: `❌ 注册失败：${tgHtmlEsc(recheck.message)}\n发送 /register 重新开始。` });
      return;
    }
    await consumeBotInvite(env, state.inviteCode);
  }

  const finalPassword = password || generatePassword();
  let result;
  try {
    result = await createM365User(env, cfg, { global, username: state.username, password: finalPassword, skuId });
  } catch (e) {
    result = { success: false, message: e?.message || '创建账号失败', status: 500 };
  }
  if (!result.success) {
    // Refund the invite use we reserved above only when no orphaned account remains.
    if (state.inviteCode && !result.accountMayExist) await refundBotInvite(env, state.inviteCode);
    await clearTgState(env, chatId);
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: `❌ 注册失败：${tgHtmlEsc(result.message)}\n发送 /register 重新开始。` });
    return;
  }

  if (userId) await env.CONFIG_KV.put(trackKey, (usedCount + 1).toString());
  if (state.inviteCode) {
    await recordInviteUsage(env, state.inviteCode, {
      channel: 'telegram', globalId: global.id, globalLabel: global.label, skuName: state.skuName, email: result.email,
    });
  }
  // Bind ownership so the user can later manage this account via /myaccounts.
  await addTgOwned(env, userId, result.email, global.id);
  await clearTgState(env, chatId);

  const text = `✅ 注册成功！\n\n📧 账号：<code>${tgHtmlEsc(result.email)}</code>\n🔑 密码：<code>${tgHtmlEsc(finalPassword)}</code>\n\n请妥善保存，建议登录后尽快修改密码。\n\n发送 /myaccounts 可管理你名下的账号。`;
  await tgApi(token, 'sendMessage', { chat_id: chatId, text, parse_mode: 'HTML' });
  } finally {
    await releaseTgOpLock(env, opLock);
  }
}

// Handle an inline-button press.
async function handleTgCallback(env, cfg, { chatId, userId, data, msgId }) {
  const token = cfg.telegram.botToken;
  // Force-join: "I've joined" re-check button (handled before state check since gate clears state).
  if (data === 'join:check') {
    const blocked = await tgForceJoinCheck(env, cfg, chatId, userId, msgId);
    if (blocked) return;
    await showTgMainMenu(env, cfg, chatId, userId, msgId);
    return;
  }
  // Force-join gate for all other callbacks (admins bypass).
  if (await tgForceJoinCheck(env, cfg, chatId, userId, msgId)) return;
  const state = await getTgState(env, chatId);
  if (!tgStateBelongsTo(state, userId)) {
    await rejectTgStateOwnerMismatch(env, cfg, chatId);
    return;
  }

  if (data === 'nav:home') {
    await showTgMainMenu(env, cfg, chatId, userId, msgId);
    return;
  }

  if (data === 'reg:back:sku') {
    await showTgSkuPicker(env, cfg, chatId, msgId, userId);
    return;
  }
  if (data === 'reg:back:invite') {
    await showTgInvitePrompt(env, cfg, chatId, state, msgId, userId);
    return;
  }
  if (data === 'reg:back:username') {
    await showTgUsernamePrompt(env, cfg, chatId, state, msgId, '', userId);
    return;
  }
  if (data === 'reg:back:pwmode') {
    await showTgPasswordModePrompt(env, cfg, chatId, state, msgId, userId);
    return;
  }

  if (data === 'claim:back:email') {
    if (userId) await env.CONFIG_KV.delete(KV.TG_VERIFY_PREFIX + userId);
    await showTgClaimEmailPrompt(env, cfg, chatId, msgId, userId);
    return;
  }

  if (data === 'gen:back:scope') {
    await showTgGenInviteScopePicker(env, cfg, chatId, userId, msgId);
    return;
  }
  if (data === 'gen:back:qty') {
    await showTgGenInviteQtyPrompt(env, cfg, chatId, state, msgId, userId);
    return;
  }

  // ---- Back to account list ----
  if (data === 'back_to_list') {
    const owned = await getTgOwned(env, userId);
    if (!owned.length) {
      await tgApi(token, 'editMessageText', {
        chat_id: chatId, message_id: msgId,
        text: '你名下已没有账号。\n发送 /register 注册新账号。',
        reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
      });
      return;
    }
    const kb = owned.map((a, i) => [{ text: a.email, callback_data: `acct:${i}` }]);
    kb.push([{ text: '◀️ 返回主菜单', callback_data: 'nav:home' }]);
    await tgApi(token, 'editMessageText', {
      chat_id: chatId, message_id: msgId,
      text: '你名下的账号（点击进行管理）：',
      reply_markup: { inline_keyboard: kb },
    });
    return;
  }

  if (data.startsWith('geninvite_scope:')) {
    const idx = parseInt(data.slice(16));
    const opt = (state.options || [])[idx];
    if (!opt) { await tgApi(token, 'sendMessage', { chat_id: chatId, text: '选项已过期，请重新发送 /geninvite。' }); return; }
    state.scopes = [{ globalId: opt.globalId, skuName: opt.skuName }];
    state.globalId = opt.globalId;
    state.skuName = opt.skuName;
    await showTgGenInviteQtyPrompt(env, cfg, chatId, state, msgId, userId);
    return;
  }

  if (data.startsWith('sku:')) {
    const idx = parseInt(data.slice(4));
    const opt = (state.options || [])[idx];
    if (!opt) { await tgApi(token, 'sendMessage', { chat_id: chatId, text: '选项已过期，请发送 /register 重新开始。' }); return; }
    state.globalId = opt.globalId;
    state.skuName = opt.skuName;
    // If the Bot invite gate is enabled, ask for the invite code before the username.
    if (cfg.telegram.requireInvite) {
      await showTgInvitePrompt(env, cfg, chatId, state, msgId, userId);
      return;
    }
    await showTgUsernamePrompt(env, cfg, chatId, state, msgId, '', userId);
    return;
  }

  if (data === 'pw:auto' || data === 'pw:self') {
    if (state.step !== 'awaiting_pwmode') return;
    if (data === 'pw:auto') {
      await tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, text: '正在创建账号，请稍候…' });
      await finishTgRegister(env, cfg, chatId, userId, state, null);
    } else {
      await showTgRegisterPasswordPrompt(env, cfg, chatId, state, msgId, userId);
    }
    return;
  }

  // ---- Account management callbacks (data = "acct:<idx>", "pwm:<idx>:<auto|self>", "del:<idx>", "delok:<idx>") ----
  // <idx> indexes into the user's owned-accounts list, re-read fresh on each action to prevent stale/forged targets.
  if (data.startsWith('acct:') || data.startsWith('pwm:') || data.startsWith('del:') || data.startsWith('delok:')) {
    const owned = await getTgOwned(env, userId);
    const parts = data.split(':');
    const action = parts[0];
    const idx = parseInt(parts[1]);
    const acct = owned[idx];
    if (!acct) {
      await tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, text: '账号列表已变化，请重新发送 /myaccounts。' });
      return;
    }

    if (action === 'acct') {
      // Show manage menu for this account.
      const kb = [
        [{ text: '🔑 改密', callback_data: `pwm:${idx}` }],
        [{ text: '🗑 删除', callback_data: `del:${idx}` }],
        [{ text: '◀️ 返回账号列表', callback_data: 'back_to_list' }],
      ];
      await tgApi(token, 'editMessageText', {
        chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
        text: `账号：<code>${tgHtmlEsc(acct.email)}</code>\n请选择操作：`,
        reply_markup: { inline_keyboard: kb },
      });
      return;
    }

    if (action === 'pwm') {
      // Choose password mode for reset (respects allowSelfPassword).
      if (parts[2] === 'auto') {
        await tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, text: '正在重置密码，请稍候…' });
        await doTgResetPassword(env, cfg, chatId, userId, acct.email, acct.globalId, null);
        return;
      }
      if (parts[2] === 'self') {
        await setTgState(env, chatId, { step: 'pwmgmt_password', email: acct.email, globalId: acct.globalId, acctIdx: idx }, userId);
        await tgApi(token, 'editMessageText', {
          chat_id: chatId, message_id: msgId,
          text: '请输入新密码（大小写字母/数字/符号任选 3 类，长度 ≥ 8）：',
          reply_markup: tgBackMarkup(`pwm:${idx}`, '◀️ 返回改密方式'),
        });
        return;
      }
      // No explicit mode yet: if self-set is allowed, offer both; otherwise auto-generate directly.
      if (cfg.telegram.allowSelfPassword) {
        await tgApi(token, 'editMessageText', {
          chat_id: chatId, message_id: msgId,
          text: `为 ${tgHtmlEsc(acct.email)} 重置密码，请选择方式：`, parse_mode: 'HTML',
          reply_markup: { inline_keyboard: [
            [
              { text: '🎲 自动生成', callback_data: `pwm:${idx}:auto` },
              { text: '✏️ 自己设置', callback_data: `pwm:${idx}:self` },
            ],
            [{ text: '◀️ 返回', callback_data: `acct:${idx}` }],
          ] },
        });
      } else {
        await tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, text: '正在重置密码，请稍候…' });
        await doTgResetPassword(env, cfg, chatId, userId, acct.email, acct.globalId, null);
      }
      return;
    }

    if (action === 'del') {
      // Ask for confirmation (irreversible).
      await tgApi(token, 'editMessageText', {
        chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
        text: `⚠️ 确认删除账号 <code>${tgHtmlEsc(acct.email)}</code>？\n此操作不可恢复，账号及其订阅将被移除。`,
        reply_markup: { inline_keyboard: [
          [{ text: '⚠️ 确认删除', callback_data: `delok:${idx}` }],
          [{ text: '◀️ 取消并返回', callback_data: `acct:${idx}` }],
        ] },
      });
      return;
    }

    if (action === 'delok') {
      await tgApi(token, 'editMessageText', { chat_id: chatId, message_id: msgId, text: '正在删除，请稍候…' });
      const global = (cfg.globals || []).find(g => g.id === acct.globalId);
      if (!global) { await tgApi(token, 'sendMessage', { chat_id: chatId, text: '全局配置已变化，无法删除。' }); return; }
      const opLock = await acquireTgOpLock(env, `delete:${userId}:${(acct.email || '').toLowerCase()}`, 120);
      if (!opLock) {
        await tgApi(token, 'sendMessage', { chat_id: chatId, text: '当前删除正在处理中，请稍候。' });
        return;
      }
      try {
      const res = await graphDeleteUser(env, cfg, global, acct.email);
      if (!res.success) {
        await tgApi(token, 'sendMessage', {
          chat_id: chatId,
          text: `❌ 删除失败：${tgHtmlEsc(res.message)}`,
          reply_markup: tgBackMarkup(`acct:${idx}`, '◀️ 返回账号操作'),
        });
        return;
      }
      await removeTgOwned(env, userId, acct.email, acct.globalId);
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: `✅ 已删除 ${tgHtmlEsc(acct.email)}。`,
        parse_mode: 'HTML',
          reply_markup: tgBackMarkup('back_to_list', '◀️ 返回账号列表'),
        });
      } finally {
        await releaseTgOpLock(env, opLock);
      }
      return;
    }
  }
}

// List a TG user's owned accounts as inline buttons.
async function showTgAccounts(env, cfg, chatId, userId) {
  const token = cfg.telegram.botToken;
  const owned = await getTgOwned(env, userId);
  if (!owned.length) {
    const hint = cfg.telegram.allowClaim
      ? '你名下还没有账号。\n发送 /register 注册，或 /claim 认领已有账号。'
      : '你名下还没有账号。\n发送 /register 注册。';
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: hint,
      reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
    });
    return;
  }
  const kb = owned.map((a, i) => [{ text: a.email, callback_data: `acct:${i}` }]);
  kb.push([{ text: '◀️ 返回主菜单', callback_data: 'nav:home' }]);
  await tgApi(token, 'sendMessage', {
    chat_id: chatId,
    text: '你名下的账号（点击进行管理）：',
    reply_markup: { inline_keyboard: kb },
  });
}

// Reset password for an owned account. password=null means auto-generate.
// Re-verifies ownership before acting (defends against stale sessions).
async function doTgResetPassword(env, cfg, chatId, userId, email, globalId, password) {
  const token = cfg.telegram.botToken;
  const owned = await getTgOwned(env, userId);
  const acctIdx = owned.findIndex(x => (x.email || '').toLowerCase() === (email || '').toLowerCase() && x.globalId === globalId);
  const stillOwned = owned.some(x => (x.email || '').toLowerCase() === (email || '').toLowerCase() && x.globalId === globalId);
  if (!stillOwned) {
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: '该账号不在你的名下，操作已取消。',
      reply_markup: tgBackMarkup('back_to_list', '◀️ 返回账号列表'),
    });
    return;
  }
  const global = (cfg.globals || []).find(g => g.id === globalId);
  if (!global) {
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: '全局配置已变化，无法改密。',
      reply_markup: tgBackMarkup(acctIdx >= 0 ? `acct:${acctIdx}` : 'back_to_list', acctIdx >= 0 ? '◀️ 返回账号操作' : '◀️ 返回账号列表'),
    });
    return;
  }

  const opLock = await acquireTgOpLock(env, `reset:${userId}:${(email || '').toLowerCase()}`, 120);
  if (!opLock) {
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '当前改密正在处理中，请稍候。' });
    return;
  }
  try {
  const finalPassword = password || generatePassword();
  const res = await graphResetPassword(global, email, finalPassword);
  if (!res.success) {
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: `❌ 改密失败：${tgHtmlEsc(res.message)}`,
      reply_markup: tgBackMarkup(acctIdx >= 0 ? `acct:${acctIdx}` : 'back_to_list', acctIdx >= 0 ? '◀️ 返回账号操作' : '◀️ 返回账号列表'),
    });
    return;
  }
  const text = `✅ 密码已重置\n\n📧 账号：<code>${tgHtmlEsc(email)}</code>\n🔑 新密码：<code>${tgHtmlEsc(finalPassword)}</code>\n\n请妥善保存。`;
  await tgApi(token, 'sendMessage', {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    reply_markup: tgBackMarkup(acctIdx >= 0 ? `acct:${acctIdx}` : 'back_to_list', acctIdx >= 0 ? '◀️ 返回账号操作' : '◀️ 返回账号列表'),
  });
  } finally {
    await releaseTgOpLock(env, opLock);
  }
}

// Handle a text message.
async function handleTgMessage(env, cfg, { chatId, userId, text, msgId }) {
  const token = cfg.telegram.botToken;

  // Force-join gate (admins bypass). Blocked users see the join prompt instead.
  if (await tgForceJoinCheck(env, cfg, chatId, userId, null)) return;

  if (text === '/cancel') {
    await clearTgState(env, chatId);
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '已取消当前操作。发送 /register 重新开始。' });
    return;
  }
  if (text === '/start' || text === '/help') {
    await showTgMainMenu(env, cfg, chatId, userId, null);
    return;
  }
  if (text === '/register') {
    return startTgRegister(env, cfg, chatId, userId);
  }
  if (text === '/myaccounts') {
    await clearTgState(env, chatId);
    return showTgAccounts(env, cfg, chatId, userId);
  }
  if (text === '/claim') {
    if (!cfg.telegram.allowClaim) {
      await tgApi(token, 'sendMessage', { chat_id: chatId, text: '账号认领功能未开启。' });
      return;
    }
    await showTgClaimEmailPrompt(env, cfg, chatId, null, userId);
    return;
  }
  if (text === '/geninvite') {
    await clearTgState(env, chatId);
    await showTgGenInviteScopePicker(env, cfg, chatId, userId, null);
    return;
  }
  if (text === '/cancel') {
    await clearTgState(env, chatId);
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '✅ 已取消当前操作。\n\n发送 /help 查看可用命令。' });
    return;
  }

  // 未知命令处理
  if (text.startsWith('/')) {
    const isAdmin = (cfg.telegram.adminTgIds || []).includes(String(userId));
    const lines = [
      '❓ 未知命令，可用命令：',
      '',
      '/start 或 /help — 查看帮助',
      '/register — 注册新账号',
      '/myaccounts — 管理我的账号',
    ];
    if (cfg.telegram.allowClaim) lines.push('/claim — 认领旧账号');
    if (isAdmin) lines.push('/geninvite — 生成邀请码（管理员）');
    lines.push('/cancel — 取消当前操作');
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: lines.join('\n') });
    return;
  }

  const state = await getTgState(env, chatId);
  if (!tgStateBelongsTo(state, userId)) {
    await rejectTgStateOwnerMismatch(env, cfg, chatId);
    return;
  }

  // ---- Claim flow: awaiting email ----
  if (state.step === 'claim_email') {
    const email = text.toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '邮箱格式不正确，请重新输入。',
        reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
      });
      return;
    }
    if (isProtectedUpn(email, env, cfg)) {
      await clearTgState(env, chatId);
      await tgApi(token, 'sendMessage', { chat_id: chatId, text: '该账号受保护，无法认领。' });
      return;
    }
    const domain = email.split('@')[1];
    const global = (cfg.globals || []).find(g => (g.defaultDomain || '').toLowerCase() === domain);
    if (!global) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '未找到该邮箱对应的全局/域名，请确认后重试。',
        reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
      });
      return;
    }
    const user = await graphFindUser(global, email);
    if (!user?.id) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '账号不存在，请确认邮箱后重试。',
        reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
      });
      return;
    }
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const sent = await graphSendClaimCode(cfg, global, email, code);
    if (!sent.success) {
      await clearTgState(env, chatId);
      await tgApi(token, 'sendMessage', { chat_id: chatId, text: `验证码发送失败：${tgHtmlEsc(sent.message)}` });
      return;
    }
    await env.CONFIG_KV.put(KV.TG_VERIFY_PREFIX + userId, JSON.stringify({ email, globalId: global.id, code, attempts: 0 }), { expirationTtl: 600 });
    await setTgState(env, chatId, { step: 'claim_code', email, globalId: global.id }, userId);
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: '✅ 验证码已发送到该邮箱（10 分钟内有效）\n\n请输入收到的 6 位验证码：',
      reply_markup: tgBackMarkup('claim:back:email', '◀️ 返回邮箱输入'),
    });
    return;
  }

  // ---- Claim flow: awaiting code ----
  if (state.step === 'claim_code') {
    const raw = await env.CONFIG_KV.get(KV.TG_VERIFY_PREFIX + userId, 'json');
    if (!raw) {
      await clearTgState(env, chatId);
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '验证码已过期，请发送 /claim 重新开始。',
        reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
      });
      return;
    }
    if (text.trim() !== raw.code) {
      // Limit brute-force attempts: invalidate the code after too many wrong tries.
      const attempts = (parseInt(raw.attempts) || 0) + 1;
      const MAX_ATTEMPTS = 5;
      if (attempts >= MAX_ATTEMPTS) {
        await env.CONFIG_KV.delete(KV.TG_VERIFY_PREFIX + userId);
        await clearTgState(env, chatId);
        await tgApi(token, 'sendMessage', {
          chat_id: chatId,
          text: '验证码错误次数过多，已作废。请发送 /claim 重新开始。',
          reply_markup: tgBackMarkup('nav:home', '◀️ 返回主菜单'),
        });
        return;
      }
      // Persist the incremented counter, preserving the original TTL window is best-effort
      // (KV lacks TTL-read; re-put with a fresh 10-min window is acceptable here).
      await env.CONFIG_KV.put(KV.TG_VERIFY_PREFIX + userId, JSON.stringify({ ...raw, attempts }), { expirationTtl: 600 });
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: `验证码错误，请重新输入（还剩 ${MAX_ATTEMPTS - attempts} 次）。`,
        reply_markup: tgBackMarkup('claim:back:email', '◀️ 返回邮箱输入'),
      });
      return;
    }
    await addTgOwned(env, userId, raw.email, raw.globalId);
    await env.CONFIG_KV.delete(KV.TG_VERIFY_PREFIX + userId);
    await clearTgState(env, chatId);
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: `✅ 认领成功！\n<code>${tgHtmlEsc(raw.email)}</code> 已加入你的账号列表。\n发送 /myaccounts 管理。`, parse_mode: 'HTML' });
    return;
  }

  // ---- Register flow: awaiting invite code ----
  if (state.step === 'awaiting_invite') {
    const code = text.trim();
    const check = await validateBotInvite(env, code, state.globalId, state.skuName);
    if (!check.ok) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: `${tgHtmlEsc(check.message)}，请重新输入邀请码。`,
        reply_markup: tgBackMarkup('reg:back:sku', '◀️ 返回订阅选择'),
      });
      return;
    }
    state.inviteCode = code;
    await showTgUsernamePrompt(env, cfg, chatId, state, null, '邀请码有效 ✅\n', userId);
    return;
  }

  // ---- Set-password flow: awaiting new password for an owned account ----
  if (state.step === 'pwmgmt_password') {
    const password = text;
    if (!checkPasswordComplexity(password)) {
      const owned = await getTgOwned(env, userId);
      const idx = Number.isInteger(state.acctIdx)
        ? state.acctIdx
        : owned.findIndex(x => (x.email || '').toLowerCase() === (state.email || '').toLowerCase() && x.globalId === state.globalId);
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '密码不符合复杂度要求（大小写字母/数字/符号任选 3 类，长度 ≥ 8），请重新输入。',
        reply_markup: idx >= 0 ? tgBackMarkup(`pwm:${idx}`, '◀️ 返回改密方式') : tgBackMarkup('back_to_list', '◀️ 返回账号列表'),
      });
      return;
    }
    if (msgId) await tgApi(token, 'deleteMessage', { chat_id: chatId, message_id: msgId });
    await doTgResetPassword(env, cfg, chatId, userId, state.email, state.globalId, password);
    await clearTgState(env, chatId);
    return;
  }

  if (state.step === 'awaiting_username') {
    const username = text;
    if (!/^[a-zA-Z0-9]+$/.test(username)) {
      const backData = cfg.telegram.requireInvite ? 'reg:back:invite' : 'reg:back:sku';
      const backText = cfg.telegram.requireInvite ? '◀️ 返回邀请码输入' : '◀️ 返回订阅选择';
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '用户名格式错误：只能包含字母和数字，请重新输入。',
        reply_markup: tgBackMarkup(backData, backText),
      });
      return;
    }
    const global = (cfg.globals || []).find(g => g.id === state.globalId);
    if (!global) { await clearTgState(env, chatId); await tgApi(token, 'sendMessage', { chat_id: chatId, text: '会话已过期，请发送 /register 重新开始。' }); return; }
    if (isProtectedUpn(`${username}@${global.defaultDomain}`, env, cfg)) {
      const backData = cfg.telegram.requireInvite ? 'reg:back:invite' : 'reg:back:sku';
      const backText = cfg.telegram.requireInvite ? '◀️ 返回邀请码输入' : '◀️ 返回订阅选择';
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '该用户名被禁止注册，请换一个。',
        reply_markup: tgBackMarkup(backData, backText),
      });
      return;
    }
    state.username = username;
    if (cfg.telegram.allowSelfPassword) {
      await showTgPasswordModePrompt(env, cfg, chatId, state, null, userId);
    } else {
      state.step = 'idle';
      await setTgState(env, chatId, state, userId);
      await tgApi(token, 'sendMessage', { chat_id: chatId, text: '正在创建账号，请稍候…' });
      await finishTgRegister(env, cfg, chatId, userId, state, null);
    }
    return;
  }

  if (state.step === 'awaiting_password') {
    const password = text;
    if (password.toLowerCase().includes((state.username || '').toLowerCase())) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '密码不能包含用户名，请重新输入。',
        reply_markup: tgBackMarkup('reg:back:pwmode', '◀️ 返回密码方式'),
      });
      return;
    }
    if (!checkPasswordComplexity(password)) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '密码不符合复杂度要求（大小写字母/数字/符号任选 3 类，长度 ≥ 8），请重新输入。',
        reply_markup: tgBackMarkup('reg:back:pwmode', '◀️ 返回密码方式'),
      });
      return;
    }
    // Best-effort: delete the message containing the plaintext password.
    if (msgId) await tgApi(token, 'deleteMessage', { chat_id: chatId, message_id: msgId });
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '正在创建账号，请稍候…' });
    await finishTgRegister(env, cfg, chatId, userId, state, password);
    return;
  }

  // ---- Generate invite flow: awaiting quantity ----
  if (state.step === 'geninvite_qty') {
    const qty = parseInt(text);
    if (isNaN(qty) || qty < 1 || qty > 100) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '数量必须是 1-100 之间的整数，请重新输入。',
        reply_markup: tgBackMarkup('gen:back:scope', '◀️ 返回订阅选择'),
      });
      return;
    }
    state.quantity = qty;
    await showTgGenInviteLimitPrompt(env, cfg, chatId, state, null, userId);
    return;
  }

  // ---- Generate invite flow: awaiting limit ----
  if (state.step === 'geninvite_limit') {
    const limit = parseInt(text);
    if (isNaN(limit) || limit < 1 || limit > 999) {
      await tgApi(token, 'sendMessage', {
        chat_id: chatId,
        text: '使用次数必须是 1-999 之间的整数，请重新输入。',
        reply_markup: tgBackMarkup('gen:back:qty', '◀️ 返回数量输入'),
      });
      return;
    }
    await tgApi(token, 'sendMessage', { chat_id: chatId, text: '⏳ 正在生成邀请码，请稍候…' });

    // 生成邀请码
    const length = 12;
    const sets = ['upper', 'lower', 'digit'];
    const prefix = (cfg.inviteCodePrefix || '').trim();
    const dict = {
      upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
      lower: 'abcdefghjkmnpqrstuvwxyz',
      digit: '23456789',
    };
    let pool = '';
    sets.forEach(s => { if (dict[s]) pool += dict[s]; });

    await ensureInvites(env);
    const invites = await getInvites(env);
    const existingCodes = new Set(invites.map(x => x.code));
    const newCodes = [];

    for (let i = 0; i < state.quantity; i++) {
      let code = '';
      let attempts = 0;
      do {
        code = '';
        const randomBytes = new Uint8Array(length);
        crypto.getRandomValues(randomBytes);
        for (let j = 0; j < length; j++) {
          code += pool[randomBytes[j] % pool.length];
        }
        code = prefix + code;
        attempts++;
        if (attempts > 50) {
          await tgApi(token, 'sendMessage', { chat_id: chatId, text: '❌ 生成失败：重试次数过多，请稍后再试。' });
          await clearTgState(env, chatId);
          return;
        }
      } while (existingCodes.has(code));

      existingCodes.add(code);
      invites.push({ code, limit, used: 0, createdAt: Date.now(), usedAt: null, allowed: state.scopes });
      newCodes.push(code);
    }

    await saveInvites(env, invites);
    await clearTgState(env, chatId);

    // 发送结果
    const codeList = newCodes.join('\n');
    await tgApi(token, 'sendMessage', {
      chat_id: chatId,
      text: `✅ 成功生成 ${newCodes.length} 个邀请码\n使用次数：${limit}\n\n${codeList}`,
      parse_mode: 'HTML'
    });
    return;
  }

  // 默认回复：提示用户如何开始
  const isAdmin = (cfg.telegram.adminTgIds || []).includes(String(userId));
  const lines = [
    '👋 你好！',
    '',
    '我可以帮你管理 Microsoft 365 账号。',
    '',
    '📝 快速开始：',
    '/register — 注册新账号',
    '/myaccounts — 管理我的账号',
  ];
  if (cfg.telegram.allowClaim) lines.push('/claim — 认领旧账号');
  if (isAdmin) lines.push('/geninvite — 生成邀请码');
  lines.push('');
  lines.push('💡 发送 /help 查看完整命令列表');
  await tgApi(token, 'sendMessage', { chat_id: chatId, text: lines.join('\n') });
}

// Dispatch a Telegram update to the right handler.
async function handleTelegramUpdate(env, cfg, update) {
  if (!cfg.telegram?.botToken) return;
  if (update.callback_query) {
    const cq = update.callback_query;
    const chat = cq.message?.chat;
    const chatId = chat?.id;
    if (chat?.type !== 'private') {
      await tgApi(cfg.telegram.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '请私聊使用这个 Bot。' });
      return;
    }
    await tgApi(cfg.telegram.botToken, 'answerCallbackQuery', { callback_query_id: cq.id });
    if (chatId) await handleTgCallback(env, cfg, { chatId, userId: cq.from?.id, data: cq.data || '', msgId: cq.message?.message_id });
    return;
  }
  if (update.message) {
    const msg = update.message;
    const chat = msg.chat;
    const chatId = chat?.id;
    if (chat?.type !== 'private') return;
    if (chatId && typeof msg.text === 'string') {
      await handleTgMessage(env, cfg, { chatId, userId: msg.from?.id, text: msg.text.trim(), msgId: msg.message_id });
    }
    return;
  }
}

/* -------------------- Request Handler -------------------- */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    let cfg = await getConfig(env);
    const adminPath = cfg.adminPath || '/admin';
    const installed = !!(await env.CONFIG_KV.get(KV.INSTALL_LOCK));
    const isSetupPath = url.pathname === `${adminPath}/setup`;
    const isLoginPath = url.pathname === `${adminPath}/login`;

    // redirect to setup if not installed
    if (!installed && !isSetupPath) return redirect(`${adminPath}/setup`);

    /* ---------- Telegram Bot Webhook ---------- */
    if (url.pathname === '/tg/webhook' && request.method === 'POST') {
      // Verify request origin using Telegram's secret token header.
      // Fail closed and stay silent (200) so probers learn nothing.
      const tg = cfg.telegram || {};
      if (!tg.enabled || !tg.botToken || !tg.webhookSecret) {
        return new Response('ok', { status: 200 });
      }
      const secret = request.headers.get('X-Telegram-Bot-Api-Secret-Token');
      if (secret !== tg.webhookSecret) {
        return new Response('ok', { status: 200 });
      }
      const update = await request.json().catch(() => null);
      if (update) {
        const updateId = update.update_id;
        if (updateId != null) {
          const updateKey = KV.TG_UPDATE_PREFIX + updateId;
          const seen = await env.CONFIG_KV.get(updateKey);
          if (seen) return new Response('ok', { status: 200 });
          await env.CONFIG_KV.put(updateKey, Date.now().toString(), { expirationTtl: 86400 });
        }
        const task = handleTelegramUpdate(env, cfg, update).catch((err) => console.error('Telegram update failed', err));
        if (ctx?.waitUntil) ctx.waitUntil(task);
        else await task;
      }
      return new Response('ok', { status: 200 });
    }

    /* ---------- Setup ---------- */
    if (isSetupPath) {
      if (request.method === 'GET') return htmlResponse(renderSetup(adminPath));
      if (request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const username = (body.username || '').toString().trim();
        const password = (body.password || '').toString();

        if (!/^[a-zA-Z0-9_\-]{3,32}$/.test(username)) {
          return jsonResponse({ success: false, message: '用户名格式不正确（3-32位，仅字母/数字/_/-）' }, 400);
        }
        if (!password || password.length < 8) {
          return jsonResponse({ success: false, message: '密码至少 8 位' }, 400);
        }

        const newPath = (body.adminPath || '/admin').toString().trim() || '/admin';
        const hash = await sha256(password);

        cfg = mergeConfig({ ...cfg, adminUsername: username, adminPasswordHash: hash, adminPath: newPath });
        await setConfig(env, cfg);
        await env.CONFIG_KV.put(KV.INSTALL_LOCK, '1');
        return jsonResponse({ success: true });
      }
    }

    /* ---------- Login ---------- */
    if (isLoginPath) {
      if (request.method === 'GET') return htmlResponse(renderLogin(adminPath));
      if (request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const username = (body.username || '').toString().trim();
        const pwdHash = await sha256((body.password || '').toString());

        const cfgUser = (cfg.adminUsername || 'admin').toString().trim();
        if (username.toLowerCase() !== cfgUser.toLowerCase() || pwdHash !== cfg.adminPasswordHash) {
          return jsonResponse({ success: false, message: '用户名或密码错误' }, 401);
        }

        const token = await createSession(env);
        return new Response(JSON.stringify({ success: true }), {
          headers: {
            'Content-Type': 'application/json',
            'Set-Cookie': `ADMIN_SESSION=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`
          }
        });
      }
    }

    /* ---------- Admin HTML Pages ---------- */
    if (url.pathname === `${adminPath}/users`) {
      if (!(await verifySession(env, request))) return redirect(`${adminPath}/login`);
      return htmlResponse(renderUsersPage(adminPath));
    }
    if (url.pathname === `${adminPath}/globals`) {
      if (!(await verifySession(env, request))) return redirect(`${adminPath}/login`);
      return htmlResponse(renderGlobalsPage(adminPath));
    }
    if (url.pathname === `${adminPath}/invites`) {
      if (!(await verifySession(env, request))) return redirect(`${adminPath}/login`);
      return htmlResponse(renderInvitesPage(adminPath, cfg.globals || []));
    }
    if (url.pathname === `${adminPath}/settings`) {
      if (!(await verifySession(env, request))) return redirect(`${adminPath}/login`);
      return htmlResponse(renderSettingsPage(adminPath, cfg));
    }

    /* ---------- Admin APIs (auth required) ---------- */
    if (url.pathname.startsWith(`${adminPath}/api/`)) {
      if (!(await verifySession(env, request))) return jsonResponse({ error: 'unauthorized' }, 401);

      // fetch SKU list by credentials (without saving global) - admin only
      if (url.pathname === `${adminPath}/api/fetch_skus` && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const tenantId = (body.tenantId || '').trim();
        const clientId = (body.clientId || '').trim();
        const clientSecret = (body.clientSecret || '').trim();
        if (!tenantId || !clientId || !clientSecret) return jsonResponse({ success: false, message: '缺少租户/客户端信息' }, 400);
        try {
          const tmp = { tenantId, clientId, clientSecret };
          const token = await getAccessTokenForGlobal(tmp, fetch);
          const resp = await fetch('https://graph.microsoft.com/v1.0/subscribedSkus', { headers: { Authorization: `Bearer ${token}` } });
          if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            return jsonResponse({ success: false, message: err?.error?.message || '获取失败' }, 400);
          }
          const data = await resp.json();
          const map = {};
          (data.value || []).forEach(s => { map[s.skuPartNumber] = s.skuId; });
          return jsonResponse({ success: true, map });
        } catch (e) {
          return jsonResponse({ success: false, message: e.message || '获取失败' }, 400);
        }
      }

      // globals CRUD
      if (url.pathname === `${adminPath}/api/globals` && request.method === 'GET') {
        const list = (cfg.globals || []).map(g => ({ ...g, clientSecret: undefined }));
        return jsonResponse(list);
      }
      if (url.pathname === `${adminPath}/api/globals` && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const id = crypto.randomUUID();
        const item = {
          id,
          label: body.label || '未命名',
          defaultDomain: body.defaultDomain || '',
          tenantId: body.tenantId || '',
          clientId: body.clientId || '',
          clientSecret: body.clientSecret || '',
          senderEmail: body.senderEmail || '',
          skuMap: sanitizeSkuMap(body.skuMap)
        };
        cfg.globals = cfg.globals || [];
        cfg.globals.push(item);
        await setConfig(env, cfg);
        return jsonResponse({ success: true, id });
      }
      if (url.pathname.match(`${adminPath}/api/globals/[^/]+$`) && request.method === 'GET') {
        const gid = url.pathname.split('/').pop();
        const g = (cfg.globals || []).find(x => x.id === gid);
        if (!g) return jsonResponse({ error: 'not found' }, 404);
        return jsonResponse(g);
      }
      if (url.pathname.match(`${adminPath}/api/globals/[^/]+$`) && request.method === 'PATCH') {
        const gid = url.pathname.split('/').pop();
        const body = await request.json().catch(() => ({}));
        const idx = (cfg.globals || []).findIndex(x => x.id === gid);
        if (idx === -1) return jsonResponse({ error: 'not found' }, 404);
        cfg.globals[idx] = {
          ...cfg.globals[idx],
          label: body.label || cfg.globals[idx].label,
          defaultDomain: body.defaultDomain || cfg.globals[idx].defaultDomain,
          tenantId: body.tenantId || cfg.globals[idx].tenantId,
          clientId: body.clientId || cfg.globals[idx].clientId,
          clientSecret: body.clientSecret || cfg.globals[idx].clientSecret,
          senderEmail: body.senderEmail !== undefined ? body.senderEmail : cfg.globals[idx].senderEmail,
          skuMap: body.skuMap ? sanitizeSkuMap(body.skuMap) : cfg.globals[idx].skuMap
        };
        await setConfig(env, cfg);
        return jsonResponse({ success: true });
      }
      if (url.pathname.match(`${adminPath}/api/globals/[^/]+$`) && request.method === 'DELETE') {
        const gid = url.pathname.split('/').pop();
        cfg.globals = (cfg.globals || []).filter(x => x.id !== gid);
        await setConfig(env, cfg);
        return jsonResponse({ success: true });
      }
      if (url.pathname.match(`${adminPath}/api/globals/[^/]+/skus$`) && request.method === 'GET') {
        const gid = url.pathname.split('/').slice(-2, -1)[0];
        const g = (cfg.globals || []).find(x => x.id === gid);
        if (!g) return jsonResponse({ success: false, message: '未找到全局' }, 404);
        try {
          const token = await getAccessTokenForGlobal(g, fetch);
          const resp = await fetch('https://graph.microsoft.com/v1.0/subscribedSkus', { headers: { Authorization: `Bearer ${token}` } });
          const data = await resp.json();
          const map = {};
          (data.value || []).forEach(s => { map[s.skuPartNumber] = s.skuId; });
          return jsonResponse({ success: true, map });
        } catch (e) {
          return jsonResponse({ success: false, message: e.message }, 400);
        }
      }

      // settings
      if (url.pathname === `${adminPath}/api/config` && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));

        // admin path
        const newPath = (body.adminPath || adminPath).toString().trim() || adminPath;

        // admin credentials
        if (body.adminUsername !== undefined) {
          const u = (body.adminUsername || '').toString().trim();
          if (!/^[a-zA-Z0-9_\-]{3,32}$/.test(u)) {
            return jsonResponse({ success: false, message: '用户名格式不正确（3-32位，仅字母/数字/_/-）' }, 400);
          }
          cfg.adminUsername = u;
        }
        if (body.adminPassword) {
          const p = body.adminPassword.toString();
          if (p.length < 8) {
            return jsonResponse({ success: false, message: '密码至少 8 位' }, 400);
          }
          cfg.adminPasswordHash = await sha256(p);
        }

        // others
        cfg.turnstile = body.turnstile || cfg.turnstile;
        cfg.protectedUsers = Array.isArray(body.protectedUsers) ? body.protectedUsers : (cfg.protectedUsers || []);
        cfg.protectedPrefixes = Array.isArray(body.protectedPrefixes) ? body.protectedPrefixes : (cfg.protectedPrefixes || []);
        
        if (body.directIpLimit !== undefined) cfg.directIpLimit = !!body.directIpLimit;
        if (body.directIpLimitCount !== undefined) cfg.directIpLimitCount = body.directIpLimitCount;

        cfg.invite = { 
          ...(cfg.invite || {}), 
          enabled: !!body.inviteEnabled, 
          ipLimit: !!body.inviteIpLimit,
          ipLimitCount: body.inviteIpLimitCount || 1
        };
        cfg.customFooter = body.customFooter || cfg.customFooter;
        if (body.skuDisplayMode) cfg.skuDisplayMode = body.skuDisplayMode;
        if (body.inviteCodePrefix !== undefined) cfg.inviteCodePrefix = (body.inviteCodePrefix || '').toString().trim();

        // Telegram Bot settings (webhookSecret is managed server-side, not overwritten here)
        if (body.telegram) {
          cfg.telegram = {
            ...(cfg.telegram || {}),
            enabled: !!body.telegram.enabled,
            botToken: (body.telegram.botToken || '').toString().trim(),
            perUserLimit: parseInt(body.telegram.perUserLimit) || 1,
            allowSelfPassword: body.telegram.allowSelfPassword !== false,
            requireInvite: !!body.telegram.requireInvite,
            allowClaim: !!body.telegram.allowClaim,
            adminTgIds: Array.isArray(body.telegram.adminTgIds) ? body.telegram.adminTgIds.map(id => String(id).trim()).filter(Boolean) : [],
            forceJoin: !!body.telegram.forceJoin,
            forceJoinChats: Array.isArray(body.telegram.forceJoinChats) ? body.telegram.forceJoinChats.map(s => String(s).trim()).filter(Boolean) : [],
            autoInviteOnJoin: body.telegram.autoInviteOnJoin !== false,
           // senderEmail 已移至租户级配置，保留此字段仅为向后兼容
          };
        }

        cfg.adminPath = newPath;

        cfg = mergeConfig(cfg);
        await setConfig(env, cfg);
        return jsonResponse({ success: true, newPath });
      }

      // users list
      if (url.pathname === `${adminPath}/api/users` && request.method === 'GET') {
        const globals = cfg.globals || [];
        const loaded = await Promise.all(globals.map(async (g) => {
          try {
            const token = await getAccessTokenForGlobal(g, fetch);
            const resp = await fetch('https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,createdDateTime,assignedLicenses&$top=100&$orderby=createdDateTime desc&$count=true', { headers: { Authorization: `Bearer ${token}`, 'ConsistencyLevel': 'eventual' } });
            if (!resp.ok) {
              const err = await resp.json().catch(() => ({}));
              throw new Error(err.error?.message || `Graph 请求失败（${resp.status}）`);
            }
            const data = await resp.json();
            let arr = data.value || [];
            arr = filterProtectedUsers(arr, env, cfg);

            const idToName = Object.entries(g.skuMap || {}).reduce((m, [k, v]) => { m[v] = k; return m; }, {});
            arr.forEach(u => {
              u.assignedLicenses = (u.assignedLicenses || []).map(l => {
                const name = idToName[l.skuId] || l.skuId || '';
                return { ...l, name };
              });
              u._licSort = (u.assignedLicenses || []).map(l => l.name || '').join(','); // for sorting/search
              u._globalId = g.id; u._globalLabel = g.label;
            });
            return { users: arr, failed: null };
          } catch (e) {
            console.error(`Failed to load users for global ${g.id}`, e);
            return { users: [], failed: { id: g.id, label: g.label || g.id, message: e?.message || '未知错误' } };
          }
        }));
        return jsonResponse({
          success: true,
          users: loaded.flatMap(item => item.users),
          failedGlobals: loaded.filter(item => item.failed).map(item => item.failed),
        });
      }

      // delete user
      if (url.pathname.match(`${adminPath}/api/users/[^/]+/[^/]+$`) && request.method === 'DELETE') {
        const parts = url.pathname.split('/');
        const userId = parts.pop();
        const gId = parts.pop();
        const g = (cfg.globals || []).find(x => x.id === gId);
        if (!g) return jsonResponse({ error: 'not found' }, 404);
        const token = await getAccessTokenForGlobal(g, fetch);

        // pre-check protected (fail-closed to avoid mis-delete)
        const checkResp = await fetch(`https://graph.microsoft.com/v1.0/users/${userId}?$select=userPrincipalName`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        if (!checkResp.ok) {
          return jsonResponse({ error: 'cannot_verify_user' }, 502);
        }
        const user = await checkResp.json();
        const upn = user.userPrincipalName || '';
        if (isProtectedUpn(upn, env, cfg)) return jsonResponse({ error: 'forbidden' }, 403);

        const delResp = await fetch(`https://graph.microsoft.com/v1.0/users/${userId}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` }
        });
        if (!delResp.ok) {
          const t = await delResp.text().catch(() => '');
          return jsonResponse({ error: 'delete_failed', details: t.slice(0, 300) }, delResp.status);
        }
        return jsonResponse({ success: true });
      }

      // reset password
      if (url.pathname.match(`${adminPath}/api/users/[^/]+/[^/]+/password$`) && request.method === 'PATCH') {
        const parts = url.pathname.split('/');
        const userId = parts[parts.length - 2];
        const gId = parts[parts.length - 3];
        const body = await request.json().catch(() => ({}));
        if (typeof body?.password !== 'string' || !checkPasswordComplexity(body.password)) {
          return jsonResponse({ success: false, message: '密码需至少 8 位，且大小写字母/数字/符号中满足任意 3 类' }, 400);
        }
        const g = (cfg.globals || []).find(x => x.id === gId);
        if (!g) return jsonResponse({ success: false, message: '全局不存在或配置已变化' }, 404);
        try {
          const token = await getAccessTokenForGlobal(g, fetch);
          const resp = await fetch(`https://graph.microsoft.com/v1.0/users/${userId}`, {
            method: 'PATCH',
            headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ passwordProfile: { forceChangePasswordNextSignIn: false, password: body.password } })
          });
          if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            let message = err?.error?.message || `微软接口拒绝重置密码（HTTP ${resp.status}）`;
            if (resp.status === 403) message += '；请检查应用的密码重置权限、管理员同意，以及服务主体的目录角色';
            return jsonResponse({ success: false, error: err?.error?.code || 'password_reset_failed', message }, resp.status);
          }
          return jsonResponse({ success: true });
        } catch (e) {
          return jsonResponse({ success: false, message: e?.message || '重置请求异常，无法确认是否成功，请重新操作' }, 502);
        }
      }

      // licenses
      if (url.pathname === `${adminPath}/api/licenses` && request.method === 'GET') {
        let list = [];
        for (const g of (cfg.globals || [])) {
          try {
            const token = await getAccessTokenForGlobal(g, fetch);

            // subscription expiry/renew time (nextLifecycleDateTime)
            let expiryBySkuId = {};
            try {
              const subResp = await fetch('https://graph.microsoft.com/v1.0/directory/subscriptions?$select=skuId,skuPartNumber,nextLifecycleDateTime,status', {
                headers: { Authorization: `Bearer ${token}` }
              });
              if (subResp.ok) {
                const subData = await subResp.json().catch(() => ({}));
                (subData.value || []).forEach(cs => {
                  const skuId = (cs.skuId || '').toString().toLowerCase();
                  const dt = cs.nextLifecycleDateTime;
                  if (!skuId || !dt) return;
                  if (!expiryBySkuId[skuId] || new Date(dt) < new Date(expiryBySkuId[skuId])) expiryBySkuId[skuId] = dt;
                });
              }
            } catch (e) { }

            const resp = await fetch('https://graph.microsoft.com/v1.0/subscribedSkus', { headers: { Authorization: `Bearer ${token}` } });
            const data = await resp.json();
            (data.value || []).forEach(s => {
              const skuIdLower = (s.skuId || '').toString().toLowerCase();
              list.push({
                globalId: g.id,
                globalLabel: g.label,
                skuPartNumber: s.skuPartNumber,
                skuId: s.skuId,
                total: s.prepaidUnits?.enabled || 0,
                used: s.consumedUnits || 0,
                expiresAt: expiryBySkuId[skuIdLower] || null
              });
            });
          } catch (e) { }
        }
        return jsonResponse(list);
      }

      // invites
      if (url.pathname === `${adminPath}/api/invites` && request.method === 'GET') {
        await ensureInvites(env);
        let list = await getInvites(env);
        return jsonResponse(list);
      }
      if (url.pathname === `${adminPath}/api/invites/generate` && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const sets = body.sets || [];
        const length = Math.min(Math.max(parseInt(body.length) || 16, 6), 32); // 限制 6-32 位
        const qty = Math.min(parseInt(body.quantity) || 1, 100); // 限制最多 100 个
        const limit = Math.max(parseInt(body.limit) || 1, 1);
        const scopes = body.scopes || [];
        const prefix = (cfg.inviteCodePrefix || '').trim(); // 获取前缀
        const dict = {
          upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ', // 移除易混淆的 I, O
          lower: 'abcdefghjkmnpqrstuvwxyz', // 移除易混淆的 i, l, o
          digit: '23456789', // 移除易混淆的 0, 1
          sym: '@#$%^&*-_=+'
        };
        let pool = '';
        sets.forEach(s => { if (dict[s]) pool += dict[s]; });
        if (!pool) return jsonResponse({ success: false, message: '请选择字符集' }, 400);
        if (!scopes.length) return jsonResponse({ success: false, message: '请选择限制范围' }, 400);
        await ensureInvites(env);
        const invites = await getInvites(env);
        const existingCodes = new Set(invites.map(x => x.code));

        for (let i = 0; i < qty; i++) {
          let code = '';
          let attempts = 0;
          // 使用 crypto.getRandomValues 生成更安全的随机数
          do {
            code = '';
            const randomBytes = new Uint8Array(length);
            crypto.getRandomValues(randomBytes);
            for (let j = 0; j < length; j++) {
              code += pool[randomBytes[j] % pool.length];
            }
            // 添加前缀
            code = prefix + code;
            attempts++;
            if (attempts > 50) {
              return jsonResponse({ success: false, message: '生成邀请码失败，请减少数量或增加长度' }, 500);
            }
          } while (existingCodes.has(code)); // 避免重复

          existingCodes.add(code);
          invites.push({ code, limit, used: 0, createdAt: Date.now(), usedAt: null, allowed: scopes });
        }
        await saveInvites(env, invites);
        return jsonResponse({ success: true, count: qty });
      }
      if (url.pathname.startsWith(`${adminPath}/api/invites/`) && !url.pathname.slice(`${adminPath}/api/invites/`.length).includes('/') && request.method === 'PATCH') {
        const code = decodeURIComponent(url.pathname.split('/').pop());
        const body = await request.json().catch(() => ({}));
        const requestedScopes = Array.isArray(body.scopes) ? body.scopes : [];

        const validScopes = new Set();
        (cfg.globals || []).forEach(global => {
          Object.keys(global.skuMap || {}).forEach(skuName => validScopes.add(`${global.id}\u0000${skuName}`));
        });
        const seenScopes = new Set();
        const scopes = [];
        for (const scope of requestedScopes) {
          const globalId = (scope?.globalId || '').toString();
          const skuName = (scope?.skuName || '').toString();
          const key = `${globalId}\u0000${skuName}`;
          if (!validScopes.has(key)) return jsonResponse({ success: false, message: '所选全局或订阅不存在，请刷新页面后重试' }, 400);
          if (!seenScopes.has(key)) {
            seenScopes.add(key);
            scopes.push({ globalId, skuName });
          }
        }

        const invites = await getInvites(env);
        const index = invites.findIndex(invite => invite.code === code);
        if (index === -1) return jsonResponse({ success: false, message: '邀请码不存在或已删除' }, 404);
        invites[index] = { ...invites[index], allowed: scopes };
        await saveInvites(env, invites);
        return jsonResponse({ success: true });
      }
      if (url.pathname === `${adminPath}/api/invites/repair-scopes` && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const requestedScopes = Array.isArray(body.scopes) ? body.scopes : [];
        if (!requestedScopes.length) return jsonResponse({ success: false, message: '请至少选择一个新的全局+订阅' }, 400);

        const validScopes = new Set();
        (cfg.globals || []).forEach(global => {
          Object.keys(global.skuMap || {}).forEach(skuName => validScopes.add(`${global.id}\u0000${skuName}`));
        });
        const seenScopes = new Set();
        const scopes = [];
        for (const scope of requestedScopes) {
          const globalId = (scope?.globalId || '').toString();
          const skuName = (scope?.skuName || '').toString();
          const key = `${globalId}\u0000${skuName}`;
          if (!validScopes.has(key)) return jsonResponse({ success: false, message: '所选全局或订阅不存在，请刷新页面后重试' }, 400);
          if (!seenScopes.has(key)) {
            seenScopes.add(key);
            scopes.push({ globalId, skuName });
          }
        }

        const invites = await getInvites(env);
        let updated = 0;
        invites.forEach(invite => {
          const hasBrokenScope = (invite.allowed || []).some(scope => !validScopes.has(`${scope.globalId}\u0000${scope.skuName}`));
          if ((invite.used || 0) < (invite.limit || 1) && hasBrokenScope) {
            invite.allowed = scopes;
            updated++;
          }
        });
        if (updated) await saveInvites(env, invites);
        return jsonResponse({ success: true, updated });
      }
      if (url.pathname === `${adminPath}/api/invites/bulk` && request.method === 'DELETE') {
        const body = await request.json().catch(() => ({ codes: [] }));
        const codes = body.codes || [];
        const invites = await getInvites(env);
        const filtered = invites.filter(c => !codes.includes(c.code));
        await saveInvites(env, filtered);
        return jsonResponse({ success: true, removed: codes.length });
      }

      // Telegram: one-click set webhook. Generates a fresh secret, registers the
      // webhook with Telegram pointing at this Worker's /tg/webhook, and persists both.
      if (url.pathname === `${adminPath}/api/tg/setwebhook` && request.method === 'POST') {
        const botToken = (cfg.telegram?.botToken || '').trim();
        if (!botToken) return jsonResponse({ success: false, message: '请先填写并保存 Bot Token' }, 400);

        const secret = crypto.randomUUID().replace(/-/g, '');
        const webhookUrl = `${url.origin}/tg/webhook`;
        try {
          const resp = await fetch(`https://api.telegram.org/bot${botToken}/setWebhook`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              url: webhookUrl,
              secret_token: secret,
              allowed_updates: ['message', 'callback_query'],
              drop_pending_updates: true,
            }),
          });
          const data = await resp.json().catch(() => ({}));
          if (!data.ok) {
            return jsonResponse({ success: false, message: 'Telegram 拒绝设置：' + (data.description || '未知错误') }, 400);
          }
          cfg.telegram = { ...(cfg.telegram || {}), webhookSecret: secret };
          cfg = mergeConfig(cfg);
          await setConfig(env, cfg);
          return jsonResponse({ success: true, webhookUrl });
        } catch (e) {
          return jsonResponse({ success: false, message: '请求 Telegram 失败：' + e.message }, 500);
        }
      }

      // Telegram: delete webhook (disable bot reception).
      if (url.pathname === `${adminPath}/api/tg/deletewebhook` && request.method === 'POST') {
        const botToken = (cfg.telegram?.botToken || '').trim();
        if (!botToken) return jsonResponse({ success: false, message: '未配置 Bot Token' }, 400);
        try {
          await fetch(`https://api.telegram.org/bot${botToken}/deleteWebhook`, { method: 'POST' });
          cfg.telegram = { ...(cfg.telegram || {}), webhookSecret: '' };
          cfg = mergeConfig(cfg);
          await setConfig(env, cfg);
          return jsonResponse({ success: true });
        } catch (e) {
          return jsonResponse({ success: false, message: '请求 Telegram 失败：' + e.message }, 500);
        }
      }
    }

    /* ---------- Public register page ---------- */
    if (request.method === 'GET' && url.pathname === '/') {
      const globals = (cfg.globals || []).map(g => ({ id: g.id, label: g.label }));
      const selectedGlobalId = url.searchParams.get('g') || globals[0]?.id || '';
      const selectedGlobal = (cfg.globals || []).find(g => g.id === selectedGlobalId) || (cfg.globals || [])[0];

      // Build SKU list with remaining counts (server-rendered to avoid exposing admin-query APIs)
      let skuDisplayList = [];
      if (selectedGlobal) {
        try {
          const subscribed = await fetchSubscribedSkus(selectedGlobal, fetch);
          const bySkuId = new Map(subscribed.map(s => [String(s.skuId).toLowerCase(), s]));
          const skuMap = selectedGlobal.skuMap || {};
          skuDisplayList = Object.keys(skuMap).map(name => {
            const skuId = String(skuMap[name] || '').toLowerCase();
            const sku = bySkuId.get(skuId);
            const rem = sku ? remainingFromSubscribedSku(sku) : 0;
            const used = sku ? Number(sku.consumedUnits ?? 0) : 0;

            let labelText = name;
            if (cfg.skuDisplayMode === 'used') {
              labelText = `${name}（已注册：${used}）`;
            } else if (cfg.skuDisplayMode !== 'none') {
              labelText = `${name}（剩余总量：${rem}）`;
            }

            return { name, remaining: rem, used: used, label: labelText };
          });
          skuDisplayList.sort((a, b) => (b.remaining - a.remaining) || a.name.localeCompare(b.name));
        } catch {
          // fail closed: still render name list without counts
          const skuMap = selectedGlobal.skuMap || {};
          skuDisplayList = Object.keys(skuMap).map(name => ({ name, remaining: 0, used: 0, label: name }));
        }
      }

      return htmlResponse(renderRegisterPage({
        globals,
        selectedGlobalId,
        skuDisplayList,
        protectedPrefixes: cfg.protectedPrefixes || [],
        turnstileSiteKey: cfg.turnstile?.siteKey || '',
        inviteMode: !!cfg.invite?.enabled,
        adminPath,
        customFooter: cfg.customFooter,
      }));
    }

    if (request.method === 'POST' && url.pathname === '/') {
      cfg = await getConfig(env); // refresh
      return handleRegister(env, request, cfg);
    }

    return new Response('Not Found', { status: 404 });
  }
};
