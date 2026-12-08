import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
const password = 'ValidPassword1!';
const config = { globals: [{ id: 'tenant', tenantId: 'test', clientId: 'test', clientSecret: 'test' }] };

function loadWorker(fetcher) {
  const context = vm.createContext({
    TextEncoder, URL, URLSearchParams, Request, Response, crypto, structuredClone, fetch: fetcher,
  });
  new vm.Script(source.replace('export default {', 'globalThis.worker = {')).runInContext(context);
  return context;
}

async function reset({ graphStatus = 204, graphError, networkError, tokenError, body = { password }, authenticated = true, globalId = 'tenant' } = {}) {
  const calls = [];
  const context = loadWorker(async (url, options) => {
    calls.push({ url, options });
    if (url.includes('login.microsoftonline.com')) {
      return Response.json(tokenError ? {} : { access_token: 'test-token' });
    }
    if (networkError) throw new Error('Network unavailable');
    return new Response(graphStatus === 204 ? null : graphError, { status: graphStatus });
  });
  const env = { CONFIG_KV: { get: async key => {
    if (key === 'config') return config;
    if (key === 'install_lock') return '1';
    if (key === 'sess:test' && authenticated) return '1';
    return null;
  } } };
  const response = await context.worker.fetch(new Request(`https://example.test/admin/api/users/${globalId}/user/password`, {
    method: 'PATCH', headers: { Cookie: 'ADMIN_SESSION=test', 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  }), env);
  return { status: response.status, data: await response.json(), calls };
}

test('returns success only after Microsoft accepts the password update', async () => {
  const result = await reset();
  assert.equal(result.status, 200);
  assert.deepEqual(result.data, { success: true });
  assert.equal(result.calls.length, 2);
  assert.equal(result.calls[1].options.method, 'PATCH');
  assert.deepEqual(JSON.parse(result.calls[1].options.body).passwordProfile, {
    forceChangePasswordNextSignIn: false, password,
  });
});

for (const [status, code, message] of [
  [400, 'Request_BadRequest', 'Password does not comply with password policies.'],
  [401, 'InvalidAuthenticationToken', 'Microsoft access token expired.'],
  [403, 'Authorization_RequestDenied', 'Insufficient privileges to complete the operation.'],
  [404, 'Request_ResourceNotFound', 'User not found.'],
  [429, 'TooManyRequests', 'Please retry later.'],
]) {
  test(`Microsoft HTTP ${status} cannot be reported as a successful reset`, async () => {
    const result = await reset({ graphStatus: status, graphError: JSON.stringify({ error: { code, message } }) });
    assert.equal(result.status, status);
    assert.equal(result.data.success, false);
    assert.equal(result.data.error, code);
    assert.ok(result.data.message.includes(message));
    if (status === 403) assert.ok(result.data.message.includes('密码重置权限'));
  });
}

test('handles non-JSON Microsoft errors and transport/token failures', async () => {
  const nonJson = await reset({ graphStatus: 503, graphError: 'Service unavailable' });
  assert.equal(nonJson.status, 503);
  assert.equal(nonJson.data.success, false);
  assert.ok(nonJson.data.message.includes('503'));
  for (const options of [{ networkError: true }, { tokenError: true }]) {
    const result = await reset(options);
    assert.equal(result.status, 502);
    assert.equal(result.data.success, false);
  }
});

test('rejects invalid passwords, missing tenants, and expired sessions before Graph calls', async () => {
  for (const body of [null, {}, { password: 12345678 }, { password: 'short' }, { password: 'onlylowercase' }]) {
    const result = await reset({ body });
    assert.equal(result.status, 400);
    assert.equal(result.data.success, false);
    assert.equal(result.calls.length, 0);
  }
  for (const [options, status] of [[{ globalId: 'missing' }, 404], [{ authenticated: false }, 401]]) {
    const result = await reset(options);
    assert.equal(result.status, status);
    assert.notEqual(result.data.success, true);
    assert.equal(result.calls.length, 0);
  }
});

function loadPage(fetcher, { custom = false, customPassword = password } = {}) {
  const worker = loadWorker();
  const html = vm.runInContext("renderUsersPage('/admin')", worker);
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(match => match[1]);
  scripts.forEach(script => new vm.Script(script));
  const script = scripts.find(script => script.includes("getElementById('confirmPwd')"));
  const elements = new Map();
  const selected = ['user1', 'user2', 'user3'].map(id => ({ value: id, getAttribute: () => 'tenant' }));
  const alerts = [];
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, { style: {}, innerText: '', disabled: false, value: customPassword });
      return elements.get(id);
    },
    querySelector: () => ({ value: custom ? 'custom' : 'auto' }),
    querySelectorAll: selector => selector === '.chk:checked' ? selected : [],
  };
  const context = vm.createContext({ document, fetch: fetcher, alert: message => alerts.push(message) });
  new vm.Script(script.split('// sorting')[0]).runInContext(context);
  vm.runInContext("usersCache = ['user1','user2','user3'].map(id => ({ id, _globalId: 'tenant', userPrincipalName: id + '@example.test' }))", context);
  return { document, alerts, click: () => document.getElementById('confirmPwd').onclick() };
}

test('mixed batches display only accepted passwords and continue after rejected or disconnected requests', async () => {
  const submitted = [];
  const page = loadPage(async (url, options) => {
    submitted.push(JSON.parse(options.body).password);
    if (submitted.length === 1) return Response.json({ success: false, message: 'Insufficient privileges' }, { status: 403 });
    if (submitted.length === 2) throw new Error('Connection lost');
    return Response.json({ success: true });
  });
  await page.click();
  const output = page.document.getElementById('pwdResult').innerText;
  assert.equal(submitted.length, 3);
  assert.ok(output.includes('重置成功 1 个，失败或未确认 2 个'));
  assert.ok(output.includes('❌ user1@example.test：Insufficient privileges'));
  assert.ok(output.includes('❌ user2@example.test：请求异常'));
  assert.ok(output.includes('✅ user3@example.test => ' + submitted[2]));
  assert.ok(!output.includes(submitted[0]));
  assert.ok(!output.includes(submitted[1]));
  assert.equal(page.document.getElementById('confirmPwd').disabled, false);
});

test('expired sessions, unexpected responses, and success=false never produce success rows', async () => {
  const responses = [
    Response.json({ error: 'unauthorized' }, { status: 401 }),
    new Response('<html>Login page</html>'),
    Response.json({ success: false, message: 'Rejected' }),
  ];
  const page = loadPage(async () => responses.shift());
  await page.click();
  const output = page.document.getElementById('pwdResult').innerText;
  assert.ok(output.includes('重置成功 0 个，失败或未确认 3 个'));
  assert.ok(output.includes('后台登录已过期'));
  assert.ok(!output.includes('=>'));
});

test('invalid custom passwords are blocked without requests', async () => {
  let calls = 0;
  const page = loadPage(async () => { calls++; }, { custom: true, customPassword: 'weak' });
  await page.click();
  assert.equal(calls, 0);
  assert.equal(page.alerts.length, 1);
});

test('Microsoft authentication errors retain their cause in the page', async () => {
  const page = loadPage(async () => Response.json({ success: false, message: 'Microsoft access token expired.' }, { status: 401 }));
  await page.click();
  const output = page.document.getElementById('pwdResult').innerText;
  assert.ok(output.includes('Microsoft access token expired.'));
  assert.ok(!output.includes('后台登录已过期'));
});

test('prevents duplicate batches and preserves an accepted custom password exactly', async () => {
  const customPassword = 'Aa1! exact value';
  let resolveFirst;
  const pending = new Promise(resolve => { resolveFirst = resolve; });
  let calls = 0;
  const page = loadPage(async (url, options) => {
    assert.equal(JSON.parse(options.body).password, customPassword);
    calls++;
    if (calls === 1) await pending;
    return Response.json({ success: true });
  }, { custom: true, customPassword });
  const first = page.click();
  assert.equal(page.document.getElementById('confirmPwd').disabled, true);
  await page.click();
  assert.equal(calls, 1);
  resolveFirst();
  await first;
  assert.equal(calls, 3);
  assert.ok(page.document.getElementById('pwdResult').innerText.includes('重置成功 3 个'));
  assert.equal(page.document.getElementById('confirmPwd').disabled, false);
});
