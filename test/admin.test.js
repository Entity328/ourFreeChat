import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';

import { startServer } from '../server.js';

const ADMIN_USERNAME = 'RootAdmin';
const ADMIN_PASSWORD = 'admin-password-123';
const USER_PASSWORD = 'user-password-123';
const PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2n1cAAAAASUVORK5CYII=';

let app;
let base;
let tempDir;
let dbPath;
let adminCookie;
let carolCookie;
let carolId;
let keyFile;

before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'plain-chatroom-admin-'));
  dbPath = path.join(tempDir, 'chat.db');
  keyFile = path.join(tempDir, 'chat.key');

  app = await startServer({
    port: 0,
    host: '127.0.0.1',
    dbPath,
    adminUsername: ADMIN_USERNAME,
    adminPassword: ADMIN_PASSWORD,
    resolveClientIp: (req) => String(req.headers['x-test-ip'] ?? '127.0.0.1'),
  });
  base = `http://127.0.0.1:${app.port}`;

  const login = await request('/api/login', {
    method: 'POST',
    body: { username: ADMIN_USERNAME, password: ADMIN_PASSWORD },
  });
  assert.equal(login.status, 200);
  adminCookie = extractSessionCookie(login.response);
});

after(async () => {
  if (app) await app.close();
  if (tempDir) await fs.rm(tempDir, { recursive: true, force: true });
});

async function request(
  pathname,
  { method = 'GET', body, cookie, headers = {} } = {},
) {
  const requestHeaders = { ...headers };
  if (body !== undefined && !requestHeaders['Content-Type']) {
    requestHeaders['Content-Type'] = 'application/json';
  }
  if (cookie) requestHeaders.Cookie = cookie;

  const response = await fetch(base + pathname, {
    method,
    headers: requestHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual',
  });
  const text = await response.text();

  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // 非 JSON 响应
  }

  return { response, status: response.status, text, json };
}

function extractSessionCookie(response) {
  const setCookies =
    typeof response.headers.getSetCookie === 'function'
      ? response.headers.getSetCookie()
      : [response.headers.get('set-cookie')].filter(Boolean);

  const sidCookie = setCookies.find((value) => value.startsWith('sid='));
  assert.ok(sidCookie, '响应应设置 sid 会话 Cookie');
  return sidCookie.split(';')[0];
}

test('管理员账号引导与页面权限', async (t) => {
  await t.test('启动时创建管理员账号，并可访问管理后台', async () => {
    const me = await request('/api/me', { cookie: adminCookie });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.username, ADMIN_USERNAME);
    assert.equal(me.json.user.isAdmin, true);

    const page = await request('/admin', { cookie: adminCookie });
    assert.equal(page.status, 200);
    assert.match(page.text, /id="clear-confirm"/);
    assert.match(page.text, /id="user-rows"/);

    const overview = await request('/api/admin/overview', {
      cookie: adminCookie,
    });
    assert.equal(overview.status, 200);
    assert.equal(overview.json.stats.users, 1);
    assert.equal(overview.json.keyLoaded, true);
    assert.equal(overview.json.users[0].isAdmin, true);
  });

  await t.test('普通用户不能访问管理接口和页面', async () => {
    const registration = await request('/api/register', {
      method: 'POST',
      headers: { 'X-Test-IP': '198.51.100.10' },
      body: { username: 'Carol', password: USER_PASSWORD },
    });
    assert.equal(registration.status, 201);
    carolCookie = extractSessionCookie(registration.response);
    carolId = registration.json.user.id;

    const overview = await request('/api/admin/overview', {
      cookie: carolCookie,
    });
    assert.equal(overview.status, 403);
    assert.match(overview.json.error, /管理员权限/);

    const page = await request('/admin', { cookie: carolCookie });
    assert.equal(page.status, 302);
    assert.equal(page.response.headers.get('location'), '/chat');

    const anonymous = await request('/admin');
    assert.equal(anonymous.status, 302);
    assert.equal(anonymous.response.headers.get('location'), '/login');
  });

  await t.test('不能封禁或禁言管理员账号', async () => {
    const adminUser = (
      await request('/api/admin/overview', { cookie: adminCookie })
    ).json.users.find((user) => user.isAdmin);

    const selfBan = await request('/api/admin/ban-user', {
      method: 'POST',
      cookie: adminCookie,
      body: { userId: adminUser.id },
    });
    assert.equal(selfBan.status, 400);
    assert.match(selfBan.json.error, /不能封禁自己/);

    const selfMute = await request('/api/admin/mute-user', {
      method: 'POST',
      cookie: adminCookie,
      body: { userId: adminUser.id, durationMinutes: 10 },
    });
    assert.equal(selfMute.status, 400);
    assert.match(selfMute.json.error, /不能禁言自己/);
  });
});

test('禁言：可以读消息，不能发消息', async () => {
  const mute = await request('/api/admin/mute-user', {
    method: 'POST',
    cookie: adminCookie,
    body: { userId: carolId, durationMinutes: 60, reason: '刷屏' },
  });
  assert.equal(mute.status, 200);
  assert.ok(mute.json.mutedUntil > Date.now());

  const read = await request('/api/messages', { cookie: carolCookie });
  assert.equal(read.status, 200);

  const send = await request('/api/messages', {
    method: 'POST',
    cookie: carolCookie,
    body: { text: '禁言期间发言' },
  });
  assert.equal(send.status, 403);
  assert.match(send.json.error, /禁言/);

  const overview = await request('/api/admin/overview', {
    cookie: adminCookie,
  });
  const carol = overview.json.users.find((user) => user.id === carolId);
  assert.equal(carol.mutedUntil, mute.json.mutedUntil);
  assert.equal(carol.muteReason, '刷屏');

  const unmute = await request('/api/admin/unmute-user', {
    method: 'POST',
    cookie: adminCookie,
    body: { userId: carolId },
  });
  assert.equal(unmute.status, 200);

  const sent = await request('/api/messages', {
    method: 'POST',
    cookie: carolCookie,
    body: { text: '解除禁言后的消息' },
  });
  assert.equal(sent.status, 201);
});

test('封禁账号：会话立即失效，且无法重新登录', async () => {
  const ban = await request('/api/admin/ban-user', {
    method: 'POST',
    cookie: adminCookie,
    body: { userId: carolId, reason: '违规' },
  });
  assert.equal(ban.status, 200);

  const oldSession = await request('/api/me', { cookie: carolCookie });
  assert.equal(oldSession.status, 401);

  const login = await request('/api/login', {
    method: 'POST',
    headers: { 'X-Test-IP': '198.51.100.10' },
    body: { username: 'Carol', password: USER_PASSWORD },
  });
  assert.equal(login.status, 403);
  assert.match(login.json.error, /封禁/);

  const overview = await request('/api/admin/overview', {
    cookie: adminCookie,
  });
  const carol = overview.json.users.find((user) => user.id === carolId);
  assert.equal(carol.isBanned, true);
  assert.equal(carol.banReason, '违规');

  const unban = await request('/api/admin/unban-user', {
    method: 'POST',
    cookie: adminCookie,
    body: { userId: carolId },
  });
  assert.equal(unban.status, 200);

  const relogin = await request('/api/login', {
    method: 'POST',
    headers: { 'X-Test-IP': '198.51.100.10' },
    body: { username: 'Carol', password: USER_PASSWORD },
  });
  assert.equal(relogin.status, 200);
  carolCookie = extractSessionCookie(relogin.response);
});

test('IP 封禁：该 IP 的所有请求被拒绝', async () => {
  const ban = await request('/api/admin/ban-ip', {
    method: 'POST',
    cookie: adminCookie,
    body: { ip: '198.51.100.10', reason: '滥用注册' },
  });
  assert.equal(ban.status, 200);

  const blockedApi = await request('/api/me', {
    cookie: carolCookie,
    headers: { 'X-Test-IP': '198.51.100.10' },
  });
  assert.equal(blockedApi.status, 403);
  assert.match(blockedApi.json.error, /IP 已被管理员封禁/);

  const blockedPage = await request('/login', {
    headers: { 'X-Test-IP': '198.51.100.10' },
  });
  assert.equal(blockedPage.status, 403);
  assert.match(blockedPage.text, /访问受限/);

  const otherIp = await request('/login', {
    headers: { 'X-Test-IP': '198.51.100.11' },
  });
  assert.equal(otherIp.status, 200);

  const overview = await request('/api/admin/overview', {
    cookie: adminCookie,
  });
  assert.ok(
    overview.json.ipBans.some((entry) => entry.ip === '198.51.100.10'),
  );

  const selfBan = await request('/api/admin/ban-ip', {
    method: 'POST',
    cookie: adminCookie,
    body: { ip: '127.0.0.1' },
  });
  assert.equal(selfBan.status, 400);
  assert.match(selfBan.json.error, /不能封禁自己/);

  const unban = await request('/api/admin/unban-ip', {
    method: 'POST',
    cookie: adminCookie,
    body: { ip: '198.51.100.10' },
  });
  assert.equal(unban.status, 200);

  const restored = await request('/api/me', {
    cookie: carolCookie,
    headers: { 'X-Test-IP': '198.51.100.10' },
  });
  assert.equal(restored.status, 200);
});

test('清空聊天记录：销毁密钥、不再覆盖磁盘、重启后恢复', async () => {
  const sent = await request('/api/messages', {
    method: 'POST',
    cookie: carolCookie,
    headers: { 'X-Test-IP': '198.51.100.10' },
    body: {
      text: '即将被清空的消息',
      image: { dataUrl: `data:image/png;base64,${PNG_BASE64}` },
    },
  });
  assert.equal(sent.status, 201);

  const before = await request('/api/admin/overview', { cookie: adminCookie });
  assert.equal(before.json.stats.messages, 2);
  assert.equal(before.json.stats.images, 1);
  assert.equal(before.json.keyLoaded, true);

  const missingConfirm = await request('/api/admin/clear-history', {
    method: 'POST',
    cookie: adminCookie,
    body: {},
  });
  assert.equal(missingConfirm.status, 400);
  assert.match(missingConfirm.json.error, /CLEAR/);

  const cleared = await request('/api/admin/clear-history', {
    method: 'POST',
    cookie: adminCookie,
    body: { confirm: 'CLEAR' },
  });
  assert.equal(cleared.status, 200);
  assert.equal(cleared.json.messages, 2);
  assert.equal(cleared.json.images, 1);
  assert.equal(cleared.json.keyDestroyed, true);
  assert.equal(cleared.json.requiresRestart, true);

  // 密钥文件被删除，且没有被重新生成
  await assert.rejects(fs.stat(keyFile), /ENOENT/);

  const list = await request('/api/messages', { cookie: carolCookie });
  assert.equal(list.status, 200);
  assert.deepEqual(list.json.messages, []);

  const me = await request('/api/me', { cookie: carolCookie });
  assert.equal(me.status, 200);
  assert.equal(me.json.user.username, 'Carol');

  const after = await request('/api/admin/overview', { cookie: adminCookie });
  assert.equal(after.json.stats.messages, 0);
  assert.equal(after.json.stats.images, 0);
  assert.equal(after.json.stats.users, 2);
  assert.equal(after.json.keyLoaded, false);

  // 密钥销毁后、重启之前，拒绝写入新消息
  const sendWithoutKey = await request('/api/messages', {
    method: 'POST',
    cookie: carolCookie,
    headers: { 'X-Test-IP': '198.51.100.10' },
    body: { text: '密钥销毁后不应写入' },
  });
  assert.equal(sendWithoutKey.status, 503);
  assert.match(sendWithoutKey.json.error, /重启/);

  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    assert.equal(
      Number(db.prepare('SELECT COUNT(*) AS n FROM messages').get().n),
      0,
    );
    assert.equal(
      Number(db.prepare('SELECT COUNT(*) AS n FROM images').get().n),
      0,
    );
    assert.equal(
      Number(db.prepare('SELECT COUNT(*) AS n FROM users').get().n),
      2,
    );
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  } finally {
    db.close();
  }

  // 重启服务：启动阶段才会生成新密钥
  await app.close();
  app = await startServer({
    port: 0,
    host: '127.0.0.1',
    dbPath,
    resolveClientIp: (req) => String(req.headers['x-test-ip'] ?? '127.0.0.1'),
  });
  base = `http://127.0.0.1:${app.port}`;

  const keyStat = await fs.stat(keyFile);
  assert.equal(keyStat.mode & 0o777, 0o600);

  const overviewAfterRestart = await request('/api/admin/overview', {
    cookie: adminCookie,
  });
  assert.equal(overviewAfterRestart.status, 200);
  assert.equal(overviewAfterRestart.json.keyLoaded, true);

  const sendAfter = await request('/api/messages', {
    method: 'POST',
    cookie: carolCookie,
    headers: { 'X-Test-IP': '198.51.100.10' },
    body: { text: '清空之后的新消息' },
  });
  assert.equal(sendAfter.status, 201);
  assert.equal(sendAfter.json.message.id, 1);
});

test('普通管理员不能封禁另一个管理员', async () => {
  app.db.setUserAdmin(carolId, true);
  try {
    const ban = await request('/api/admin/ban-user', {
      method: 'POST',
      cookie: adminCookie,
      body: { userId: carolId },
    });
    assert.equal(ban.status, 400);
    assert.match(ban.json.error, /管理员/);
  } finally {
    app.db.setUserAdmin(carolId, false);
  }
});