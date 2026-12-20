import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';

import { startServer } from '../server.js';

const PASSWORD = 'same-password-123';
const PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2n1cAAAAASUVORK5CYII=';
const PNG_BYTES = Buffer.from(PNG_BASE64, 'base64');
const PNG_DATA_URL = `data:image/png;base64,${PNG_BASE64}`;
const GIF_BASE64 = 'R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==';
const JPEG_BASE64 =
  '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABBQJ//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPwF//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAgEBPwF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF//9oADAMBAAIAAwAAABD/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAEDAQE/EB//xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAECAQE/EB//xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oACAEBAAE/EB//2Q==';
const JPEG_BYTES = Buffer.from(JPEG_BASE64, 'base64');

let app;
let base;
let tempDir;
let dbPath;
let aliceCookie;
let bobCookie;

before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'plain-chatroom-test-'));
  dbPath = path.join(tempDir, 'chat.db');
  app = await startServer({
    port: 0,
    host: '127.0.0.1',
    dbPath,
    // 测试通过 X-Test-IP 模拟不同的客户端 IP，默认全部来自回环地址。
    resolveClientIp: (req) =>
      String(req.headers['x-test-ip'] ?? '127.0.0.1'),
  });
  base = `http://127.0.0.1:${app.port}`;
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
  if (cookie) {
    requestHeaders.Cookie = cookie;
  }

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
  assert.match(sidCookie, /HttpOnly/i);
  assert.match(sidCookie, /SameSite=Lax/i);
  assert.match(sidCookie, /Path=\//);

  return sidCookie.split(';')[0];
}

function parseSseBlock(block) {
  let event = 'message';
  const dataLines = [];

  for (const line of block.split('\n')) {
    if (line.startsWith('event:')) {
      event = line.slice('event:'.length).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice('data:'.length).trimStart());
    }
  }

  if (dataLines.length === 0) return null;
  return { event, data: JSON.parse(dataLines.join('\n')) };
}

class SseReader {
  constructor(body) {
    this.reader = body.getReader();
    this.decoder = new TextDecoder();
    this.buffer = '';
    this.events = [];
  }

  async next(predicate, timeoutMs = 5000) {
    const deadline = Date.now() + timeoutMs;

    while (true) {
      const index = this.events.findIndex(predicate);
      if (index >= 0) return this.events.splice(index, 1)[0];

      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error('等待 SSE 事件超时');

      let timer;
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('等待 SSE 事件超时')), remaining);
      });

      let result;
      try {
        result = await Promise.race([this.reader.read(), timeout]);
      } finally {
        clearTimeout(timer);
      }

      if (result.done) throw new Error('SSE 连接提前结束');

      this.buffer += this.decoder.decode(result.value, { stream: true });
      let boundary;
      while ((boundary = this.buffer.indexOf('\n\n')) !== -1) {
        const block = this.buffer.slice(0, boundary);
        this.buffer = this.buffer.slice(boundary + 2);
        const event = parseSseBlock(block);
        if (event) this.events.push(event);
      }
    }
  }

  close() {
    this.reader.cancel().catch(() => {});
  }
}

test('注册、登录、聊天与密码加盐存储', async (t) => {
  await t.test('未登录访问受保护页面会跳转，公开页面可访问', async () => {
    const home = await request('/');
    assert.equal(home.status, 302);
    assert.equal(home.response.headers.get('location'), '/login');

    const chat = await request('/chat');
    assert.equal(chat.status, 302);
    assert.equal(chat.response.headers.get('location'), '/login');

    const me = await request('/api/me');
    assert.equal(me.status, 401);
    assert.match(me.json.error, /未登录/);

    const loginPage = await request('/login');
    assert.equal(loginPage.status, 200);
    assert.match(loginPage.text, /id="auth-form"/);
    assert.match(loginPage.text, /data-endpoint="\/api\/login"/);
    // CSP 禁止内联脚本，页面只能引用外部脚本
    assert.equal(
      /<script(?![^>]*\bsrc=)/i.test(loginPage.text),
      false,
      '登录页不应包含内联脚本',
    );

    const csp = loginPage.response.headers.get('content-security-policy') ?? '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /img-src 'self' blob:/);
    assert.match(csp, /require-trusted-types-for 'script'/);
    assert.equal(
      loginPage.response.headers.get('x-content-type-options'),
      'nosniff',
    );

    const css = await request('/style.css');
    assert.equal(css.status, 200);
    assert.match(
      css.response.headers.get('content-type') ?? '',
      /text\/css/,
    );
  });

  await t.test('注册参数校验', async () => {
    const shortPassword = await request('/api/register', {
      method: 'POST',
      body: { username: 'Alice', password: 'short' },
    });
    assert.equal(shortPassword.status, 400);
    assert.match(shortPassword.json.error, /密码长度/);

    const badUsername = await request('/api/register', {
      method: 'POST',
      body: { username: 'a!', password: PASSWORD },
    });
    assert.equal(badUsername.status, 400);
    assert.match(badUsername.json.error, /用户名需为/);

    const wrongMethod = await request('/api/register');
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.response.headers.get('allow'), 'POST');
  });

  await t.test('注册 Alice 并获得登录会话', async () => {
    const registration = await request('/api/register', {
      method: 'POST',
      body: { username: 'Alice', password: PASSWORD },
    });

    assert.equal(registration.status, 201);
    assert.equal(registration.json.user.username, 'Alice');
    aliceCookie = extractSessionCookie(registration.response);

    const me = await request('/api/me', { cookie: aliceCookie });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.username, 'Alice');

    const chatPage = await request('/chat', { cookie: aliceCookie });
    assert.equal(chatPage.status, 200);
    assert.match(chatPage.text, /id="chat-log"/);
    assert.equal(
      /<script(?![^>]*\bsrc=)/i.test(chatPage.text),
      false,
      '聊天页不应包含内联脚本（会被 CSP 拦截）',
    );
    assert.match(chatPage.text, /id="message-form"/);
    assert.match(chatPage.text, /id="image-input"/);
    assert.match(chatPage.text, /accept="image\/png,image\/jpeg,image\/gif,image\/webp"/);

    const duplicate = await request('/api/register', {
      method: 'POST',
      body: { username: 'alice', password: PASSWORD },
      headers: { 'X-Test-IP': '198.51.100.23' },
    });
    assert.equal(duplicate.status, 409);
    assert.match(duplicate.json.error, /已被使用/);
  });

  await t.test('发送和读取消息', async () => {
    const sent = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: { text: '你好，世界！' },
    });

    assert.equal(sent.status, 201);
    assert.equal(sent.json.message.body, '你好，世界！');
    assert.equal(sent.json.message.username, 'Alice');
    assert.equal(typeof sent.json.message.id, 'number');
    assert.equal(typeof sent.json.message.createdAt, 'number');
    // 未配置 VeilProx 时，预览始终为 null
    assert.equal(sent.json.message.preview, null);

    const list = await request('/api/messages', { cookie: aliceCookie });
    assert.equal(list.status, 200);
    assert.ok(
      list.json.messages.some(
        (message) =>
          message.id === sent.json.message.id && message.body === '你好，世界！',
      ),
    );

    const after = await request(
      `/api/messages?after=${sent.json.message.id}`,
      { cookie: aliceCookie },
    );
    assert.equal(after.status, 200);
    assert.deepEqual(after.json.messages, []);

    const markup = '<img src=x onerror="alert(1)">';
    const storedMarkup = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: { text: markup },
    });
    assert.equal(storedMarkup.status, 201);
    assert.equal(storedMarkup.json.message.body, markup);

    const empty = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: { text: '   ' },
    });
    assert.equal(empty.status, 400);
    assert.match(empty.json.error, /不能为空/);
  });

  await t.test('图片消息、媒体访问控制与注入防护', async () => {
    const unauthorised = await request('/api/messages', {
      method: 'POST',
      body: {
        text: '未登录',
        image: { dataUrl: PNG_DATA_URL },
      },
    });
    assert.equal(unauthorised.status, 401);

    const caption = '看这张图 "\'; DROP TABLE users; --"';
    const uploaded = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: {
        text: caption,
        image: { dataUrl: PNG_DATA_URL },
      },
    });

    assert.equal(uploaded.status, 201);
    assert.equal(uploaded.json.message.body, caption);
    assert.equal(uploaded.json.message.image.mimeType, 'image/png');
    assert.equal(uploaded.json.message.image.width, 1);
    assert.equal(uploaded.json.message.image.height, 1);
    assert.equal(uploaded.json.message.image.byteSize, PNG_BYTES.length);
    assert.match(
      uploaded.json.message.image.url,
      /^\/media\/[A-Za-z0-9_-]{22}$/,
    );

    const imageUrl = uploaded.json.message.image.url;
    const media = await fetch(base + imageUrl, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(media.status, 200);
    assert.equal(media.headers.get('content-type'), 'image/png');
    assert.equal(media.headers.get('x-content-type-options'), 'nosniff');
    assert.match(media.headers.get('cache-control') ?? '', /private/);
    assert.match(
      media.headers.get('content-disposition') ?? '',
      /^inline; filename="[A-Za-z0-9_-]{22}\.png"$/,
    );
    assert.match(
      media.headers.get('content-security-policy') ?? '',
      /sandbox/,
    );
    assert.deepEqual(
      Buffer.from(await media.arrayBuffer()),
      PNG_BYTES,
    );

    const noSessionMedia = await fetch(base + imageUrl);
    assert.equal(noSessionMedia.status, 401);

    const traversal = await request('/media/..%2F..%2Fetc%2Fpasswd', {
      cookie: aliceCookie,
    });
    assert.equal(traversal.status, 404);
    assert.equal(traversal.text.includes('root:'), false);

    const svg = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    ).toString('base64');
    const invalidSvg = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: {
        image: { dataUrl: `data:image/svg+xml;base64,${svg}` },
      },
    });
    assert.equal(invalidSvg.status, 400);
    assert.match(invalidSvg.json.error, /PNG、JPEG、GIF、WebP/);

    const mimeMismatch = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: {
        text: '伪装图片',
        image: {
          dataUrl: `data:image/png;base64,${GIF_BASE64}`,
        },
      },
    });
    assert.equal(mimeMismatch.status, 400);
    assert.match(mimeMismatch.json.error, /不一致/);

    const imageOnly = await request('/api/messages', {
      method: 'POST',
      cookie: aliceCookie,
      body: {
        text: '   ',
        image: { dataUrl: PNG_DATA_URL },
      },
    });
    assert.equal(imageOnly.status, 201);
    assert.equal(imageOnly.json.message.body, '');
    assert.ok(imageOnly.json.message.image);

    const list = await request('/api/messages', { cookie: aliceCookie });
    assert.equal(list.status, 200);
    const imageMessages = list.json.messages.filter((message) => message.image);
    assert.ok(imageMessages.length >= 2);
    assert.equal(
      imageMessages.some((message) => message.body === caption),
      true,
    );
    assert.equal(list.text.includes(PNG_BASE64.slice(0, 80)), false);
  });

  await t.test('登出、错误密码与重新登录', async () => {
    const logout = await request('/api/logout', {
      method: 'POST',
      cookie: aliceCookie,
      body: {},
    });
    assert.equal(logout.status, 200);
    assert.match(
      logout.response.headers.get('set-cookie') ?? '',
      /sid=;.*Max-Age=0/,
    );

    const afterLogout = await request('/api/me', { cookie: aliceCookie });
    assert.equal(afterLogout.status, 401);

    const badLogin = await request('/api/login', {
      method: 'POST',
      body: { username: 'Alice', password: 'wrong-password' },
    });
    assert.equal(badLogin.status, 401);
    assert.match(badLogin.json.error, /用户名或密码错误/);

    const login = await request('/api/login', {
      method: 'POST',
      body: { username: 'Alice', password: PASSWORD },
    });
    assert.equal(login.status, 200);
    aliceCookie = extractSessionCookie(login.response);

    const me = await request('/api/me', { cookie: aliceCookie });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.username, 'Alice');
  });

  await t.test('注册 Bob，密码相同但哈希不同', async () => {
    const registration = await request('/api/register', {
      method: 'POST',
      body: { username: 'Bob', password: PASSWORD },
      headers: { 'X-Test-IP': '198.51.100.22' },
    });

    assert.equal(registration.status, 201);
    assert.equal(registration.json.user.username, 'Bob');
    bobCookie = extractSessionCookie(registration.response);

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const users = db
        .prepare(
          'SELECT username, password_hash AS passwordHash FROM users ORDER BY id',
        )
        .all();
      const sessions = db
        .prepare('SELECT token_hash AS tokenHash FROM sessions')
        .all();
      const images = db
        .prepare(`
          SELECT
            mime_type AS mimeType,
            width,
            height,
            byte_size AS byteSize,
            length(data) AS dataBytes
          FROM images
          ORDER BY created_at
        `)
        .all();
      const linkedImages = db
        .prepare('SELECT COUNT(*) AS count FROM messages WHERE image_id IS NOT NULL')
        .get();

      assert.equal(users.length, 2);
      assert.equal(sessions.length, 2);
      assert.equal(images.length, 2);
      assert.equal(Number(linkedImages.count), 2);
      for (const image of images) {
        assert.equal(image.mimeType, 'image/png');
        assert.equal(Number(image.width), 1);
        assert.equal(Number(image.height), 1);
        // 加密后 BLOB = ENC1(4) + IV(12) + tag(16) + 密文
        assert.equal(Number(image.dataBytes), Number(image.byteSize) + 32);
        assert.ok(Number(image.byteSize) > 0);
      }

      const storedBodies = db
        .prepare('SELECT body FROM messages')
        .all()
        .map((row) => row.body);
      assert.ok(storedBodies.length > 0);
      for (const body of storedBodies) {
        if (body === '') continue;
        assert.match(body, /^enc1:[A-Za-z0-9_-]+$/, '消息正文应加密存储');
        assert.equal(body.includes('你好'), false);
      }

      const keyPath = path.join(path.dirname(dbPath), 'chat.key');
      const keyStat = await fs.stat(keyPath);
      assert.equal(keyStat.mode & 0o777, 0o600, '密钥文件应为 0600');
      assert.notEqual(users[0].passwordHash, users[1].passwordHash);
      assert.notEqual(users[0].passwordHash, PASSWORD);

      for (const user of users) {
        assert.match(
          user.passwordHash,
          /^scrypt\$N=32768,r=8,p=1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{86}$/,
        );
      }

      const aliceSalt = users[0].passwordHash.split('$')[2];
      const bobSalt = users[1].passwordHash.split('$')[2];
      assert.notEqual(aliceSalt, bobSalt);

      const rawAliceToken = aliceCookie.slice('sid='.length);
      const rawBobToken = bobCookie.slice('sid='.length);
      for (const session of sessions) {
        assert.match(session.tokenHash, /^[0-9a-f]{64}$/);
        assert.notEqual(session.tokenHash, rawAliceToken);
        assert.notEqual(session.tokenHash, rawBobToken);
      }
    } finally {
      db.close();
    }
  });

  await t.test('同一 IP 每个自然月只能注册一次', async () => {
    const first = await request('/api/register', {
      method: 'POST',
      body: { username: 'Carol', password: PASSWORD },
      headers: { 'X-Test-IP': '203.0.113.7' },
    });
    assert.equal(first.status, 201);

    const second = await request('/api/register', {
      method: 'POST',
      body: { username: 'Dave', password: PASSWORD },
      headers: { 'X-Test-IP': '203.0.113.7' },
    });
    assert.equal(second.status, 429);
    assert.match(second.json.error, /每个 IP 每月/);

    const retryAfter = Number(second.response.headers.get('retry-after'));
    assert.ok(Number.isInteger(retryAfter) && retryAfter > 0);
    assert.ok(retryAfter <= 32 * 24 * 60 * 60);

    const otherIp = await request('/api/register', {
      method: 'POST',
      body: { username: 'Eve', password: PASSWORD },
      headers: { 'X-Test-IP': '203.0.113.8' },
    });
    assert.equal(otherIp.status, 201);

    const now = new Date();
    const monthKey = `${now.getFullYear()}-${String(
      now.getMonth() + 1,
    ).padStart(2, '0')}`;

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const quotas = db
        .prepare(`
          SELECT ip_hash AS ipHash, month_key AS monthKey, user_id AS userId
          FROM registration_ips
          WHERE month_key = ?
        `)
        .all(monthKey);
      assert.equal(quotas.length, 4);
      for (const quota of quotas) {
        assert.match(quota.ipHash, /^[0-9a-f]{64}$/);
        assert.equal(quota.ipHash.includes('203.0.113'), false);
      }

      const dave = db
        .prepare('SELECT COUNT(*) AS count FROM users WHERE username_key = ?')
        .get('dave');
      assert.equal(Number(dave.count), 0);
    } finally {
      db.close();
    }

    const me = await request('/api/me', {
      cookie: extractSessionCookie(first.response),
    });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.username, 'Carol');
  });

  await t.test('拒绝跨站 POST 和非 JSON 请求', async () => {
    const badOrigin = await request('/api/messages', {
      method: 'POST',
      cookie: bobCookie,
      body: { text: '来自恶意站点' },
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(badOrigin.status, 403);

    const crossSite = await request('/api/messages', {
      method: 'POST',
      cookie: bobCookie,
      body: { text: '跨站请求' },
      headers: { 'Sec-Fetch-Site': 'cross-site' },
    });
    assert.equal(crossSite.status, 403);

    const wrongContentType = await request('/api/messages', {
      method: 'POST',
      cookie: bobCookie,
      body: { text: '不是 JSON 内容类型' },
      headers: { 'Content-Type': 'text/plain' },
    });
    assert.equal(wrongContentType.status, 415);

    const me = await request('/api/me', { cookie: bobCookie });
    assert.equal(me.status, 200);
  });

  await t.test('上传的图片会自动清除 EXIF 等元数据', async () => {
    const exifPayload = Buffer.concat([
      Buffer.from('Exif\0\0', 'latin1'),
      Buffer.from('GPS 31.2304N 121.4737E\u0000Camera X100', 'latin1'),
    ]);
    const app1 = Buffer.from([0xff, 0xe1, 0, 0]);
    app1.writeUInt16BE(exifPayload.length + 2, 2);
    const withExif = Buffer.concat([
      JPEG_BYTES.subarray(0, 2),
      app1,
      exifPayload,
      JPEG_BYTES.subarray(2),
    ]);
    assert.ok(withExif.includes(Buffer.from('Exif', 'latin1')));

    const uploaded = await request('/api/messages', {
      method: 'POST',
      cookie: bobCookie,
      body: {
        text: '带 EXIF 的照片',
        image: {
          dataUrl: `data:image/jpeg;base64,${withExif.toString('base64')}`,
        },
      },
    });
    assert.equal(uploaded.status, 201);

    const image = uploaded.json.message.image;
    assert.equal(image.mimeType, 'image/jpeg');
    assert.equal(image.byteSize, JPEG_BYTES.length);
    assert.ok(image.byteSize < withExif.length);

    const media = await fetch(base + image.url, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(media.status, 200);
    const stored = Buffer.from(await media.arrayBuffer());
    const text = stored.toString('latin1');
    assert.equal(text.includes('Exif'), false, '不应保存 EXIF 段');
    assert.equal(text.includes('GPS'), false, '不应保存定位信息');
    assert.equal(text.includes('Camera X100'), false);
    assert.deepEqual(stored, JPEG_BYTES);

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db
        .prepare('SELECT data FROM images WHERE id = ?')
        .get(image.url.slice('/media/'.length));
      const blob = Buffer.from(row.data);
      assert.equal(blob.subarray(0, 4).toString('latin1'), 'ENC1');
      assert.equal(blob.length, JPEG_BYTES.length + 32);
      assert.equal(blob.includes(Buffer.from('Exif', 'latin1')), false);
    } finally {
      db.close();
    }
  });

  await t.test('SSE 实时推送', async () => {
    const controller = new AbortController();
    let reader;

    try {
      const response = await fetch(`${base}/api/stream`, {
        headers: { Cookie: aliceCookie },
        signal: controller.signal,
      });
      assert.equal(response.status, 200);
      assert.match(
        response.headers.get('content-type') ?? '',
        /text\/event-stream/,
      );

      reader = new SseReader(response.body);
      const snapshot = await reader.next((event) => event.event === 'snapshot');
      assert.ok(Array.isArray(snapshot.data.messages));
      assert.ok(
        snapshot.data.messages.some(
          (message) => message.image?.mimeType === 'image/png',
        ),
      );

      const presence = await reader.next((event) => event.event === 'presence');
      assert.equal(presence.data.online, 1);

      const sent = await request('/api/messages', {
        method: 'POST',
        cookie: bobCookie,
        body: { text: '来自 Bob 的实时消息' },
      });
      assert.equal(sent.status, 201);

      const chat = await reader.next(
        (event) =>
          event.event === 'chat' &&
          event.data.body === '来自 Bob 的实时消息',
      );
      assert.equal(chat.data.username, 'Bob');
      assert.equal(chat.data.userId, sent.json.message.userId);
    } finally {
      reader?.close();
      controller.abort();
    }
  });
});

// 链接预览：数据库层加密存储 + 解密回读。
test('消息正文带预览时，预览加密落库并可解密回读', async () => {
  const inserted = app.db.insertMessage({
    userId: 1,
    username: 'Alice',
    body: '看这个 https://example.com',
    preview: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      title: 'Example Domain',
      description: '一个示例网站',
    },
  });
  assert.equal(inserted.preview.title, 'Example Domain');

  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const row = db
      .prepare('SELECT preview FROM messages WHERE id = ?')
      .get(inserted.id);
    assert.ok(row.preview.startsWith('enc1:'), '预览应以加密文本存储');
    assert.equal(row.preview.includes('Example Domain'), false);
  } finally {
    db.close();
  }

  const recent = app.db.getRecentMessages(50);
  const found = recent.find((message) => message.id === inserted.id);
  assert.ok(found);
  assert.equal(found.preview.title, 'Example Domain');
  assert.equal(found.preview.url, 'https://example.com/');
  assert.equal(found.preview.description, '一个示例网站');
});
