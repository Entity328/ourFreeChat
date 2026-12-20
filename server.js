import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  createSessionToken,
  hashPassword,
  hashSessionToken,
  verifyPassword,
} from './lib/auth.js';
import {
  hashClientIp,
  ipQuotaKey,
  normalizeIp,
  resolveClientIp,
} from './lib/client-ip.js';
import {
  createContentCipher,
  destroyKeyFile,
  loadOrCreateKey,
} from './lib/content-crypto.js';
import { isUniqueConstraintError, openDatabase } from './lib/db.js';
import {
  imageExtension,
  MAX_IMAGE_DATA_URL_LENGTH,
  parseImageDataUrl,
} from './lib/image.js';
import { createPreviewer, extractUrl } from './lib/link-preview.js';
import { createFixedWindowRateLimiter } from './lib/rate-limit.js';
import {
  parseRegistrationLimit,
  registrationMonthKey,
  secondsUntilNextMonth,
} from './lib/registration.js';
import {
  normalizeMessage,
  parseUsername,
  passwordProblem,
} from './lib/validation.js';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const SESSION_COOKIE = 'sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_JSON_BYTES = 16 * 1024;
const MAX_CHAT_BODY_BYTES = MAX_IMAGE_DATA_URL_LENGTH + 64 * 1024;
const CHAT_HISTORY_LIMIT = 100;

const HTML_CSP = [
  "default-src 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "frame-src 'none'",
  "form-action 'self'",
  "script-src 'self'",
  "script-src-attr 'none'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self' blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'none'",
  "manifest-src 'none'",
  "trusted-types 'none'",
  "require-trusted-types-for 'script'",
].join('; ');

// 被封禁 IP 访问页面时返回的静态提示页；不含任何用户可控内容。
const BANNED_PAGE = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>访问受限</title></head>
<body>
<h1>访问受限</h1>
<p>该 IP 已被管理员封禁，如有疑问请联系管理员。</p>
</body>
</html>`;

class HttpError extends Error {
  constructor(status, message, headers = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.headers = headers;
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function redirect(res, location) {
  res.writeHead(302, {
    Location: location,
    'Content-Length': 0,
    'Cache-Control': 'no-store',
  });
  res.end();
}

function parseCookies(header) {
  const cookies = {};
  if (!header) return cookies;

  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const name = part.slice(0, index).trim();
    const rawValue = part.slice(index + 1).trim();
    try {
      cookies[name] = decodeURIComponent(rawValue);
    } catch {
      // 忽略格式错误的 Cookie
    }
  }
  return cookies;
}

function requestOriginIsAllowed(req) {
  // 现代浏览器会附带 Sec-Fetch-Site；跨站表单/脚本请求一律拒绝。
  const fetchSite = req.headers['sec-fetch-site'];
  if (
    typeof fetchSite === 'string' &&
    fetchSite !== 'same-origin' &&
    fetchSite !== 'none'
  ) {
    return false;
  }

  const origin = req.headers.origin;
  if (!origin) return true; // curl 等非浏览器客户端
  try {
    const parsed = new URL(origin);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.host === req.headers.host
    );
  } catch {
    return false;
  }
}

async function readJson(req, maxBytes = MAX_JSON_BYTES) {
  const contentType = String(req.headers['content-type'] ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();

  if (contentType !== 'application/json') {
    throw new HttpError(415, '请使用 application/json 提交数据');
  }

  const declaredLength = Number(req.headers['content-length']);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    throw new HttpError(413, '请求体过大');
  }

  const chunks = [];
  let total = 0;

  try {
    for await (const chunk of req) {
      total += chunk.length;
      if (total > maxBytes) {
        throw new HttpError(413, '请求体过大');
      }
      chunks.push(chunk);
    }
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, '读取请求失败');
  }

  if (chunks.length === 0) {
    throw new HttpError(400, '请求体不能为空');
  }

  let data;
  try {
    data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'JSON 格式不正确');
  }

  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new HttpError(400, '请求体必须是 JSON 对象');
  }

  return data;
}

function methodNotAllowed(allow) {
  return new HttpError(405, '请求方法不允许', { Allow: allow });
}

function setCommonHeaders(res) {
  res.setHeader('Content-Security-Policy', HTML_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()',
  );
}


export async function startServer(options = {}) {
  const port = options.port ?? Number(process.env.PORT ?? 3000);
  const host = options.host ?? process.env.HOST ?? '0.0.0.0';
  const dbPath =
    options.dbPath ??
    process.env.DB_PATH ??
    path.join(ROOT_DIR, 'data', 'chat.db');
  const cookieSecure =
    options.cookieSecure ?? process.env.COOKIE_SECURE === '1';
  const trustProxy = options.trustProxy ?? process.env.TRUST_PROXY === '1';
  const registerMonthlyLimit = parseRegistrationLimit(
    options.registerPerIpPerMonth ?? process.env.REGISTER_PER_IP_PER_MONTH,
  );
  const resolveIp =
    options.resolveClientIp ??
    ((req) => resolveClientIp(req, { trustProxy }));
  const keyFile =
    options.keyFile ??
    process.env.CHAT_KEY_FILE ??
    path.join(path.dirname(dbPath), 'chat.key');

  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error('PORT 必须是 0–65535 之间的整数');
  }

  const configuredIpSecret =
    options.ipHashSecret ?? process.env.IP_HASH_SECRET ?? '';
  if (configuredIpSecret && configuredIpSecret.length < 16) {
    throw new Error('IP_HASH_SECRET 至少需要 16 个字符');
  }

  // 密钥只在启动时加载/生成；清空聊天记录只会删除它，不会重新生成。
  const keyInfo = loadOrCreateKey(keyFile);
  let contentCipher = createContentCipher(keyInfo.key);
  keyInfo.key.fill(0); // 启动流程中不再保留密钥原文
  console.log(
    keyInfo.created
      ? `已生成聊天记录加密密钥：${keyFile}`
      : `已加载聊天记录加密密钥：${keyFile}`,
  );

  const db = openDatabase(dbPath, { cipher: contentCipher });
  db.purgeExpiredSessions();

  // 链接预览（经 VeilProx 代理抓取）。未配置则禁用。
  const previewer = createPreviewer({
    server:
      options.veilproxServer ?? process.env.VEILPROX_SERVER ?? '',
    serverID:
      options.veilproxSni ?? process.env.VEILPROX_SNI ?? '',
    keyHex:
      options.veilproxKey ?? process.env.VEILPROX_KEY ?? '',
    insecure:
      options.veilproxInsecure ??
      (process.env.VEILPROX_INSECURE === '1' ||
        process.env.VEILPROX_INSECURE === undefined),
  });
  if (previewer.enabled) {
    console.log(
      `链接预览已启用，经 VeilProx 代理抓取：${
        options.veilproxServer ?? process.env.VEILPROX_SERVER ?? ''
      }`,
    );
  }

  const migrated = db.encryptExistingContent(contentCipher);
  if (migrated.messages > 0 || migrated.images > 0) {
    db.compact();
    console.log(
      `已把 ${migrated.messages} 条消息、${migrated.images} 张图片迁移为加密存储`,
    );
  }

  const keyCheck = db.checkContentKey();
  if (!keyCheck.ok) {
    console.warn(
      `警告：当前密钥无法解密 ${keyCheck.encrypted} 条历史消息，密钥文件可能与数据库不匹配`,
    );
  }

  const ipHashSecret =
    configuredIpSecret ||
    db.getOrCreateSetting('ip_hash_secret', () =>
      randomBytes(32).toString('hex'),
    );
  db.purgeOldRegistrations(registrationMonthKey());

  await bootstrapAdmin();

  // 用于不存在用户时也执行一次同等代价的哈希，降低用户名枚举的时间差异。
  const dummyPasswordHash = await hashPassword(
    randomBytes(24).toString('base64url'),
  );

  // 真正的注册规则是“每 IP 每自然月一个账号”，由数据库持久化保证；
  // 这个内存限流器只负责限制短时间内的重复尝试，避免被大量请求消耗 scrypt 算力。
  const registerLimiter = createFixedWindowRateLimiter({
    limit: 10,
    windowMs: 60 * 60 * 1000,
  });
  const loginLimiter = createFixedWindowRateLimiter({
    limit: 12,
    windowMs: 10 * 60 * 1000,
  });
  const loginIpLimiter = createFixedWindowRateLimiter({
    limit: 60,
    windowMs: 10 * 60 * 1000,
  });
  const messageLimiter = createFixedWindowRateLimiter({
    limit: 8,
    windowMs: 5 * 1000,
  });
  const imageLimiter = createFixedWindowRateLimiter({
    limit: 10,
    windowMs: 60 * 1000,
  });

  const sseClients = new Set();

  async function bootstrapAdmin() {
    const rawUsername = options.adminUsername ?? process.env.ADMIN_USERNAME ?? '';
    const rawPassword = options.adminPassword ?? process.env.ADMIN_PASSWORD ?? '';
    const resetPassword =
      options.resetAdminPassword ?? process.env.ADMIN_RESET_PASSWORD === '1';

    if (!rawUsername && !rawPassword) return;
    if (!rawUsername) {
      throw new Error('设置 ADMIN_PASSWORD 时必须同时设置 ADMIN_USERNAME');
    }

    const identity = parseUsername(rawUsername);
    if (!identity.ok) {
      throw new Error(`ADMIN_USERNAME 无效：${identity.error}`);
    }

    const existing = db.findUserByKey(identity.usernameKey);

    // 只给用户名时用来把已有账号提升为管理员，不修改密码。
    if (!existing && !rawPassword) {
      throw new Error('创建管理员需要同时设置 ADMIN_PASSWORD');
    }

    if (rawPassword) {
      const passwordError = passwordProblem(rawPassword);
      if (passwordError) {
        throw new Error(`ADMIN_PASSWORD 无效：${passwordError}`);
      }
    }

    const passwordHash =
      (!existing || resetPassword) && rawPassword
        ? await hashPassword(rawPassword)
        : null;

    if (!existing) {
      db.createAdminUser({
        username: identity.username,
        usernameKey: identity.usernameKey,
        passwordHash,
      });
      console.log(`已创建管理员账号：${identity.username}`);
      return;
    }

    if (!existing.isAdmin) {
      db.setUserAdmin(existing.id, true);
      console.log(`已将账号 ${existing.username} 提升为管理员`);
    }
    if (passwordHash) {
      db.updateUserPassword(existing.id, passwordHash);
      db.deleteUserSessions(existing.id);
      console.log(`已重置管理员 ${existing.username} 的密码`);
    }
  }

  function setSessionCookie(res, token) {
    const secureFlag = cookieSecure ? '; Secure' : '';
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(
        SESSION_TTL_MS / 1000,
      )}${secureFlag}`,
    );
  }

  function clearSessionCookie(res) {
    const secureFlag = cookieSecure ? '; Secure' : '';
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`,
    );
  }

  function issueSession(userId) {
    const token = createSessionToken();
    const now = Date.now();
    db.createSession({
      tokenHash: hashSessionToken(token),
      userId,
      createdAt: now,
      expiresAt: now + SESSION_TTL_MS,
    });
    return token;
  }

  function getSession(req) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE];
    if (!token || token.length > 200) return null;

    const tokenHash = hashSessionToken(token);
    const row = db.findSession(tokenHash, Date.now());
    if (!row) return null;

    return {
      tokenHash,
      user: {
        id: Number(row.user.id),
        username: row.user.username,
        isAdmin: Boolean(row.user.isAdmin),
        isBanned: Boolean(row.user.isBanned),
        mutedUntil: Number(row.user.mutedUntil ?? 0),
      },
    };
  }

  /**
   * 需要登录的接口统一走这里：
   * 被删除的会话返回 401，被封禁的账号立即失效并返回 403。
   */
  function requireSession(req, { admin = false } = {}) {
    const session = getSession(req);
    if (!session) throw new HttpError(401, '未登录或登录已过期');

    if (session.user.isBanned) {
      db.deleteSession(session.tokenHash);
      throw new HttpError(403, '该账号已被管理员封禁');
    }

    if (admin && !session.user.isAdmin) {
      throw new HttpError(403, '需要管理员权限');
    }

    return session;
  }

  function muteError(user, now = Date.now()) {
    if (user.mutedUntil === -1) {
      return new HttpError(403, '你已被管理员永久禁言');
    }
    if (user.mutedUntil > now) {
      const minutes = Math.max(1, Math.ceil((user.mutedUntil - now) / 60000));
      return new HttpError(
        403,
        `你已被管理员禁言，约 ${minutes} 分钟后解除`,
      );
    }
    return null;
  }

  /** 页面路由使用的会话检查：被封禁的账号会被立即登出。 */
  function pageSession(req) {
    const session = getSession(req);
    if (!session) return null;
    if (session.user.isBanned) {
      db.deleteSession(session.tokenHash);
      return null;
    }
    return session;
  }

  function clientIp(req) {
    return resolveIp(req);
  }

  function ipBanKey(ip) {
    return hashClientIp(ipQuotaKey(ip), ipHashSecret);
  }

  function presence() {
    const users = [...new Set([...sseClients].map((client) => client.username))]
      .sort((a, b) => a.localeCompare(b, 'zh-CN'));
    return { online: users.length, users };
  }

  function writeSseEvent(res, event, data) {
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  }

  function broadcast(event, data) {
    if (sseClients.size === 0) return;

    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of [...sseClients]) {
      try {
        client.res.write(payload);
      } catch {
        removeSseClient(client, true);
      }
    }
  }

  function broadcastPresence() {
    broadcast('presence', presence());
  }

  function removeSseClient(client, silent = false) {
    if (!sseClients.delete(client)) return;
    if (!silent) broadcastPresence();
  }

  /** 断开符合条件的 SSE 连接，并推一条说明原因的事件。 */
  function disconnectClients(predicate, event, data) {
    let removed = 0;
    for (const client of [...sseClients]) {
      if (!predicate(client)) continue;
      try {
        if (event) writeSseEvent(client.res, event, data);
      } catch {
        // 连接已断开，忽略
      }
      try {
        client.res.end();
      } catch {
        // 连接已断开，忽略
      }
      removeSseClient(client, true);
      removed += 1;
    }
    if (removed > 0) broadcastPresence();
    return removed;
  }

  async function servePage(res, filename) {
    const file = await fs.promises.readFile(path.join(PUBLIC_DIR, filename));
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': file.length,
      'Cache-Control': 'no-store',
    });
    res.end(file);
  }

  async function serveAsset(res, filename, contentType) {
    const file = await fs.promises.readFile(path.join(PUBLIC_DIR, filename));
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': file.length,
      'Cache-Control': 'no-cache',
    });
    res.end(file);
  }

  function registrationLimitError(now) {
    const message =
      registerMonthlyLimit === 1
        ? '该 IP 本月已注册过账号，每个 IP 每月只能注册 1 个账号'
        : `该 IP 本月注册次数已达上限（每月 ${registerMonthlyLimit} 个）`;

    return new HttpError(429, message, {
      'Retry-After': String(secondsUntilNextMonth(now)),
    });
  }

  async function handleRegister(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');

    const body = await readJson(req);
    const identity = parseUsername(body.username);
    if (!identity.ok) throw new HttpError(400, identity.error);

    const passwordError = passwordProblem(body.password);
    if (passwordError) throw new HttpError(400, passwordError);

    const ip = clientIp(req);
    const limited = registerLimiter.check(ip);
    if (!limited.allowed) {
      throw new HttpError(429, '注册过于频繁，请稍后再试', {
        'Retry-After': String(limited.retryAfterSeconds),
      });
    }

    const now = Date.now();
    const currentMonth = registrationMonthKey(now);
    const ipHash = hashClientIp(ipQuotaKey(ip), ipHashSecret);

    // 先做一次只读检查，配额已满时直接返回，不浪费 scrypt 计算。
    // 事务内的检查用于阻止并发注册绕过限制。
    if (
      db.countRegistrationsThisMonth(ipHash, currentMonth) >=
      registerMonthlyLimit
    ) {
      throw registrationLimitError(now);
    }

    const passwordHash = await hashPassword(body.password);

    let result;
    try {
      result = db.createUserWithRegistrationSlot({
        username: identity.username,
        usernameKey: identity.usernameKey,
        passwordHash,
        ipHash,
        monthKey: currentMonth,
        limit: registerMonthlyLimit,
        createdAt: now,
      });
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new HttpError(409, '该用户名已被使用');
      }
      throw error;
    }

    if (!result.created) throw registrationLimitError(now);
    const user = result.user;

    const token = issueSession(user.id);
    setSessionCookie(res, token);
    sendJson(res, 201, {
      message: '注册成功',
      user: { id: user.id, username: user.username },
    });
  }

  async function handleLogin(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');

    const body = await readJson(req);
    if (typeof body.username !== 'string' || typeof body.password !== 'string') {
      throw new HttpError(400, '请输入用户名和密码');
    }

    const identity = parseUsername(body.username);
    const inputPassword = body.password;
    const passwordIsValid = passwordProblem(inputPassword) === null;
    const inputUsernameKey = identity.ok
      ? identity.usernameKey
      : body.username.slice(0, 80).toLowerCase();
    const ip = clientIp(req);
    const limited = loginLimiter.check(`${ip}|${inputUsernameKey}`);
    const ipLimited = loginIpLimiter.check(ip);
    if (!limited.allowed || !ipLimited.allowed) {
      throw new HttpError(429, '登录尝试过于频繁，请稍后再试', {
        'Retry-After': String(
          Math.max(
            limited.allowed ? 0 : limited.retryAfterSeconds,
            ipLimited.allowed ? 0 : ipLimited.retryAfterSeconds,
          ),
        ),
      });
    }

    const user = identity.ok ? db.findUserByKey(identity.usernameKey) : null;
    const storedHash = user?.passwordHash ?? dummyPasswordHash;
    const passwordOk = await verifyPassword(
      passwordIsValid ? inputPassword : '',
      storedHash,
    );

    if (!identity.ok || !passwordIsValid || !user || !passwordOk) {
      throw new HttpError(401, '用户名或密码错误');
    }

    // 密码正确后才提示封禁状态，避免向他人泄露账号是否被封。
    if (user.isBanned) {
      throw new HttpError(403, '该账号已被管理员封禁');
    }

    const session = getSession(req);
    if (session) db.deleteSession(session.tokenHash);

    const token = issueSession(user.id);
    setSessionCookie(res, token);
    sendJson(res, 200, {
      message: '登录成功',
      user: { id: Number(user.id), username: user.username },
    });
  }

  async function handleLogout(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');

    const session = getSession(req);
    if (session) db.deleteSession(session.tokenHash);
    clearSessionCookie(res);
    sendJson(res, 200, { ok: true });
  }

  function handleMe(req, res) {
    if (req.method !== 'GET') throw methodNotAllowed('GET');
    const session = requireSession(req);
    sendJson(res, 200, { user: session.user });
  }

  async function handleMessages(req, res, url) {
    const session = requireSession(req);

    if (req.method === 'GET') {
      const afterParam = url.searchParams.get('after');
      let messages;

      if (afterParam !== null) {
        const afterId = Number(afterParam);
        if (!Number.isSafeInteger(afterId) || afterId < 0) {
          throw new HttpError(400, 'after 参数不正确');
        }
        messages = db.getMessagesAfter(afterId, 200);
      } else {
        messages = db.getRecentMessages(CHAT_HISTORY_LIMIT);
      }

      sendJson(res, 200, { messages });
      return;
    }

    if (req.method !== 'POST') {
      throw new HttpError(405, '请求方法不允许', { Allow: 'GET, POST' });
    }

    if (!contentCipher) {
      throw new HttpError(
        503,
        '聊天记录已清空，加密密钥已销毁；请重启服务后继续发送',
      );
    }

    // 在读取大请求体之前限流，避免大体积请求反复占用内存。
    const muted = muteError(session.user);
    if (muted) throw muted;

    const limited = messageLimiter.check(String(session.user.id));
    if (!limited.allowed) {
      throw new HttpError(429, '发送太快了，请稍后再试', {
        'Retry-After': String(limited.retryAfterSeconds),
      });
    }

    const body = await readJson(req, MAX_CHAT_BODY_BYTES);
    const hasImage = body.image !== undefined && body.image !== null;

    let text = '';
    if (body.text !== undefined && body.text !== null) {
      if (typeof body.text !== 'string') {
        throw new HttpError(400, '消息格式不正确');
      }
      const normalized = normalizeMessage(body.text);
      if (!normalized.ok && normalized.code !== 'empty') {
        throw new HttpError(400, normalized.error);
      }
      text = normalized.ok ? normalized.text : '';
    }

    // 链接预览：从消息文本里检测 URL，经 VeilProx 代理抓取标题/摘要。
    // 抓取失败或超时不阻塞发送，静默返回 null。
    let preview = null;
    if (text && previewer.enabled) {
      const url = extractUrl(text);
      if (url) {
        preview = await previewer.preview(url);
      }
    }

    let image = null;
    if (hasImage) {
      const imageLimited = imageLimiter.check(String(session.user.id));
      if (!imageLimited.allowed) {
        throw new HttpError(429, '发送图片过于频繁，请稍后再试', {
          'Retry-After': String(imageLimited.retryAfterSeconds),
        });
      }

      if (
        typeof body.image !== 'object' ||
        Array.isArray(body.image) ||
        typeof body.image.dataUrl !== 'string'
      ) {
        throw new HttpError(400, '图片数据格式不正确');
      }

      const parsedImage = parseImageDataUrl(body.image.dataUrl);
      if (!parsedImage.ok) {
        throw new HttpError(400, parsedImage.error);
      }

      image = {
        ...parsedImage.image,
        id: randomBytes(16).toString('base64url'),
      };
    }

    if (!text && !image) {
      throw new HttpError(400, '消息不能为空');
    }

    const message = db.insertMessage({
      userId: session.user.id,
      username: session.user.username,
      body: text,
      image,
      preview,
    });

    broadcast('chat', message);
    sendJson(res, 201, { message });
  }

  async function handleMedia(req, res, pathname) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      throw methodNotAllowed('GET, HEAD');
    }

    requireSession(req);

    const imageId = pathname.slice('/media/'.length);    if (!/^[A-Za-z0-9_-]{22}$/.test(imageId)) {
      throw new HttpError(404, '图片不存在');
    }

    const image = db.getImageById(imageId);
    if (!image) throw new HttpError(404, '图片不存在');

    const extension = imageExtension(image.mimeType);
    if (!extension) throw new HttpError(404, '图片不存在');

    const data = Buffer.from(image.data);
    res.setHeader('Content-Type', image.mimeType);
    res.setHeader('Content-Length', String(data.length));
    res.setHeader('Cache-Control', 'private, max-age=31536000, immutable');
    res.setHeader('ETag', `"${image.id}"`);
    res.setHeader(
      'Content-Disposition',
      `inline; filename="${image.id}.${extension}"`,
    );
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; sandbox",
    );

    if (req.method === 'HEAD') {
      res.writeHead(200);
      res.end();
      return;
    }

    res.writeHead(200);
    res.end(data);
  }

  function handleSse(req, res) {
    if (req.method !== 'GET') throw methodNotAllowed('GET');

    const session = requireSession(req);

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write('retry: 3000\n\n');

    const client = {
      res,
      userId: session.user.id,
      username: session.user.username,
      ipKey: ipQuotaKey(clientIp(req)),
    };

    // 同步完成“读取快照 + 注册客户端”，中间没有 await，
    // 因此不会漏掉快照与实时推送之间的消息。
    const snapshot = db.getRecentMessages(CHAT_HISTORY_LIMIT);
    sseClients.add(client);
    writeSseEvent(res, 'snapshot', { messages: snapshot });
    broadcastPresence();

    let closed = false;
    const onClose = () => {
      if (closed) return;
      closed = true;
      removeSseClient(client);
    };

    req.on('close', onClose);
    res.on('close', onClose);
  }

  function notifyUser(userId, event, data) {
    for (const client of sseClients) {
      if (client.userId !== userId) continue;
      try {
        writeSseEvent(client.res, event, data);
      } catch {
        // 连接已断开，忽略
      }
    }
  }

  function normalizeReason(value) {
    if (value === undefined || value === null || value === '') return null;
    if (typeof value !== 'string') {
      throw new HttpError(400, '理由格式不正确');
    }
    const reason = value.trim();
    if (reason.length === 0) return null;
    if (reason.length > 200) {
      throw new HttpError(400, '理由不能超过 200 个字符');
    }
    return reason;
  }

  function targetUser(body) {
    const userId = body?.userId;
    if (!Number.isSafeInteger(userId) || userId <= 0) {
      throw new HttpError(400, 'userId 不正确');
    }
    const user = db.findUserById(userId);
    if (!user) throw new HttpError(404, '用户不存在');
    return user;
  }

  function handleAdminOverview(req, res) {
    if (req.method !== 'GET') throw methodNotAllowed('GET');
    requireSession(req, { admin: true });

    sendJson(res, 200, {
      now: Date.now(),
      keyLoaded: Boolean(contentCipher),
      stats: db.getStats(),
      users: db.listUsers().map((user) => ({
        id: user.id,
        username: user.username,
        isAdmin: user.isAdmin,
        isBanned: user.isBanned,
        mutedUntil: user.mutedUntil,
        banReason: user.banReason,
        muteReason: user.muteReason,
        createdAt: user.createdAt,
      })),
      ipBans: db.listIpBans(),
    });
  }

  async function handleAdminBanUser(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    const admin = requireSession(req, { admin: true });
    const body = await readJson(req);
    const target = targetUser(body);

    if (target.id === admin.user.id) {
      throw new HttpError(400, '不能封禁自己');
    }
    if (target.isAdmin) {
      throw new HttpError(400, '不能封禁其他管理员账号');
    }

    const reason = normalizeReason(body.reason);
    db.setUserBan(target.id, true, reason);
    db.deleteUserSessions(target.id);
    disconnectClients((client) => client.userId === target.id, 'banned', {
      reason,
    });

    sendJson(res, 200, { ok: true });
  }

  async function handleAdminUnbanUser(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    requireSession(req, { admin: true });
    const body = await readJson(req);
    const target = targetUser(body);

    db.setUserBan(target.id, false, null);
    sendJson(res, 200, { ok: true });
  }

  async function handleAdminMuteUser(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    const admin = requireSession(req, { admin: true });
    const body = await readJson(req);
    const target = targetUser(body);

    if (target.id === admin.user.id) {
      throw new HttpError(400, '不能禁言自己');
    }
    if (target.isAdmin) {
      throw new HttpError(400, '不能禁言其他管理员账号');
    }

    const durationMinutes = Number(body.durationMinutes);
    if (
      !Number.isSafeInteger(durationMinutes) ||
      durationMinutes < 0 ||
      durationMinutes > 525_600
    ) {
      throw new HttpError(
        400,
        '禁言时长必须是 0（永久）或 1–525600 分钟',
      );
    }

    const reason = normalizeReason(body.reason);
    const mutedUntil =
      durationMinutes === 0 ? -1 : Date.now() + durationMinutes * 60 * 1000;

    db.setUserMute(target.id, mutedUntil, reason);
    notifyUser(target.id, 'muted', { mutedUntil, reason });

    sendJson(res, 200, { ok: true, mutedUntil });
  }

  async function handleAdminUnmuteUser(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    requireSession(req, { admin: true });
    const body = await readJson(req);
    const target = targetUser(body);

    db.setUserMute(target.id, 0, null);
    notifyUser(target.id, 'muted', { mutedUntil: 0, reason: null });
    sendJson(res, 200, { ok: true });
  }

  async function handleAdminBanIp(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    const admin = requireSession(req, { admin: true });
    const body = await readJson(req);

    const ip = normalizeIp(body.ip);
    if (!ip) throw new HttpError(400, 'IP 地址格式不正确');

    const key = ipQuotaKey(ip);
    if (key === ipQuotaKey(clientIp(req))) {
      throw new HttpError(400, '不能封禁自己当前使用的 IP');
    }

    const reason = normalizeReason(body.reason);
    db.upsertIpBan({
      ipHash: hashClientIp(key, ipHashSecret),
      ip,
      reason,
      createdBy: admin.user.id,
    });
    disconnectClients((client) => client.ipKey === key, 'banned', {
      reason: reason ?? '该 IP 已被管理员封禁',
    });

    sendJson(res, 200, { ok: true });
  }

  async function handleAdminUnbanIp(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    requireSession(req, { admin: true });
    const body = await readJson(req);

    const ip = normalizeIp(body.ip);
    if (!ip) throw new HttpError(400, 'IP 地址格式不正确');

    db.removeIpBan(hashClientIp(ipQuotaKey(ip), ipHashSecret));
    sendJson(res, 200, { ok: true });
  }

  /**
   * 清空聊天记录：删除全部消息与图片，然后销毁加密密钥。
   *
   * 内容本身是 AES-256-GCM 密文，密钥一旦删除，即使数据库、WAL 或备份里
   * 仍残留密文也无法解密。这里不做任何覆盖写入，因此不会增加磁盘磨损。
   *
   * 密钥只会在下次启动时重新生成，清空操作本身绝不生成新密钥。
   */
  async function clearChatHistory() {
    const counts = db.clearContent();

    // 先删数据、再销毁密钥，避免出现“密钥没了但数据还在”的中间状态。
    destroyKeyFile(keyFile);
    db.setCipher(null);
    contentCipher?.destroy();
    contentCipher = null;

    broadcast('clear', { at: Date.now() });

    return {
      messages: counts.messages,
      images: counts.images,
      keyDestroyed: true,
      requiresRestart: true,
    };
  }

  async function handleAdminClearHistory(req, res) {
    if (req.method !== 'POST') throw methodNotAllowed('POST');
    requireSession(req, { admin: true });
    const body = await readJson(req);

    if (body.confirm !== 'CLEAR') {
      throw new HttpError(400, '请输入 CLEAR 以确认清空聊天记录');
    }

    const result = await clearChatHistory();
    sendJson(res, 200, { ok: true, ...result });
  }

  async function handleRequest(req, res) {
    setCommonHeaders(res);

    const method = req.method ?? 'GET';
    let url;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      throw new HttpError(400, '请求地址不正确');
    }
    const pathname = url.pathname;

    if (method === 'POST' && !requestOriginIsAllowed(req)) {
      throw new HttpError(403, '非法请求来源');
    }

    const ip = clientIp(req);
    const ipBan = db.findIpBan(ipBanKey(ip));
    if (ipBan) {
      if (pathname.startsWith('/api/') || pathname.startsWith('/media/')) {
        throw new HttpError(
          403,
          ipBan.reason
            ? `该 IP 已被管理员封禁：${ipBan.reason}`
            : '该 IP 已被管理员封禁',
        );
      }

      res.writeHead(403, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(BANNED_PAGE);
      return;
    }

    if (method === 'GET' || method === 'HEAD') {
      if (pathname === '/' || pathname === '/index.html') {
        redirect(res, pageSession(req) ? '/chat' : '/login');
        return;
      }

      if (pathname === '/login') {
        if (pageSession(req)) {
          redirect(res, '/chat');
          return;
        }
        await servePage(res, 'login.html');
        return;
      }

      if (pathname === '/register') {
        if (pageSession(req)) {
          redirect(res, '/chat');
          return;
        }
        await servePage(res, 'register.html');
        return;
      }

      if (pathname === '/chat') {
        if (!pageSession(req)) {
          redirect(res, '/login');
          return;
        }
        await servePage(res, 'chat.html');
        return;
      }

      if (pathname === '/admin') {
        const session = pageSession(req);
        if (!session) {
          redirect(res, '/login');
          return;
        }
        if (!session.user.isAdmin) {
          redirect(res, '/chat');
          return;
        }
        await servePage(res, 'admin.html');
        return;
      }

      if (pathname.startsWith('/media/')) {
        await handleMedia(req, res, pathname);
        return;
      }

      if (pathname === '/style.css') {
        await serveAsset(res, 'style.css', 'text/css; charset=utf-8');
        return;
      }

      if (pathname === '/auth.js') {
        await serveAsset(res, 'auth.js', 'text/javascript; charset=utf-8');
        return;
      }

      if (pathname === '/chat.js') {
        await serveAsset(res, 'chat.js', 'text/javascript; charset=utf-8');
        return;
      }

      if (pathname === '/admin.js') {
        await serveAsset(res, 'admin.js', 'text/javascript; charset=utf-8');
        return;
      }

      if (pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }
    }

    if (pathname === '/api/register') {
      if (method === 'HEAD') throw methodNotAllowed('POST');
      await handleRegister(req, res);
      return;
    }

    if (pathname === '/api/login') {
      await handleLogin(req, res);
      return;
    }

    if (pathname === '/api/logout') {
      await handleLogout(req, res);
      return;
    }

    if (pathname === '/api/me') {
      handleMe(req, res);
      return;
    }

    if (pathname === '/api/messages') {
      await handleMessages(req, res, url);
      return;
    }

    if (pathname === '/api/stream') {
      handleSse(req, res);
      return;
    }

    if (pathname === '/api/admin/overview') {
      handleAdminOverview(req, res);
      return;
    }

    if (pathname === '/api/admin/ban-user') {
      await handleAdminBanUser(req, res);
      return;
    }

    if (pathname === '/api/admin/unban-user') {
      await handleAdminUnbanUser(req, res);
      return;
    }

    if (pathname === '/api/admin/mute-user') {
      await handleAdminMuteUser(req, res);
      return;
    }

    if (pathname === '/api/admin/unmute-user') {
      await handleAdminUnmuteUser(req, res);
      return;
    }

    if (pathname === '/api/admin/ban-ip') {
      await handleAdminBanIp(req, res);
      return;
    }

    if (pathname === '/api/admin/unban-ip') {
      await handleAdminUnbanIp(req, res);
      return;
    }

    if (pathname === '/api/admin/clear-history') {
      await handleAdminClearHistory(req, res);
      return;
    }

    if (pathname.startsWith('/api/')) {
      throw new HttpError(404, '接口不存在');
    }

    throw new HttpError(404, '页面不存在');
  }

  function handleError(error, req, res) {
    if (res.headersSent) {
      res.end();
      return;
    }

    if (error instanceof HttpError) {
      sendJson(res, error.status, { error: error.message }, error.headers);
      return;
    }

    console.error(`[${new Date().toISOString()}] ${req.method} ${req.url}`, error);
    sendJson(res, 500, { error: '服务器内部错误' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((error) => {
      handleError(error, req, res);
    });
  });

  await new Promise((resolve, reject) => {
    const onError = (error) => {
      server.off('listening', onListening);
      reject(error);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });

  const heartbeatTimer = setInterval(() => {
    for (const client of [...sseClients]) {
      try {
        client.res.write(': ping\n\n');
      } catch {
        removeSseClient(client, true);
      }
    }
  }, 25_000);
  heartbeatTimer.unref();

  const sessionCleanupTimer = setInterval(() => {
    try {
      db.purgeExpiredSessions();
      db.purgeOldRegistrations(registrationMonthKey());
    } catch (error) {
      console.error('清理过期会话失败:', error);
    }
  }, 60 * 60 * 1000);
  sessionCleanupTimer.unref();

  const address = server.address();
  const actualPort =
    address && typeof address === 'object' ? address.port : port;

  let closed = false;

  return {
    server,
    db,
    dbPath,
    keyFile,
    port: actualPort,
    host,
    registerMonthlyLimit,
    previewer,
    close: async () => {
      if (closed) return;
      closed = true;

      clearInterval(heartbeatTimer);
      clearInterval(sessionCleanupTimer);
      registerLimiter.stop();
      loginLimiter.stop();
      loginIpLimiter.stop();
      messageLimiter.stop();
      imageLimiter.stop();
      previewer.close();

      for (const client of [...sseClients]) {
        try {
          client.res.end();
        } catch {
          // 已断开的连接无需处理
        }
      }
      sseClients.clear();

      await new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });

      if (db) db.close();
    },
  };
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  try {
    const app = await startServer();
    console.log(`在线聊天室已启动：http://localhost:${app.port}`);
    console.log(`数据库：${app.dbPath}`);
    console.log(
      `注册限制：每个 IP 每个自然月最多 ${app.registerMonthlyLimit} 个账号`,
    );

    let shuttingDown = false;
    const shutdown = async (signal) => {
      if (shuttingDown) return;
      shuttingDown = true;
      console.log(`\n收到 ${signal}，正在关闭…`);
      await app.close();
      process.exit(0);
    };

    process.on('SIGINT', () => void shutdown('SIGINT'));
    process.on('SIGTERM', () => void shutdown('SIGTERM'));
  } catch (error) {
    console.error('聊天室启动失败：', error);
    process.exit(1);
  }
}
