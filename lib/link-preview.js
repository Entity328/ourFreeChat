/**
 * 链接预览：从消息文本里找出首个 URL，通过 VeilProx 代理抓取目标页面，
 * 提取 <title> 与 meta description，安全地展示在消息里。
 *
 * - 只取纯文本，绝不执行源站脚本 / 加载源站资源
 * - 只信任 <title>、<meta name="description"> 与 og: 标题/描述
 * - 输出由前端用 textContent 渲染，杜绝 HTML 注入
 */

import { veilproxConnect } from './veilprox.js';

const MAX_PREVIEW_BODY = 64 * 1024; // 只解析前 64 KB HTML
const FETCH_TIMEOUT_MS = 8000;
const MAX_TITLE = 120;
const MAX_DESCRIPTION = 300;

// 只接受 http/https；排除本地/回环/内网，避免 SSRF。
const DISALLOWED_HOST_RE =
  /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.|::1$|localhost$|\[?::ffff:)/i;

const URL_RE = /https?:\/\/[^\s<>"']+/i;

/** 从文本里提取候选 URL；多个时取第一个。 */
export function extractUrl(text) {
  const match = URL_RE.exec(text);
  if (!match) return null;
  try {
    const url = new URL(match[0]);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return url;
  } catch {
    return null;
  }
}

/** 校验目标地址，返回可抓取的 URL；不合规（内网等）返回 null。 */
export function sanitizeTargetUrl(url) {
  const hostname = url.hostname.toLowerCase();
  if (DISALLOWED_HOST_RE.test(hostname)) return null;
  // 拒绝带用户名密码的 URL
  if (url.username || url.password) return null;
  return url;
}

function cleanText(value, maxLength) {
  if (typeof value !== 'string') return null;
  const text = value
    .replace(/\u0000/g, '')
    .replace(/[\t\r\n ]+/g, ' ')
    .trim();
  if (text.length === 0) return null;
  return text.slice(0, maxLength);
}

function decodeEntities(value) {
  if (typeof value !== 'string') return value;
  return value
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => {
      const code = Number.parseInt(h, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : '';
    })
    .replace(/&#(\d+);/gi, (_, d) => {
      const code = Number.parseInt(d, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : '';
    });
}

/** 从 HTML 里提取标题与描述。优先 og:title / og:description。 */
export function parseHtmlPreview(html) {
  if (typeof html !== 'string' || html.length === 0) return null;

  let ogTitle = '';
  let ogDescription = '';
  let titleTag = '';
  let metaDescription = '';

  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (titleMatch) titleTag = decodeEntities(titleMatch[1]);

  const metaRe = /<meta[^>]*>/gi;
  let match;
  while ((match = metaRe.exec(html)) !== null) {
    const tag = match[0];
    const name =
      /name=["']([^"']+)["']/i.exec(tag)?.[1] ??
      /property=["']([^"']+)["']/i.exec(tag)?.[1] ??
      '';
    const content = /content=["']([^"']*)["']/i.exec(tag)?.[1] ?? '';
    const key = name.trim().toLowerCase();

    if (key === 'og:title' && !ogTitle) ogTitle = decodeEntities(content);
    else if (key === 'og:description' && !ogDescription) {
      ogDescription = decodeEntities(content);
    } else if (key === 'description' && !metaDescription) {
      metaDescription = decodeEntities(content);
    }
  }

  const title =
    cleanText(ogTitle, MAX_TITLE) ||
    cleanText(titleTag, MAX_TITLE) ||
    '无标题';
  const description =
    cleanText(ogDescription, MAX_DESCRIPTION) ||
    cleanText(metaDescription, MAX_DESCRIPTION);

  return {
    title,
    description: description || null,
  };
}

/** 是否需要尝试预览：文本里含 http(s) URL。 */
export function messageHasUrl(text) {
  return typeof text === 'string' && URL_RE.test(text);
}

/**
 * 代理连接池：复用一条 VeilProx 会话（服务端一问一答、串行）。
 * 连接失败时丢弃并下次重连。
 */
export function createPreviewer(options = {}) {
  const {
    server,
    serverID,
    keyHex,
    insecure = true,
    enabled = Boolean(server && keyHex),
  } = options;

  let session = null;
  let connecting = null;

  async function getSession() {
    if (session) return session;
    if (connecting) return connecting;
    connecting = veilproxConnect({
      server,
      serverID,
      keyHex,
      insecure,
      timeoutMs: FETCH_TIMEOUT_MS,
    })
      .then((s) => {
        session = s;
        connecting = null;
        return s;
      })
      .catch((error) => {
        connecting = null;
        throw error;
      });
    return connecting;
  }

  return {
    enabled,

    /** 抓取 URL 并返回 { url, finalUrl, title, description }；失败返回 null。 */
    async preview(url) {
      if (!enabled) return null;

      const target = sanitizeTargetUrl(url);
      if (!target) return null;

      const timeout = new Promise((_, reject) => {
        setTimeout(() => reject(new Error('预览超时')), FETCH_TIMEOUT_MS);
      });

      const attempt = (async () => {
        const vp = await getSession();

        // 服务端套壳后无法解析源站 title，因此始终用裸透传抓取 HTML。
        const raw = await vp.fetch(target.href, { wrapped: false });
        if (raw.status < 200 || raw.status >= 300) return null;

        const html = raw.data ? raw.data.toString('utf8') : '';
        const meta = parseHtmlPreview(html.slice(0, MAX_PREVIEW_BODY));
        if (!meta) return null;

        return {
          url: target.href,
          finalUrl: raw.finalUrl || target.href,
          title: meta.title,
          description: meta.description,
        };
      })();

      try {
        return await Promise.race([attempt, timeout]);
      } catch {
        // 抓取/解析失败或超时，静默丢弃；连接随后失效也会在下次重连。
        if (session) {
          try {
            session.close();
          } catch {
            // 忽略
          }
          session = null;
        }
        return null;
      }
    },

    close() {
      if (session) {
        try {
          session.close();
        } catch {
          // 忽略
        }
        session = null;
      }
    },
  };
}
