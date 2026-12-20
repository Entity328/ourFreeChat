import { createHmac } from 'node:crypto';
import net from 'node:net';

/**
 * 把请求里的 IP 文本归一化：
 * - 去掉 IPv4-mapped IPv6 前缀（::ffff:1.2.3.4 → 1.2.3.4）
 * - 去掉 IPv6 的 zone id（fe80::1%eth0 → fe80::1）
 * - 统一小写，非法值返回 null
 */
export function normalizeIp(value) {
  if (typeof value !== 'string') return null;

  let ip = value.trim();
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) ip = mapped;
  }

  const zoneIndex = ip.indexOf('%');
  if (zoneIndex !== -1) ip = ip.slice(0, zoneIndex);

  if (net.isIP(ip) === 0) return null;
  return ip.toLowerCase();
}

/**
 * 用于“每 IP 每月一次”的配额键。
 *
 * IPv6 客户端通常可以随意更换接口地址（隐私地址），按单个地址限制几乎无效，
 * 因此把同一个 /64 网段视为同一个 IP；这也与 IPv4 NAT 下多台设备共用一个
 * 公网地址的实际情况一致。
 */
export function ipQuotaKey(value) {
  const ip = normalizeIp(value) ?? String(value);
  if (net.isIPv4(ip)) return `v4:${ip}`;
  if (!net.isIPv6(ip)) return `text:${ip}`;
  return `v6:${ipv6Prefix64(ip)}`;
}

function ipv6Prefix64(ip) {
  const [headPart = '', tailPart = ''] = ip.split('::');
  const head = headPart ? headPart.split(':') : [];
  const tail = tailPart ? tailPart.split(':') : [];
  const groups = [
    ...head,
    ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'),
    ...tail,
  ];

  return `${groups
    .slice(0, 4)
    .map((group) => parseInt(group, 16).toString(16))
    .join(':')}::/64`;
}

/**
 * 从请求中取出客户端 IP。
 *
 * 默认只信任 TCP 连接的对端地址，不解析任何请求头：否则任何人都可以伪造
 * X-Forwarded-For 来绕过限流。只有明确位于可信反向代理之后时，才可开启
 * trustProxy；此时优先使用 Cloudflare 的 CF-Connecting-IP。
 */
export function resolveClientIp(req, { trustProxy = false } = {}) {
  if (trustProxy) {
    const cloudflareIp = normalizeIp(req.headers['cf-connecting-ip']);
    if (cloudflareIp) return cloudflareIp;

    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string') {
      const firstHop = normalizeIp(forwarded.split(',')[0]);
      if (firstHop) return firstHop;
    }
  }

  return normalizeIp(req.socket.remoteAddress) ?? 'unknown';
}

/**
 * 只把 IP 的 HMAC 摘要写入数据库，避免明文保存访问者地址。
 * 密钥由调用方提供（首次启动时随机生成并保存在数据库内）。
 */
export function hashClientIp(ip, secret) {
  return createHmac('sha256', secret).update(ip).digest('hex');
}
