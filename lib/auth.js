import {
  createHash,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);

// scrypt 参数：内存约 32 MiB，单次计算约几十到一百多毫秒。
export const SCRYPT_PARAMS = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 64 * 1024 * 1024,
});

/**
 * 使用每个用户独立的随机盐计算 scrypt 哈希。
 * 返回格式：scrypt$N=32768,r=8,p=1$<salt_b64url>$<hash_b64url>
 * 数据库里不保存明文密码。
 */
export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    maxmem: SCRYPT_PARAMS.maxmem,
  });

  return [
    'scrypt',
    `N=${SCRYPT_PARAMS.N},r=${SCRYPT_PARAMS.r},p=${SCRYPT_PARAMS.p}`,
    salt.toString('base64url'),
    derived.toString('base64url'),
  ].join('$');
}

const STORED_HASH_RE =
  /^scrypt\$N=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/;

/**
 * 校验密码。使用 timingSafeEqual，避免比较阶段泄露信息。
 * 参数或存储格式异常时一律返回 false。
 */
export async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') {
    return false;
  }

  const match = STORED_HASH_RE.exec(storedHash);
  if (!match) return false;

  const N = Number(match[1]);
  const r = Number(match[2]);
  const p = Number(match[3]);

  // 限制参数范围，防止被篡改的数据库记录触发超大的内存计算。
  if (
    !Number.isInteger(N) ||
    N < 2 ** 14 ||
    N > 2 ** 16 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > 16 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 4
  ) {
    return false;
  }

  const salt = Buffer.from(match[4], 'base64url');
  const expected = Buffer.from(match[5], 'base64url');
  if (salt.length < 8 || expected.length < 16) return false;

  try {
    const actual = await scrypt(password, salt, expected.length, {
      N,
      r,
      p,
      maxmem: Math.max(SCRYPT_PARAMS.maxmem, 128 * N * r + 1024 * 1024),
    });
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/** 生成随机会话令牌，只把它的 SHA-256 摘要存入数据库。 */
export function createSessionToken() {
  return randomBytes(32).toString('base64url');
}

export function hashSessionToken(token) {
  return createHash('sha256').update(token).digest('hex');
}
