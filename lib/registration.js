export const DEFAULT_MONTHLY_LIMIT = 1;

/**
 * 自然月键，例如 2026-12。
 * 使用服务端本地时区：每月 1 日 00:00 重置配额。
 */
export function registrationMonthKey(now = Date.now()) {
  const date = new Date(now);
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}`;
}

/** 距离下个自然月开始的秒数，用于 429 响应的 Retry-After。 */
export function secondsUntilNextMonth(now = Date.now()) {
  const date = new Date(now);
  const nextMonth = new Date(date.getFullYear(), date.getMonth() + 1, 1);
  return Math.max(1, Math.ceil((nextMonth.getTime() - now) / 1000));
}

/** 解析 REGISTER_PER_IP_PER_MONTH；默认每个 IP 每月 1 个账号。 */
export function parseRegistrationLimit(value = DEFAULT_MONTHLY_LIMIT) {
  if (value === undefined || value === null || value === '') {
    return DEFAULT_MONTHLY_LIMIT;
  }

  const limit = Number(value);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    throw new Error('REGISTER_PER_IP_PER_MONTH 必须是 1–100 之间的整数');
  }
  return limit;
}
