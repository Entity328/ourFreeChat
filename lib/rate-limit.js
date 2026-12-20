/**
 * 极简的内存固定窗口限流器。
 * 适用于单进程部署；多实例部署时应换成 Redis 等共享存储。
 */
export function createFixedWindowRateLimiter({ limit, windowMs }) {
  const buckets = new Map();

  function check(key, now = Date.now()) {
    let bucket = buckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }

    bucket.count += 1;
    if (bucket.count > limit) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
      };
    }

    return { allowed: true, remaining: limit - bucket.count };
  }

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) buckets.delete(key);
    }
  }, Math.min(windowMs, 60_000));
  cleanupTimer.unref?.();

  return {
    check,
    stop() {
      clearInterval(cleanupTimer);
    },
  };
}
