<?php

declare(strict_types=1);

/**
 * 注册配额（自然月键、下月重置秒数、配额参数解析）。
 * 与原 lib/registration.js 等价。使用服务端本地时区。
 */

const DEFAULT_MONTHLY_LIMIT = 1;

/**
 * 自然月键，例如 2026-12。使用服务端本地时区：
 * 每月 1 日 00:00 重置配额。
 */
function registrationMonthKey(?int $nowMs = null): string
{
    $ts = $nowMs ?? nowMs();
    return date('Y-m', (int) floor($ts / 1000));
}

/** 距离下个自然月开始的秒数，用于 429 响应的 Retry-After。 */
function secondsUntilNextMonth(?int $nowMs = null): int
{
    $nowMs = $nowMs ?? nowMs();
    $sec = (int) floor($nowMs / 1000);
    $nextMonthStart = strtotime('first day of next month 00:00:00', $sec);
    if ($nextMonthStart === false) {
        return 1;
    }
    return max(1, (int) ceil($nextMonthStart - $sec));
}

/** 解析 REGISTER_PER_IP_PER_MONTH；默认每个 IP 每月 1 个账号。 */
function parseRegistrationLimit(mixed $value = DEFAULT_MONTHLY_LIMIT): int
{
    if ($value === null || $value === '') {
        return DEFAULT_MONTHLY_LIMIT;
    }

    if (is_int($value)) {
        $limit = $value;
    } elseif (is_string($value) && preg_match('/^[0-9]+$/', $value)) {
        $limit = (int) $value;
    } else {
        $limit = NAN;
    }

    if (!is_int($limit) || $limit < 1 || $limit > 100) {
        throw new InvalidArgumentException('REGISTER_PER_IP_PER_MONTH 必须是 1–100 之间的整数');
    }
    return $limit;
}

/** 返回当前 Unix 毫秒时间戳。 */
function nowMs(): int
{
    return (int) floor(microtime(true) * 1000);
}
