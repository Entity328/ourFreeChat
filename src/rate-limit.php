<?php

declare(strict_types=1);

/**
 * 极简的内存固定窗口限流器。
 *
 * 注意：PHP-FPM 通常有多个 worker 进程，进程内数组按进程隔离，
 * 不跨 worker 共享。适合“近似防护”；更严格应把桶存进共享存储。
 */

/**
 * 创建一个固定窗口限流器，返回 ['check' => closure]。
 * check(key) 返回 ['allowed'=>bool,'remaining'=>int|null,'retryAfterSeconds'=>int|null]。
 */
function createFixedWindowRateLimiter(int $limit, int $windowMs): array
{
    $buckets = [];

    $check = function (string $key, ?int $nowMs = null) use ($limit, $windowMs, &$buckets): array {
        $nowMs = $nowMs ?? nowMs();

        if (!isset($buckets[$key]) || $nowMs >= $buckets[$key]['resetAt']) {
            $buckets[$key] = ['count' => 0, 'resetAt' => $nowMs + $windowMs];
        }

        $buckets[$key]['count']++;

        if ($buckets[$key]['count'] > $limit) {
            return [
                'allowed' => false,
                'remaining' => null,
                'retryAfterSeconds' => max(1, (int) ceil(($buckets[$key]['resetAt'] - $nowMs) / 1000)),
            ];
        }

        return [
            'allowed' => true,
            'remaining' => $limit - $buckets[$key]['count'],
            'retryAfterSeconds' => null,
        ];
    };

    return ['check' => $check];
}
