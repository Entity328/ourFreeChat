<?php

declare(strict_types=1);

/**
 * 客户端 IP 归一化、代理头解析、IP 配额键与 HMAC 摘要。
 * 与原 lib/client-ip.js 等价。
 */

/**
 * 把请求里的 IP 文本归一化：
 * - 去掉 IPv4-mapped IPv6 前缀（::ffff:1.2.3.4 → 1.2.3.4）
 * - 去掉 IPv6 的 zone id（fe80::1%eth0 → fe80::1）
 * - 统一小写，非法值返回 null
 */
function normalizeIp(mixed $value): ?string
{
    if (!is_string($value)) {
        return null;
    }

    $ip = trim($value);
    if (str_starts_with($ip, '::ffff:')) {
        $mapped = substr($ip, strlen('::ffff:'));
        if (filter_var($mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = $mapped;
        }
    }

    $zoneIndex = strpos($ip, '%');
    if ($zoneIndex !== false) {
        $ip = substr($ip, 0, $zoneIndex);
    }

    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return null;
    }
    return strtolower($ip);
}

/**
 * 用于“每 IP 每月一次”的配额键。
 * IPv6 客户端可随意更换地址（隐私地址），把同一 /64 网段视为同一个 IP。
 */
function ipQuotaKey(mixed $value): string
{
    $ip = normalizeIp($value) ?? (is_string($value) ? $value : '');
    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return 'v4:' . $ip;
    }
    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return 'v6:' . ipv6Prefix64($ip);
    }
    return 'text:' . $ip;
}

/** 计算 IPv6 地址的 /64 前缀（压缩文本）。 */
function ipv6Prefix64(string $ip): string
{
    $groups = unpackIPv6($ip);
    $compact = [];
    foreach (array_slice($groups, 0, 4) as $g) {
        $compact[] = dechex($g);
    }
    return implode(':', $compact) . '::/64';
}

/** 把 IPv6 字符串解析成 8 个整数组的数组。 */
function unpackIPv6(string $ip): array
{
    $hex = inet_pton($ip);
    if ($hex === false || strlen($hex) !== 16) {
        return array_fill(0, 8, 0);
    }
    $groups = [];
    for ($i = 0; $i < 16; $i += 2) {
        $groups[] = (ord($hex[$i]) << 8) | ord($hex[$i + 1]);
    }
    return $groups;
}

/**
 * 从请求里取出客户端 IP。
 *
 * 默认只信任对端地址，不解析任何请求头。只有明确位于可信反向代理之后
 * 才开启 trustProxy；此时优先使用 Cloudflare 的 CF-Connecting-IP。
 *
 * @param array<string,mixed> $server PHP $_SERVER
 */
function resolveClientIp(array $server, bool $trustProxy = false): string
{
    if ($trustProxy) {
        $cf = normalizeIp($server['HTTP_CF_CONNECTING_IP'] ?? null);
        if ($cf) {
            return $cf;
        }

        $forwarded = $server['HTTP_X_FORWARDED_FOR'] ?? null;
        if (is_string($forwarded) && $forwarded !== '') {
            $firstHop = normalizeIp(trim(explode(',', $forwarded)[0]));
            if ($firstHop) {
                return $firstHop;
            }
        }
    }

    return normalizeIp($server['REMOTE_ADDR'] ?? null) ?? 'unknown';
}

/**
 * 只把 IP 的 HMAC 摘要写入数据库，避免明文保存访问者地址。
 * 密钥由调用方提供（自动生成并存在 app_settings）。
 */
function hashClientIp(string $ip, string $secret): string
{
    return hash_hmac('sha256', $ip, $secret);
}
