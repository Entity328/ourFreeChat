<?php

declare(strict_types=1);

/**
 * 应用配置。从环境变量读取，全部有默认值。
 *
 * 变量（与原 Node 版一致）：
 *   DB_DSN / DB_USER / DB_PASS   MySQL 连接
 *   COOKIE_SECURE=1              Cookie 增加 Secure
 *   TRUST_PROXY=1                信任反向代理转发头
 *   REGISTER_PER_IP_PER_MONTH    每 IP 每自然月注册上限（1–100，默认 1）
 *   CHAT_KEY_FILE                内容加密密钥文件路径
 *   IP_HASH_SECRET               计算 IP 摘要的 HMAC 密钥（至少 16 字符；缺省存库）
 *   ADMIN_USERNAME / ADMIN_PASSWORD / ADMIN_RESET_PASSWORD   管理员引导
 *   VEILPROX_SERVER / VEILPROX_KEY / VEILPROX_SNI / VEILPROX_INSECURE   链接预览
 */

function env(string $key, mixed $default = null): mixed
{
    $value = getenv($key);
    if ($value === false) {
        return $default;
    }
    return $value;
}

/** 读取配置。 */
function loadConfig(): array
{
    $baseDir = dirname(__DIR__);

    return [
        'baseDir' => $baseDir,
        'publicDir' => $baseDir . '/public',
        'db' => [
            'dsn' => (string) (env('DB_DSN') ?: 'mysql:host=127.0.0.1;dbname=chatroom_php;charset=utf8mb4'),
            'user' => (string) (env('DB_USER') ?: 'chatroom'),
            'pass' => (string) (env('DB_PASS') ?: ''),
        ],
        'cookieSecure' => env('COOKIE_SECURE') === '1',
        'trustProxy' => env('TRUST_PROXY') === '1',
        'registerMonthlyLimit' => parseRegistrationLimit(env('REGISTER_PER_IP_PER_MONTH')),
        'keyFile' => (string) (env('CHAT_KEY_FILE') ?: $baseDir . '/data/chat.key'),
        'ipHashSecret' => (string) (env('IP_HASH_SECRET') ?: ''),
        'adminUsername' => (string) (env('ADMIN_USERNAME') ?: ''),
        'adminPassword' => (string) (env('ADMIN_PASSWORD') ?: ''),
        'adminResetPassword' => env('ADMIN_RESET_PASSWORD') === '1',
        'veilprox' => [
            'server' => (string) (env('VEILPROX_SERVER') ?: ''),
            'sni' => (string) (env('VEILPROX_SNI') ?: ''),
            'key' => (string) (env('VEILPROX_KEY') ?: ''),
            'insecure' => env('VEILPROX_INSECURE') !== '0',
        ],
    ];
}
