<?php

declare(strict_types=1);

/**
 * 密码哈希与会话令牌。
 *
 * 密码使用 scrypt（sodium_crypto_pwhash_scryptsalsa208sha256，PHP 内置）：
 * 每个用户独立随机盐，输出格式：
 *   scrypt$N=524288,r=8,p=1$<salt_b64url>$<hash_b64url>
 * 数据库里不保存明文密码。
 *
 * 会话令牌：随机 32 字节 base64url，只把其 SHA-256 摘要存入数据库。
 */

/** scrypt 参数。PHP sodium 要求 opslimit >= 524288，因此用标准 interact 档。 */
const SCRYPT_N = 524288;   // opslimit（sodium 的 interact 档）
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

/** 返回 URL 安全的 base64url 编码（去填充），等价 Node 的 Buffer.toString('base64url')。 */
function b64url(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

/** 解码 URL 安全的 base64url 字符串。 */
function b64url_decode(string $data): ?string
{
    $value = strtr($data, '-_', '+/');
    $value .= str_repeat('=', (4 - strlen($value) % 4) % 4);
    $decoded = base64_decode($value, true);
    return $decoded === false ? null : $decoded;
}

/**
 * 使用每个用户独立的随机盐计算 scrypt 哈希。
 */
function hashPassword(string $password): string
{
    // PHP sodium 的 scrypt 盐固定为 32 字节；opslimit 用 interact 档。
    $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_SALTBYTES);
    $derived = sodium_crypto_pwhash_scryptsalsa208sha256(
        SCRYPT_KEYLEN,
        $password,
        $salt,
        SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_OPSLIMIT_INTERACTIVE,
        SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_MEMLIMIT_INTERACTIVE,
    );

    return 'scrypt$N=' . SCRYPT_N . ',r=' . SCRYPT_R . ',p=' . SCRYPT_P
        . '$' . b64url($salt)
        . '$' . b64url($derived);
}

/**
 * 校验密码。使用 hash_equals（恒定时间）比较，避免泄露信息。
 * 参数或存储格式异常时一律返回 false。
 */
function verifyPassword(string $password, ?string $storedHash): bool
{
    if ($password === '' || !is_string($storedHash) || $storedHash === '') {
        return false;
    }

    if (preg_match('/^scrypt\$N=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/', $storedHash, $m) !== 1) {
        return false;
    }

    $N = (int) $m[1];
    $r = (int) $m[2];
    $p = (int) $m[3];

    // 限制参数范围，防止被篡改的记录触发超大内存计算。
    if (
        $N < SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_OPSLIMIT_INTERACTIVE
        || $N > SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_OPSLIMIT_SENSITIVE
        || $r < 1 || $r > 16
        || $p < 1 || $p > 4
    ) {
        return false;
    }

    $salt = b64url_decode($m[4]);
    $expected = b64url_decode($m[5]);
    if ($salt === null || $expected === null || strlen($salt) < 32 || strlen($expected) < 16) {
        return false;
    }

    try {
        $memlimit = SODIUM_CRYPTO_PWHASH_SCRYPTSALSA208SHA256_MEMLIMIT_INTERACTIVE;
        $actual = sodium_crypto_pwhash_scryptsalsa208sha256(
            strlen($expected),
            $password,
            $salt,
            $N,
            $memlimit,
        );
    } catch (Throwable $e) {
        return false;
    }

    return hash_equals($actual, $expected);
}

/** 生成随机会话令牌，只把它的 SHA-256 摘要存入数据库。 */
function createSessionToken(): string
{
    return b64url(random_bytes(32));
}

/** 计算会话令牌的 SHA-256 摘要（hex）。 */
function hashSessionToken(string $token): string
{
    return hash('sha256', $token);
}
