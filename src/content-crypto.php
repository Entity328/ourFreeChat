<?php

declare(strict_types=1);

/**
 * 聊天记录静态加密（AES-256-GCM）。
 *
 * - 每条记录独立随机 12 字节 IV
 * - GCM 认证标签 16 字节，任何篡改都会导致解密失败
 * - AAD 把密文与记录身份（用户、时间 / 图片 ID）绑定
 *
 * 文本密文存储格式：enc1:<base64url(IV|tag|ciphertext)>
 * 二进制（图片）存储格式：'ENC1' + IV(12) + tag(16) + ciphertext
 *
 * 密钥文件：v1:<base64url(32 字节密钥)>，权限 0600，独立于数据库存放。
 */

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const TEXT_PREFIX = 'enc1:';
const BLOB_MAGIC = 'ENC1';
const KEY_FILE_PREFIX = 'v1:';

/** 把 32 字节密钥编码成可写入文件的文本。 */
function encodeKey(string $key): string
{
    if (strlen($key) !== KEY_BYTES) {
        throw new InvalidArgumentException('加密密钥必须是 32 字节');
    }
    return KEY_FILE_PREFIX . b64url($key);
}

function decodeKey(string $text): string
{
    $value = trim($text);
    if (!str_starts_with($value, KEY_FILE_PREFIX)) {
        throw new InvalidArgumentException('密钥文件格式不正确（缺少 v1: 前缀）');
    }

    $key = b64url_decode(substr($value, strlen(KEY_FILE_PREFIX)));
    if ($key === null || strlen($key) !== KEY_BYTES) {
        throw new InvalidArgumentException('密钥文件长度不正确，应为 32 字节');
    }
    return $key;
}

/**
 * 读取密钥文件；不存在时生成一个新密钥并写入（权限 0600）。
 */
function loadOrCreateKey(string $keyPath): array
{
    if (is_file($keyPath)) {
        $text = file_get_contents($keyPath);
        if ($text === false) {
            throw new RuntimeException('无法读取密钥文件：' . $keyPath);
        }
        return ['key' => decodeKey($text), 'created' => false];
    }

    $key = random_bytes(KEY_BYTES);
    $dir = dirname($keyPath);
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('无法创建密钥目录：' . $dir);
    }

    $tmp = $keyPath . '.' . bin2hex(random_bytes(6)) . '.tmp';
    file_put_contents($tmp, encodeKey($key) . "\n", LOCK_EX);
    @chmod($tmp, 0600);
    if (!@rename($tmp, $keyPath)) {
        @unlink($tmp);
        throw new RuntimeException('无法写入密钥文件：' . $keyPath);
    }
    @chmod($keyPath, 0600); // 某些文件系统不支持修改权限，忽略失败

    return ['key' => $key, 'created' => true];
}

/** 销毁密钥文件。删除后密文无法再解密。 */
function destroyKeyFile(string $keyPath): void
{
    if (is_file($keyPath) || is_link($keyPath)) {
        @unlink($keyPath);
    }
}

function isEncryptedText(mixed $value): bool
{
    return is_string($value) && str_starts_with($value, TEXT_PREFIX);
}

function isEncryptedBytes(mixed $value): bool
{
    if (!is_string($value) || $value === '') {
        return false;
    }
    return strlen($value) >= 4 + IV_BYTES + TAG_BYTES
        && substr($value, 0, 4) === BLOB_MAGIC;
}

/** 绑定消息所属用户与时间，避免密文被挪到别的消息上仍能解密。 */
function messageAad(int $userId, int $createdAt): string
{
    return 'message:' . $userId . ':' . $createdAt;
}

/** 绑定图片 ID。 */
function imageAad(string $imageId): string
{
    return 'image:' . $imageId;
}

/** 打开一个可加解密的内容加密器（持有密钥）。cipher 可为 null（密钥已销毁时）。 */
function createContentCipher(string $key): array
{
    if (strlen($key) !== KEY_BYTES) {
        throw new InvalidArgumentException('加密密钥必须是 32 字节');
    }

    return [
        'key' => $key,

        /** 加密文本；空字符串直接返回 ''。 */
        'encryptText' => function (string $text, string $aad) use ($key): string {
            if ($text === '') {
                return '';
            }
            $payload = aesEncrypt($text, $aad, $key);
            return TEXT_PREFIX . b64url($payload);
        },

        /** 解密文本；非 enc1: 前缀则原样返回（兼容迁移前明文）。 */
        'decryptText' => function (mixed $value, string $aad) use ($key) {
            if (!isEncryptedText($value)) {
                return $value;
            }
            $payload = b64url_decode(substr($value, strlen(TEXT_PREFIX)));
            if ($payload === null) {
                throw new RuntimeException('密文格式不正确');
            }
            return aesDecrypt($payload, $aad, $key);
        },

        /** 加密二进制（图片）。 */
        'encryptBytes' => function (string $data, string $aad) use ($key): string {
            $payload = aesEncrypt($data, $aad, $key);
            return BLOB_MAGIC . $payload;
        },

        /** 解密二进制；非 ENC1 前缀则原样返回。 */
        'decryptBytes' => function (string $data, string $aad) use ($key): string {
            if (!isEncryptedBytes($data)) {
                return $data;
            }
            $payload = substr($data, strlen(BLOB_MAGIC));
            return aesDecrypt($payload, $aad, $key);
        },

        'isEncryptedBytes' => static fn ($value) => isEncryptedBytes($value),
    ];
}

/** AES-256-GCM 加密：返回 IV(12) | tag(16) | ciphertext 的原始字节串。 */
function aesEncrypt(string $plaintext, string $aad, string $key): string
{
    $iv = random_bytes(IV_BYTES);
    $ciphertext = openssl_encrypt(
        $plaintext,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        $aad,
        TAG_BYTES,
    );
    if ($ciphertext === false) {
        throw new RuntimeException('AES-256-GCM 加密失败');
    }
    return $iv . $tag . $ciphertext;
}

/** AES-256-GCM 解密：输入 IV(12) | tag(16) | ciphertext。 */
function aesDecrypt(string $payload, string $aad, string $key): string
{
    if (strlen($payload) < IV_BYTES + TAG_BYTES) {
        throw new RuntimeException('密文长度不正确');
    }
    $iv = substr($payload, 0, IV_BYTES);
    $tag = substr($payload, IV_BYTES, TAG_BYTES);
    $ciphertext = substr($payload, IV_BYTES + TAG_BYTES);

    $plaintext = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        $aad,
    );
    if ($plaintext === false) {
        throw new RuntimeException('AES-256-GCM 解密失败');
    }
    return $plaintext;
}
