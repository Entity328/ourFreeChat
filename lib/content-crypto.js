import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const TEXT_PREFIX = 'enc1:';
const BLOB_MAGIC = Buffer.from('ENC1', 'latin1');
const KEY_FILE_PREFIX = 'v1:';

/** 把 32 字节密钥编码成可写入文件的文本。 */
export function encodeKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error('加密密钥必须是 32 字节');
  }
  return `${KEY_FILE_PREFIX}${key.toString('base64url')}`;
}

export function decodeKey(text) {
  const value = String(text).trim();
  if (!value.startsWith(KEY_FILE_PREFIX)) {
    throw new Error('密钥文件格式不正确（缺少 v1: 前缀）');
  }

  const key = Buffer.from(value.slice(KEY_FILE_PREFIX.length), 'base64url');
  if (key.length !== KEY_BYTES) {
    throw new Error('密钥文件长度不正确，应为 32 字节');
  }
  return key;
}

/**
 * 读取密钥文件；不存在时生成一个新密钥并写入（权限 0600）。
 *
 * 生成只发生在启动阶段，清空聊天记录不会调用这个函数。
 * 密钥文件默认与数据库同目录（data/chat.key，已被 .gitignore 排除），
 * 可用 CHAT_KEY_FILE 指向仓库之外的路径。
 */
export function loadOrCreateKey(keyPath) {
  try {
    const text = fs.readFileSync(keyPath, 'utf8');
    return { key: decodeKey(text), created: false };
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }

  const key = randomBytes(KEY_BYTES);
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });

  const tempPath = `${keyPath}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tempPath, `${encodeKey(key)}\n`, { mode: 0o600 });
  fs.renameSync(tempPath, keyPath);
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // 某些文件系统不支持修改权限，忽略
  }

  return { key, created: true };
}

/** 销毁密钥文件。删除后密文无法再解密。 */
export function destroyKeyFile(keyPath) {
  fs.rmSync(keyPath, { force: true });
}

export function isEncryptedText(value) {
  return typeof value === 'string' && value.startsWith(TEXT_PREFIX);
}

export function isEncryptedBytes(value) {
  if (!value) return false;
  const buffer = Buffer.from(value);
  return (
    buffer.length >= BLOB_MAGIC.length + IV_BYTES + TAG_BYTES &&
    buffer.subarray(0, BLOB_MAGIC.length).equals(BLOB_MAGIC)
  );
}

/** 绑定消息所属用户与时间，避免密文被挪到别的消息上仍能解密。 */
export function messageAad(userId, createdAt) {
  return `message:${userId}:${createdAt}`;
}

/** 绑定图片 ID。 */
export function imageAad(imageId) {
  return `image:${imageId}`;
}

/**
 * 使用 AES-256-GCM 加密消息正文与图片。
 * - 每条记录独立随机 IV
 * - GCM 认证标签，任何篡改都会导致解密失败
 * - AAD 把密文与记录身份绑定
 */
export function createContentCipher(key) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error('加密密钥必须是 32 字节');
  }

  // 复制一份，调用方可以安全地清零自己持有的缓冲区。
  const keyMaterial = Buffer.from(key);
  let destroyed = false;

  const aadBuffer = (aad) => Buffer.from(String(aad), 'utf8');
  const assertUsable = () => {
    if (destroyed) throw new Error('加密密钥已销毁');
  };

  function encrypt(input, aad) {
    assertUsable();
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', keyMaterial, iv);
    cipher.setAAD(aadBuffer(aad));
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
  }

  function decrypt(payload, aad) {
    if (payload.length < IV_BYTES + TAG_BYTES) {
      throw new Error('密文长度不正确');
    }
    const iv = payload.subarray(0, IV_BYTES);
    const tag = payload.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
    const ciphertext = payload.subarray(IV_BYTES + TAG_BYTES);

    assertUsable();
    const decipher = createDecipheriv('aes-256-gcm', keyMaterial, iv);
    decipher.setAAD(aadBuffer(aad));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  return {
    encryptText(text, aad) {
      if (typeof text !== 'string' || text.length === 0) return '';
      const payload = encrypt(Buffer.from(text, 'utf8'), aad);
      return `${TEXT_PREFIX}${payload.toString('base64url')}`;
    },

    decryptText(value, aad) {
      if (!isEncryptedText(value)) return value;
      const payload = Buffer.from(value.slice(TEXT_PREFIX.length), 'base64url');
      return decrypt(payload, aad).toString('utf8');
    },

    encryptBytes(data, aad) {
      const payload = encrypt(Buffer.from(data), aad);
      return Buffer.concat([BLOB_MAGIC, payload]);
    },

    decryptBytes(data, aad) {
      const buffer = Buffer.from(data);
      if (!isEncryptedBytes(buffer)) return buffer;
      return decrypt(
        buffer.subarray(BLOB_MAGIC.length),
        aad,
      );
    },

    isEncryptedBytes,

    /** 清零内存中的密钥；之后任何加解密都会抛错。 */
    destroy() {
      destroyed = true;
      keyMaterial.fill(0);
    },
  };
}
