import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

import {
  createContentCipher,
  decodeKey,
  destroyKeyFile,
  encodeKey,
  isEncryptedBytes,
  isEncryptedText,
  loadOrCreateKey,
  messageAad,
} from '../lib/content-crypto.js';

let tempDir;

before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'plain-chatroom-crypto-'));
});

after(async () => {
  if (tempDir) await fs.rm(tempDir, { recursive: true, force: true });
});

test('密钥编码与解码', () => {
  const key = randomBytes(32);
  const encoded = encodeKey(key);
  assert.match(encoded, /^v1:[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(decodeKey(encoded), key);

  assert.throws(() => decodeKey('nope'), /格式/);
  assert.throws(() => decodeKey(`v1:${randomBytes(16).toString('base64url')}`), /长度/);
  assert.throws(() => encodeKey(randomBytes(16)), /32 字节/);
});

test('密钥文件：首次生成、权限 0600、后续复用、销毁', async () => {
  const keyPath = path.join(tempDir, 'keys', 'chat.key');

  const first = loadOrCreateKey(keyPath);
  assert.equal(first.created, true);
  assert.equal(first.key.length, 32);

  const stat = await fs.stat(keyPath);
  assert.equal(stat.mode & 0o777, 0o600);

  const second = loadOrCreateKey(keyPath);
  assert.equal(second.created, false);
  assert.deepEqual(second.key, first.key);

  destroyKeyFile(keyPath);
  await assert.rejects(fs.stat(keyPath), /ENOENT/);
  assert.doesNotThrow(() => destroyKeyFile(keyPath));

  const third = loadOrCreateKey(keyPath);
  assert.equal(third.created, true);
  assert.notDeepEqual(third.key, first.key);
});

test('文本与二进制加解密往返', () => {
  const cipher = createContentCipher(randomBytes(32));
  const aad = messageAad(7, 1700000000000);

  const text = '你好，世界！<script>alert(1)</script>';
  const encrypted = cipher.encryptText(text, aad);
  assert.ok(isEncryptedText(encrypted));
  assert.equal(encrypted.includes('你好'), false);
  assert.equal(cipher.decryptText(encrypted, aad), text);

  const bytes = randomBytes(4096);
  const blob = cipher.encryptBytes(bytes, 'image:abc');
  assert.ok(isEncryptedBytes(blob));
  assert.equal(blob.subarray(0, 4).toString('latin1'), 'ENC1');
  assert.deepEqual(cipher.decryptBytes(blob, 'image:abc'), bytes);

  assert.equal(cipher.encryptText('', aad), '');
  assert.equal(cipher.decryptText('legacy plain', aad), 'legacy plain');
});

test('错误密钥、篡改和 AAD 不匹配都会解密失败', () => {
  const cipher = createContentCipher(randomBytes(32));
  const other = createContentCipher(randomBytes(32));
  const aad = messageAad(1, 1);

  const encrypted = cipher.encryptText('secret', aad);
  assert.throws(() => other.decryptText(encrypted, aad));

  const raw = Buffer.from(encrypted.slice('enc1:'.length), 'base64url');
  raw[raw.length - 1] ^= 0xff;
  assert.throws(() =>
    cipher.decryptText(`enc1:${raw.toString('base64url')}`, aad),
  );

  assert.throws(() => cipher.decryptText(encrypted, messageAad(2, 1)));

  const blob = cipher.encryptBytes(Buffer.from('image-data'), 'image:x');
  assert.throws(() => other.decryptBytes(blob, 'image:x'));
  assert.throws(() => cipher.decryptBytes(blob, 'image:y'));
});

test('每次加密使用独立 IV，相同明文得到不同密文', () => {
  const cipher = createContentCipher(randomBytes(32));
  const a = cipher.encryptText('same', 'aad');
  const b = cipher.encryptText('same', 'aad');
  assert.notEqual(a, b);
  assert.equal(cipher.decryptText(a, 'aad'), 'same');
  assert.equal(cipher.decryptText(b, 'aad'), 'same');
});
test('destroy 后内存密钥清零，且无法继续加解密', () => {
  const cipher = createContentCipher(randomBytes(32));
  const encrypted = cipher.encryptText('secret', 'aad');

  cipher.destroy();

  assert.throws(() => cipher.encryptText('more', 'aad'), /已销毁/);
  assert.throws(() => cipher.decryptText(encrypted, 'aad'), /已销毁/);
});
