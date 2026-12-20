import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

import {
  hashClientIp,
  ipQuotaKey,
  normalizeIp,
  resolveClientIp,
} from '../lib/client-ip.js';
import { openDatabase } from '../lib/db.js';
import {
  parseRegistrationLimit,
  registrationMonthKey,
  secondsUntilNextMonth,
} from '../lib/registration.js';

let tempDir;
let db;

before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'plain-chatroom-quota-'));
  db = openDatabase(path.join(tempDir, 'chat.db'));
});

after(async () => {
  db?.close();
  if (tempDir) await fs.rm(tempDir, { recursive: true, force: true });
});

function createUser(username, { ipHash, monthKey, limit } = {}) {
  return db.createUserWithRegistrationSlot({
    username,
    usernameKey: username.toLowerCase(),
    passwordHash: 'scrypt$test',
    ipHash: ipHash ?? 'a'.repeat(64),
    monthKey: monthKey ?? '2026-12',
    limit,
  });
}

test('同一 IP 同一月份只能注册一个账号，次月自动重置', () => {
  const ipHash = 'b'.repeat(64);

  const first = createUser('QuotaOne', { ipHash });
  assert.equal(first.created, true);
  assert.equal(first.user.username, 'QuotaOne');

  const second = createUser('QuotaTwo', { ipHash });
  assert.equal(second.created, false);

  assert.equal(db.countRegistrationsThisMonth(ipHash, '2026-12'), 1);
  assert.equal(
    db.findUserByKey('quotatwo'),
    null,
    '被拒绝的注册不应创建账号',
  );

  const nextMonth = createUser('QuotaThree', {
    ipHash,
    monthKey: '2027-01',
  });
  assert.equal(nextMonth.created, true);
  assert.equal(db.countRegistrationsThisMonth(ipHash, '2027-01'), 1);
});

test('不同 IP 互不影响，且可配置每月上限', () => {
  const firstIp = 'c'.repeat(64);
  const secondIp = 'd'.repeat(64);

  assert.equal(createUser('IpOne', { ipHash: firstIp }).created, true);
  assert.equal(createUser('IpTwo', { ipHash: secondIp }).created, true);
  assert.equal(
    createUser('IpThree', { ipHash: firstIp }).created,
    false,
  );

  assert.equal(
    createUser('LimitOne', { ipHash: 'e'.repeat(64), limit: 2 }).created,
    true,
  );
  assert.equal(
    createUser('LimitTwo', { ipHash: 'e'.repeat(64), limit: 2 }).created,
    true,
  );
  assert.equal(
    createUser('LimitThree', { ipHash: 'e'.repeat(64), limit: 2 }).created,
    false,
  );
});

test('用户名冲突会回滚，且不消耗注册配额', () => {
  const ipHash = 'f'.repeat(64);

  const first = db.createUserWithRegistrationSlot({
    username: 'Rollback',
    usernameKey: 'rollback',
    passwordHash: 'scrypt$test',
    ipHash,
    monthKey: '2026-12',
  });
  assert.equal(first.created, true);

  assert.throws(
    () =>
      db.createUserWithRegistrationSlot({
        username: 'Rollback',
        usernameKey: 'rollback',
        passwordHash: 'scrypt$test',
        ipHash: '1'.repeat(64),
        monthKey: '2026-12',
      }),
    /UNIQUE constraint failed/,
  );

  assert.equal(
    db.countRegistrationsThisMonth('1'.repeat(64), '2026-12'),
    0,
  );
  assert.equal(db.countRegistrationsThisMonth(ipHash, '2026-12'), 1);
});

test('过期的注册配额会被清理', () => {
  const ipHash = '2'.repeat(64);
  assert.equal(
    createUser('PurgeMe', { ipHash, monthKey: '2026-11' }).created,
    true,
  );

  db.purgeOldRegistrations('2026-12');
  assert.equal(db.countRegistrationsThisMonth(ipHash, '2026-11'), 0);
});

test('月份键与下月重置秒数按本地时区计算', () => {
  const endOfDecember = new Date(2026, 11, 31, 23, 59, 0).getTime();
  assert.equal(registrationMonthKey(endOfDecember), '2026-12');
  assert.equal(registrationMonthKey(new Date(2027, 0, 1, 0, 0, 1).getTime()), '2027-01');
  assert.equal(secondsUntilNextMonth(endOfDecember), 60);

  const startOfMonth = new Date(2027, 0, 1, 0, 0, 0).getTime();
  const february = new Date(2027, 1, 1, 0, 0, 0).getTime();
  assert.equal(
    secondsUntilNextMonth(startOfMonth),
    (february - startOfMonth) / 1000,
  );
});

test('IP 归一化与 IPv6 /64 聚合', () => {
  assert.equal(normalizeIp('::ffff:192.168.1.5'), '192.168.1.5');
  assert.equal(normalizeIp(' fe80::1%eth0 '), 'fe80::1');
  assert.equal(normalizeIp('not-an-ip'), null);

  assert.equal(ipQuotaKey('::ffff:192.168.1.5'), 'v4:192.168.1.5');
  assert.equal(ipQuotaKey('::1'), 'v6:0:0:0:0::/64');
  assert.equal(ipQuotaKey('2001:DB8::1'), ipQuotaKey('2001:db8::abcd'));
  assert.notEqual(ipQuotaKey('2001:db8::1'), ipQuotaKey('2001:db8:0:1::1'));
});

test('代理头默认不被信任，开启后才读取', () => {
  const req = {
    headers: {
      'x-forwarded-for': '8.8.8.8, 10.0.0.1',
      'cf-connecting-ip': '1.1.1.1',
    },
    socket: { remoteAddress: '127.0.0.1' },
  };

  assert.equal(resolveClientIp(req), '127.0.0.1');
  assert.equal(resolveClientIp(req, { trustProxy: true }), '1.1.1.1');
});

test('IP 仅以 HMAC 摘要形式保存，且与密钥相关', () => {
  const ip = 'v4:203.0.113.7';
  const a = hashClientIp(ip, 'secret-a-0123456789');
  const b = hashClientIp(ip, 'secret-b-0123456789');

  assert.match(a, /^[0-9a-f]{64}$/);
  assert.notEqual(a, b);
  assert.equal(a.includes('203.0.113.7'), false);
});

test('注册配额参数校验', () => {
  assert.equal(parseRegistrationLimit(undefined), 1);
  assert.equal(parseRegistrationLimit('2'), 2);
  assert.throws(() => parseRegistrationLimit('0'), /1–100/);
  assert.throws(() => parseRegistrationLimit('1.5'), /1–100/);
  assert.throws(() => parseRegistrationLimit('abc'), /1–100/);
});
