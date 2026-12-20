import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import {
  imageAad,
  isEncryptedBytes,
  isEncryptedText,
  messageAad,
} from './content-crypto.js';

/**
 * 打开（必要时创建）SQLite 数据库，并建好聊天室所需的表。
 * 时间统一存 Unix 毫秒时间戳。
 *
 * 传入 cipher 时，消息正文和图片会以 AES-256-GCM 密文存储；
 * 不传时保持明文（仅用于不涉及聊天内容的单元测试）。
 */
export function openDatabase(dbPath, { cipher = null } = {}) {
  let activeCipher = cipher;
  const directory = path.dirname(dbPath);
  fs.mkdirSync(directory, { recursive: true });

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    PRAGMA secure_delete = OFF;

    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      username      TEXT NOT NULL,
      username_key  TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at    INTEGER NOT NULL,
      is_admin      INTEGER NOT NULL DEFAULT 0,
      is_banned     INTEGER NOT NULL DEFAULT 0,
      muted_until   INTEGER NOT NULL DEFAULT 0,
      ban_reason    TEXT,
      mute_reason   TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_expires_at_idx
      ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS images (
      id          TEXT PRIMARY KEY,
      uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      mime_type   TEXT NOT NULL,
      width       INTEGER NOT NULL,
      height      INTEGER NOT NULL,
      byte_size   INTEGER NOT NULL,
      data        BLOB NOT NULL,
      created_at  INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS images_created_at_idx ON images(created_at);

    CREATE TABLE IF NOT EXISTS messages (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      username   TEXT NOT NULL,
      body       TEXT NOT NULL,
      image_id   TEXT REFERENCES images(id) ON DELETE SET NULL,
      preview    TEXT,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS messages_id_idx ON messages(id);

    CREATE TABLE IF NOT EXISTS app_settings (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    -- 注册配额记录。只保存客户端 IP 的 HMAC 摘要，不保存明文地址。
    -- ip_hash 已经按 IPv6 /64 聚合过，month_key 为服务端本地自然月。
    CREATE TABLE IF NOT EXISTS registration_ips (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_hash    TEXT NOT NULL,
      month_key  TEXT NOT NULL,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS registration_ips_lookup_idx
      ON registration_ips(ip_hash, month_key);

    -- IP 封禁。ip 明文只用于管理员在后台辨认，匹配时使用 ip_hash（含 IPv6 /64 聚合）。
    CREATE TABLE IF NOT EXISTS ip_bans (
      ip_hash    TEXT PRIMARY KEY,
      ip         TEXT NOT NULL,
      reason     TEXT,
      created_at INTEGER NOT NULL,
      created_by INTEGER REFERENCES users(id) ON DELETE SET NULL
    );
  `);

  // 兼容旧版本数据库：补充管理员/封禁/禁言相关列。
  const userColumns = db.prepare('PRAGMA table_info(users)').all();
  const existingUserColumns = new Set(userColumns.map((column) => column.name));
  const userColumnMigrations = [
    ['is_admin', 'INTEGER NOT NULL DEFAULT 0'],
    ['is_banned', 'INTEGER NOT NULL DEFAULT 0'],
    ['muted_until', 'INTEGER NOT NULL DEFAULT 0'],
    ['ban_reason', 'TEXT'],
    ['mute_reason', 'TEXT'],
  ];
  for (const [name, ddl] of userColumnMigrations) {
    if (!existingUserColumns.has(name)) {
      db.exec(`ALTER TABLE users ADD COLUMN ${name} ${ddl};`);
    }
  }

  // 兼容旧版本数据库：补上图片列与预览列。
  const messageColumns = db.prepare('PRAGMA table_info(messages)').all();
  const existingMessageColumns = new Set(
    messageColumns.map((column) => column.name),
  );
  if (!existingMessageColumns.has('image_id')) {
    db.exec(`
      ALTER TABLE messages
      ADD COLUMN image_id TEXT REFERENCES images(id) ON DELETE SET NULL;
    `);
  }
  if (!existingMessageColumns.has('preview')) {
    db.exec('ALTER TABLE messages ADD COLUMN preview TEXT;');
  }
  db.exec(
    'CREATE INDEX IF NOT EXISTS messages_image_id_idx ON messages(image_id);',
  );

  const statements = {
    insertUser: db.prepare(`
      INSERT INTO users (username, username_key, password_hash, created_at)
      VALUES (?, ?, ?, ?)
    `),
    insertAdminUser: db.prepare(`
      INSERT INTO users (username, username_key, password_hash, created_at, is_admin)
      VALUES (?, ?, ?, ?, 1)
    `),
    findUserByKey: db.prepare(`
      SELECT
        id,
        username,
        username_key AS usernameKey,
        password_hash AS passwordHash,
        is_admin AS isAdmin,
        is_banned AS isBanned,
        muted_until AS mutedUntil,
        ban_reason AS banReason,
        mute_reason AS muteReason
      FROM users
      WHERE username_key = ?
    `),
    findUserById: db.prepare(`
      SELECT
        id,
        username,
        is_admin AS isAdmin,
        is_banned AS isBanned,
        muted_until AS mutedUntil,
        ban_reason AS banReason,
        mute_reason AS muteReason
      FROM users
      WHERE id = ?
    `),
    listUsers: db.prepare(`
      SELECT
        id,
        username,
        is_admin AS isAdmin,
        is_banned AS isBanned,
        muted_until AS mutedUntil,
        ban_reason AS banReason,
        mute_reason AS muteReason,
        created_at AS createdAt
      FROM users
      ORDER BY id
    `),
    updateUserPassword: db.prepare(`
      UPDATE users SET password_hash = ? WHERE id = ?
    `),
    setUserAdmin: db.prepare('UPDATE users SET is_admin = ? WHERE id = ?'),
    setUserBan: db.prepare(`
      UPDATE users SET is_banned = ?, ban_reason = ? WHERE id = ?
    `),
    setUserMute: db.prepare(`
      UPDATE users SET muted_until = ?, mute_reason = ? WHERE id = ?
    `),
    countUsers: db.prepare('SELECT COUNT(*) AS count FROM users'),
    countMessages: db.prepare('SELECT COUNT(*) AS count FROM messages'),
    countImages: db.prepare('SELECT COUNT(*) AS count FROM images'),
    deleteAllMessages: db.prepare('DELETE FROM messages'),
    deleteAllImages: db.prepare('DELETE FROM images'),
    resetContentSequences: db.prepare(`
      DELETE FROM sqlite_sequence WHERE name IN ('messages', 'images')
    `),
    insertIpBan: db.prepare(`
      INSERT INTO ip_bans (ip_hash, ip, reason, created_at, created_by)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(ip_hash) DO UPDATE SET
        ip = excluded.ip,
        reason = excluded.reason,
        created_at = excluded.created_at,
        created_by = excluded.created_by
    `),
    findIpBan: db.prepare(`
      SELECT ip, reason, created_at AS createdAt FROM ip_bans WHERE ip_hash = ?
    `),
    deleteIpBan: db.prepare('DELETE FROM ip_bans WHERE ip_hash = ?'),
    listIpBans: db.prepare(`
      SELECT ip, reason, created_at AS createdAt
      FROM ip_bans
      ORDER BY created_at DESC
    `),
    insertSession: db.prepare(`
      INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
      VALUES (?, ?, ?, ?)
    `),
    findSession: db.prepare(`
      SELECT
        s.token_hash AS tokenHash,
        s.expires_at AS expiresAt,
        u.id AS userId,
        u.username AS username,
        u.is_admin AS isAdmin,
        u.is_banned AS isBanned,
        u.muted_until AS mutedUntil
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > ?
    `),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
    purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
    insertImage: db.prepare(`
      INSERT INTO images
        (id, uploader_id, mime_type, width, height, byte_size, data, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `),
    insertMessage: db.prepare(`
      INSERT INTO messages (user_id, username, body, image_id, preview, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `),
    recentMessages: db.prepare(`
      SELECT
        m.id,
        m.user_id AS userId,
        m.username,
        m.body,
        m.created_at AS createdAt,
        m.image_id AS imageId,
        m.preview AS preview,
        i.mime_type AS imageMimeType,
        i.width AS imageWidth,
        i.height AS imageHeight,
        i.byte_size AS imageByteSize
      FROM messages m
      LEFT JOIN images i ON i.id = m.image_id
      ORDER BY m.id DESC
      LIMIT ?
    `),
    messagesAfter: db.prepare(`
      SELECT
        m.id,
        m.user_id AS userId,
        m.username,
        m.body,
        m.created_at AS createdAt,
        m.image_id AS imageId,
        m.preview AS preview,
        i.mime_type AS imageMimeType,
        i.width AS imageWidth,
        i.height AS imageHeight,
        i.byte_size AS imageByteSize
      FROM messages m
      LEFT JOIN images i ON i.id = m.image_id
      WHERE m.id > ?
      ORDER BY m.id ASC
      LIMIT ?
    `),
    imageById: db.prepare(`
      SELECT
        id,
        uploader_id AS uploaderId,
        mime_type AS mimeType,
        width,
        height,
        byte_size AS byteSize,
        data
      FROM images
      WHERE id = ?
    `),
    countRegistrations: db.prepare(`
      SELECT COUNT(*) AS count
      FROM registration_ips
      WHERE ip_hash = ? AND month_key = ?
    `),
    latestRegistration: db.prepare(`
      SELECT created_at AS createdAt
      FROM registration_ips
      WHERE ip_hash = ? AND month_key = ?
      ORDER BY created_at DESC
      LIMIT 1
    `),
    insertRegistration: db.prepare(`
      INSERT INTO registration_ips (ip_hash, month_key, user_id, created_at)
      VALUES (?, ?, ?, ?)
    `),
    purgeRegistrations: db.prepare(`
      DELETE FROM registration_ips WHERE month_key < ?
    `),
    getSetting: db.prepare('SELECT value FROM app_settings WHERE key = ?'),
    upsertSetting: db.prepare(`
      INSERT INTO app_settings (key, value) VALUES (?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value
    `),
  };

  function mapUser(row) {
    if (!row) return null;
    return {
      id: Number(row.id),
      username: row.username,
      usernameKey: row.usernameKey,
      passwordHash: row.passwordHash,
      isAdmin: Boolean(row.isAdmin),
      isBanned: Boolean(row.isBanned),
      mutedUntil: Number(row.mutedUntil ?? 0),
      banReason: row.banReason ?? null,
      muteReason: row.muteReason ?? null,
      createdAt:
        row.createdAt === undefined ? undefined : Number(row.createdAt),
    };
  }

  function decryptBody(row) {
    if (!row.body) return '';

    if (!isEncryptedText(row.body)) {
      // 升级前写入的明文（迁移时会被加密）
      return row.body;
    }

    if (!activeCipher) {
      // 密钥已销毁但仍存在密文：绝不把密文当成正文返回
      return '[消息已无法解密]';
    }

    try {
      return activeCipher.decryptText(
        row.body,
        messageAad(Number(row.userId), Number(row.createdAt)),
      );
    } catch (error) {
      console.error(`解密消息 ${row.id} 失败：`, error?.message ?? error);
      return '[消息已无法解密]';
    }
  }

  function decryptPreview(row) {
    if (!row.preview) return null;
    if (!isEncryptedText(row.preview)) {
      // 升级前的明文预览
      try {
        return JSON.parse(row.preview);
      } catch {
        return null;
      }
    }
    if (!activeCipher) return null;

    try {
      return JSON.parse(
        activeCipher.decryptText(
          row.preview,
          messageAad(Number(row.userId), Number(row.createdAt)),
        ),
      );
    } catch (error) {
      console.error(`解密消息 ${row.id} 预览失败：`, error?.message ?? error);
      return null;
    }
  }

  function mapMessage(row) {
    const message = {
      id: Number(row.id),
      userId: Number(row.userId),
      username: row.username,
      body: decryptBody(row),
      createdAt: Number(row.createdAt),
      preview: decryptPreview(row),
      image: null,
    };

    if (row.imageId) {
      message.image = {
        id: row.imageId,
        url: `/media/${row.imageId}`,
        mimeType: row.imageMimeType,
        width: Number(row.imageWidth),
        height: Number(row.imageHeight),
        byteSize: Number(row.imageByteSize),
      };
    }

    return message;
  }

  return {
    findUserByKey(usernameKey) {
      return mapUser(statements.findUserByKey.get(usernameKey));
    },

    /**
     * 创建管理员账号：绕过“每 IP 每月一次”的注册配额，
     * 仅用于启动时的管理员引导。
     */
    createAdminUser({
      username,
      usernameKey,
      passwordHash,
      createdAt = Date.now(),
    }) {
      const info = statements.insertAdminUser.run(
        username,
        usernameKey,
        passwordHash,
        createdAt,
      );
      return {
        id: Number(info.lastInsertRowid),
        username,
        usernameKey,
        isAdmin: true,
      };
    },

    updateUserPassword(userId, passwordHash) {
      statements.updateUserPassword.run(passwordHash, userId);
    },

    /**
     * 在同一个事务里检查注册配额并创建用户：
     * 先看该 IP 摘要在当前自然月是否已用满配额，再插入用户和配额记录。
     * 这样并发注册也无法越过限制；用户名冲突时整个事务回滚，不消耗配额。
     */
    createUserWithRegistrationSlot({
      username,
      usernameKey,
      passwordHash,
      ipHash,
      monthKey,
      limit = 1,
      createdAt = Date.now(),
    }) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const used = Number(
          statements.countRegistrations.get(ipHash, monthKey).count,
        );
        if (used >= limit) {
          const latest = statements.latestRegistration.get(ipHash, monthKey);
          db.exec('ROLLBACK');
          return {
            created: false,
            registeredAt: latest ? Number(latest.createdAt) : null,
          };
        }

        const info = statements.insertUser.run(
          username,
          usernameKey,
          passwordHash,
          createdAt,
        );
        const user = {
          id: Number(info.lastInsertRowid),
          username,
          usernameKey,
        };

        statements.insertRegistration.run(
          ipHash,
          monthKey,
          user.id,
          createdAt,
        );
        db.exec('COMMIT');
        return { created: true, user };
      } catch (error) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // 回滚失败时保留原始错误
        }
        throw error;
      }
    },

    countRegistrationsThisMonth(ipHash, monthKey) {
      return Number(
        statements.countRegistrations.get(ipHash, monthKey).count,
      );
    },

    purgeOldRegistrations(monthKey) {
      statements.purgeRegistrations.run(monthKey);
    },

    getOrCreateSetting(key, createValue) {
      const row = statements.getSetting.get(key);
      if (row) return row.value;

      const value = createValue();
      statements.upsertSetting.run(key, value);
      return value;
    },

    findUserById(userId) {
      return mapUser(statements.findUserById.get(userId));
    },

    listUsers() {
      return statements.listUsers.all().map(mapUser);
    },

    setUserAdmin(userId, isAdmin) {
      statements.setUserAdmin.run(isAdmin ? 1 : 0, userId);
    },

    setUserBan(userId, banned, reason = null) {
      statements.setUserBan.run(banned ? 1 : 0, reason, userId);
    },

    setUserMute(userId, mutedUntil, reason = null) {
      statements.setUserMute.run(mutedUntil, reason, userId);
    },

    getStats() {
      return {
        users: Number(statements.countUsers.get().count),
        messages: Number(statements.countMessages.get().count),
        images: Number(statements.countImages.get().count),
      };
    },

    upsertIpBan({ ipHash, ip, reason = null, createdBy = null }) {
      statements.insertIpBan.run(
        ipHash,
        ip,
        reason,
        Date.now(),
        createdBy,
      );
    },

    findIpBan(ipHash) {
      const row = statements.findIpBan.get(ipHash);
      if (!row) return null;
      return {
        ip: row.ip,
        reason: row.reason ?? null,
        createdAt: Number(row.createdAt),
      };
    },

    removeIpBan(ipHash) {
      statements.deleteIpBan.run(ipHash);
    },

    listIpBans() {
      return statements.listIpBans.all().map((row) => ({
        ip: row.ip,
        reason: row.reason ?? null,
        createdAt: Number(row.createdAt),
      }));
    },

    /**
     * 删除全部消息与图片。
     * 不做覆盖：内容本身是密文，清空后紧接着销毁密钥即可让残留密文永久失效。
     */
    clearContent() {
      const counts = {
        messages: Number(statements.countMessages.get().count),
        images: Number(statements.countImages.get().count),
      };

      db.exec('BEGIN IMMEDIATE');
      try {
        statements.deleteAllMessages.run();
        statements.deleteAllImages.run();
        statements.resetContentSequences.run();
        db.exec('COMMIT');
      } catch (error) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // 回滚失败时保留原始错误
        }
        throw error;
      }

      return counts;
    },

    /**
     * 升级兼容：把旧的明文消息/图片原地加密。
     * 返回迁移的记录数，0 表示没有需要迁移的内容。
     */
    encryptExistingContent(activeCipher) {
      if (!activeCipher) return { messages: 0, images: 0 };

      const plainMessages = db
        .prepare(`
          SELECT id, user_id AS userId, body, created_at AS createdAt
          FROM messages
          WHERE body IS NOT NULL AND body <> ''
        `)
        .all()
        .filter((row) => !isEncryptedText(row.body));

      const plainImages = db
        .prepare('SELECT id, data FROM images')
        .all()
        .filter((row) => !isEncryptedBytes(row.data));

      if (plainMessages.length === 0 && plainImages.length === 0) {
        return { messages: 0, images: 0 };
      }

      const updateMessage = db.prepare(
        'UPDATE messages SET body = ? WHERE id = ?',
      );
      const updateImage = db.prepare('UPDATE images SET data = ? WHERE id = ?');

      db.exec('BEGIN IMMEDIATE');
      try {
        for (const row of plainMessages) {
          updateMessage.run(
            activeCipher.encryptText(
              row.body,
              messageAad(Number(row.userId), Number(row.createdAt)),
            ),
            row.id,
          );
        }
        for (const row of plainImages) {
          updateImage.run(
            activeCipher.encryptBytes(row.data, imageAad(row.id)),
            row.id,
          );
        }
        db.exec('COMMIT');
      } catch (error) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // 回滚失败时保留原始错误
        }
        throw error;
      }

      return {
        messages: plainMessages.length,
        images: plainImages.length,
      };
    },

    /** 替换/销毁当前使用的密钥；传 null 表示此后不再加解密。 */
    setCipher(next) {
      activeCipher = next ?? null;
    },

    /** 重写数据库文件并清空 WAL（升级迁移后调用一次）。 */
    compact() {
      db.exec('VACUUM');
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    },

    /**
     * 启动自检：用当前密钥尝试解密一条历史消息，
     * 便于在密钥被替换/丢失时给出明确告警。
     */
    checkContentKey() {
      if (!activeCipher) return { encrypted: 0, ok: true };

      const row = db
        .prepare(`
          SELECT id, user_id AS userId, body, created_at AS createdAt
          FROM messages
          WHERE body LIKE 'enc1:%'
          ORDER BY id DESC
          LIMIT 1
        `)
        .get();

      if (!row) return { encrypted: 0, ok: true };

      const encrypted = Number(
        db.prepare("SELECT COUNT(*) AS count FROM messages WHERE body LIKE 'enc1:%'")
          .get().count,
      );

      try {
        activeCipher.decryptText(
          row.body,
          messageAad(Number(row.userId), Number(row.createdAt)),
        );
        return { encrypted, ok: true };
      } catch {
        return { encrypted, ok: false };
      }
    },

    /** 生成一个只包含存活数据、没有空闲页的紧凑副本。 */
    vacuumInto(targetPath) {
      const escaped = String(targetPath).replaceAll("'", "''");
      db.exec(`VACUUM INTO '${escaped}'`);
    },

    createSession({ tokenHash, userId, createdAt = Date.now(), expiresAt }) {
      statements.insertSession.run(tokenHash, userId, createdAt, expiresAt);
    },

    findSession(tokenHash, now = Date.now()) {
      const row = statements.findSession.get(tokenHash, now);
      if (!row) return null;

      return {
        tokenHash: row.tokenHash,
        expiresAt: Number(row.expiresAt),
        user: {
          id: Number(row.userId),
          username: row.username,
          isAdmin: Boolean(row.isAdmin),
          isBanned: Boolean(row.isBanned),
          mutedUntil: Number(row.mutedUntil ?? 0),
        },
      };
    },

    deleteSession(tokenHash) {
      statements.deleteSession.run(tokenHash);
    },

    deleteUserSessions(userId) {
      statements.deleteUserSessions.run(userId);
    },

    purgeExpiredSessions(now = Date.now()) {
      statements.purgeSessions.run(now);
    },

    insertMessage({
      userId,
      username,
      body,
      image = null,
      preview = null,
      createdAt = Date.now(),
    }) {
      let imageId = null;

      const storedBody = activeCipher
        ? activeCipher.encryptText(body, messageAad(userId, createdAt))
        : body;
      const storedPreview =
        preview && activeCipher
          ? activeCipher.encryptText(
              JSON.stringify(preview),
              messageAad(userId, createdAt),
            )
          : preview
            ? JSON.stringify(preview)
            : null;

      db.exec('BEGIN IMMEDIATE');
      try {
        if (image) {
          imageId = image.id;
          statements.insertImage.run(
            image.id,
            userId,
            image.mimeType,
            image.width,
            image.height,
            image.byteSize,
            activeCipher
              ? activeCipher.encryptBytes(image.data, imageAad(image.id))
              : image.data,
            createdAt,
          );
        }

        const info = statements.insertMessage.run(
          userId,
          username,
          storedBody,
          imageId,
          storedPreview,
          createdAt,
        );
        db.exec('COMMIT');

        return {
          id: Number(info.lastInsertRowid),
          userId,
          username,
          body,
          createdAt,
          preview,
          image: image
            ? {
                id: image.id,
                url: `/media/${image.id}`,
                mimeType: image.mimeType,
                width: image.width,
                height: image.height,
                byteSize: image.byteSize,
              }
            : null,
        };
      } catch (error) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // 回滚失败时保留原始错误
        }
        throw error;
      }
    },

    getImageById(imageId) {
      const row = statements.imageById.get(imageId);
      if (!row) return null;

      let data = Buffer.from(row.data);

      if (isEncryptedBytes(data)) {
        if (!activeCipher) return null;
        try {
          data = activeCipher.decryptBytes(data, imageAad(imageId));
        } catch (error) {
          console.error(`解密图片 ${imageId} 失败：`, error?.message ?? error);
          return null;
        }
      }

      return {
        id: row.id,
        uploaderId: Number(row.uploaderId),
        mimeType: row.mimeType,
        width: Number(row.width),
        height: Number(row.height),
        byteSize: Number(row.byteSize),
        data,
      };
    },

    getRecentMessages(limit = 100) {
      return statements.recentMessages.all(limit).reverse().map(mapMessage);
    },

    getMessagesAfter(afterId, limit = 200) {
      return statements.messagesAfter
        .all(afterId, limit)
        .map(mapMessage);
    },

    close() {
      db.close();
    },
  };
}

export function isUniqueConstraintError(error) {
  return /UNIQUE constraint failed/i.test(String(error?.message ?? error));
}
