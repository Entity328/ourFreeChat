-- ============================================================================
-- plain-chatroom · PHP + MySQL 版建表脚本
-- 与原 Node.js + SQLite 版的数据模型等价。
--
-- 时间统一存 Unix 毫秒时间戳（BIGINT），与前端 API 返回的 createdAt 数字一致。
-- 消息正文、链接预览、图片数据均以 AES-256-GCM 密文 BLOB 存储。
-- 密码使用 scrypt 加盐哈希，会话令牌只存 SHA-256 摘要，IP 只存 HMAC 摘要。
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  username      VARCHAR(40)     NOT NULL,
  username_key  VARCHAR(40)     NOT NULL,
  password_hash VARCHAR(255)    NOT NULL,
  created_at    BIGINT          NOT NULL,
  is_admin      TINYINT(1)      NOT NULL DEFAULT 0,
  is_banned     TINYINT(1)      NOT NULL DEFAULT 0,
  muted_until   BIGINT          NOT NULL DEFAULT 0,
  ban_reason    VARCHAR(200)    NULL,
  mute_reason   VARCHAR(200)    NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_username_key (username_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sessions (
  token_hash  CHAR(64)           NOT NULL,
  user_id     BIGINT UNSIGNED    NOT NULL,
  created_at  BIGINT             NOT NULL,
  expires_at  BIGINT             NOT NULL,
  PRIMARY KEY (token_hash),
  KEY idx_sessions_expires_at (expires_at),
  KEY idx_sessions_user_id (user_id),
  CONSTRAINT fk_sessions_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS images (
  id          CHAR(22)         NOT NULL,
  uploader_id BIGINT UNSIGNED  NOT NULL,
  mime_type   VARCHAR(32)      NOT NULL,
  width       INT              NOT NULL,
  height      INT              NOT NULL,
  byte_size   INT              NOT NULL,
  data        LONGBLOB         NOT NULL,
  created_at  BIGINT           NOT NULL,
  PRIMARY KEY (id),
  KEY idx_images_created_at (created_at),
  CONSTRAINT fk_images_uploader
    FOREIGN KEY (uploader_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS messages (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id    BIGINT UNSIGNED NOT NULL,
  username   VARCHAR(40)     NOT NULL,
  body       LONGTEXT        NOT NULL,
  image_id   CHAR(22)        NULL,
  preview    LONGTEXT        NULL,
  created_at BIGINT          NOT NULL,
  PRIMARY KEY (id),
  KEY idx_messages_id (id),
  KEY idx_messages_created_at (created_at),
  KEY idx_messages_image_id (image_id),
  CONSTRAINT fk_messages_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_messages_image
    FOREIGN KEY (image_id) REFERENCES images(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS app_settings (
  setting_key VARCHAR(64)  NOT NULL,
  setting_val VARCHAR(512) NOT NULL,
  PRIMARY KEY (setting_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 注册配额记录。只保存客户端 IP 的 HMAC 摘要，不保存明文地址。
-- ip_hash 已按 IPv6 /64 聚合过，month_key 为服务端本地自然月（如 2026-12）。
CREATE TABLE IF NOT EXISTS registration_ips (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ip_hash    CHAR(64)        NOT NULL,
  month_key  VARCHAR(7)      NOT NULL,
  user_id    BIGINT UNSIGNED NOT NULL,
  created_at BIGINT          NOT NULL,
  PRIMARY KEY (id),
  KEY idx_registration_lookup (ip_hash, month_key),
  CONSTRAINT fk_registration_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- IP 封禁。ip 明文只用于管理员在后台辨认，匹配时使用 ip_hash（含 IPv6 /64 聚合）。
CREATE TABLE IF NOT EXISTS ip_bans (
  ip_hash    CHAR(64)        NOT NULL,
  ip         VARCHAR(64)     NOT NULL,
  reason     VARCHAR(200)    NULL,
  created_at BIGINT          NOT NULL,
  created_by BIGINT UNSIGNED NULL,
  PRIMARY KEY (ip_hash),
  CONSTRAINT fk_ipbans_creator
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
