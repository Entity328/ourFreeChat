<?php

declare(strict_types=1);

/**
 * MySQL 数据访问层（PDO）。
 * 与原 lib/db.js 等价。时间统一存 Unix 毫秒时间戳。
 */

/**
 * 打开（必要时连接）MySQL 数据库。
 *
 * @param array{dsn?:string, user?:string, pass?:string} $opts
 */
function openDatabase(array $opts): PDO
{
    $dsn = $opts['dsn'] ?? 'mysql:host=127.0.0.1;dbname=chatroom_php;charset=utf8mb4';
    $user = $opts['user'] ?? 'chatroom';
    $pass = $opts['pass'] ?? '';

    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_PERSISTENT => false,
    ]);

    // 建表（若不存在）。
    $schema = dirname(__DIR__) . '/schema.sql';
    if (is_file($schema)) {
        $pdo->exec(file_get_contents($schema));
    }

    return $pdo;
}

/** 错误消息里是否含唯一约束冲突。 */
function isUniqueConstraintError(Throwable $e): bool
{
    $msg = (string) $e->getMessage();
    return strpos($msg, 'SQLSTATE[23000]') !== false
        || strpos($msg, 'Duplicate entry') !== false
        || preg_match('/UNIQUE constraint|1062|23000/i', $msg) === 1;
}

/** 把数据库行映射为用户数组（含 usernameKey/passwordHash）。 */
function mapUserFull(array $row): array
{
    return [
        'id' => (int) $row['id'],
        'username' => $row['username'],
        'usernameKey' => $row['username_key'],
        'passwordHash' => $row['password_hash'],
        'isAdmin' => (bool) $row['is_admin'],
        'isBanned' => (bool) $row['is_banned'],
        'mutedUntil' => (int) ($row['muted_until'] ?? 0),
        'banReason' => $row['ban_reason'] ?? null,
        'muteReason' => $row['mute_reason'] ?? null,
        'createdAt' => array_key_exists('created_at', $row) ? (int) $row['created_at'] : null,
    ];
}

/** 把数据库行映射为用户数组（不含 passwordHash，用于列表/管理）。 */
function mapUserLite(array $row): array
{
    return [
        'id' => (int) $row['id'],
        'username' => $row['username'],
        'isAdmin' => (bool) $row['is_admin'],
        'isBanned' => (bool) $row['is_banned'],
        'mutedUntil' => (int) ($row['muted_until'] ?? 0),
        'banReason' => $row['ban_reason'] ?? null,
        'muteReason' => $row['mute_reason'] ?? null,
        'createdAt' => array_key_exists('created_at', $row) ? (int) $row['created_at'] : null,
    ];
}

/** 用户数据访问（按 userKey/按 id/列表/更新）。 */
function userQueries(PDO $pdo): array
{
    $findByKey = $pdo->prepare('SELECT id,username,username_key,password_hash,is_admin,is_banned,muted_until,ban_reason,mute_reason FROM users WHERE username_key = :k');
    $findById = $pdo->prepare('SELECT id,username,is_admin,is_banned,muted_until,ban_reason,mute_reason FROM users WHERE id = :id');
    $listAll = $pdo->prepare('SELECT id,username,is_admin,is_banned,muted_until,ban_reason,mute_reason,created_at FROM users ORDER BY id');
    $updatePw = $pdo->prepare('UPDATE users SET password_hash = :h WHERE id = :id');
    $setAdmin = $pdo->prepare('UPDATE users SET is_admin = :v WHERE id = :id');
    $setBan = $pdo->prepare('UPDATE users SET is_banned = :v, ban_reason = :r WHERE id = :id');
    $setMute = $pdo->prepare('UPDATE users SET muted_until = :m, mute_reason = :r WHERE id = :id');

    return [
        'findByKey' => function (string $key) use ($pdo, $findByKey): ?array {
            $findByKey->execute(['k' => $key]);
            $row = $findByKey->fetch();
            return $row ? mapUserFull($row) : null;
        },
        'findById' => function (int $id) use ($pdo, $findById): ?array {
            $findById->execute(['id' => $id]);
            $row = $findById->fetch();
            return $row ? mapUserLite($row) : null;
        },
        'list' => function () use ($listAll): array {
            $listAll->execute();
            $rows = $listAll->fetchAll();
            return array_map('mapUserLite', $rows);
        },
        'updatePassword' => function (int $id, string $hash) use ($updatePw): void {
            $updatePw->execute(['h' => $hash, 'id' => $id]);
        },
        'setAdmin' => function (int $id, bool $admin) use ($setAdmin): void {
            $setAdmin->execute(['v' => $admin ? 1 : 0, 'id' => $id]);
        },
        'setBan' => function (int $id, bool $banned, ?string $reason) use ($setBan): void {
            $setBan->execute(['v' => $banned ? 1 : 0, 'r' => $reason, 'id' => $id]);
        },
        'setMute' => function (int $id, int $mutedUntil, ?string $reason) use ($setMute): void {
            $setMute->execute(['m' => $mutedUntil, 'r' => $reason, 'id' => $id]);
        },
    ];
}

/** 会话数据访问。 */
function sessionQueries(PDO $pdo): array
{
    $insert = $pdo->prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (:h,:u,:c,:e)');
    $find = $pdo->prepare('SELECT s.token_hash AS tokenHash, s.expires_at AS expiresAt, u.id AS userId, u.username AS username, u.is_admin AS isAdmin, u.is_banned AS isBanned, u.muted_until AS mutedUntil FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = :h AND s.expires_at > :now');
    $delete = $pdo->prepare('DELETE FROM sessions WHERE token_hash = :h');
    $deleteUser = $pdo->prepare('DELETE FROM sessions WHERE user_id = :id');
    $purge = $pdo->prepare('DELETE FROM sessions WHERE expires_at <= :now');

    return [
        'create' => function (string $hash, int $userId, int $createdAt, int $expiresAt) use ($insert): void {
            $insert->execute(['h' => $hash, 'u' => $userId, 'c' => $createdAt, 'e' => $expiresAt]);
        },
        'find' => function (string $hash, int $now) use ($find): ?array {
            $find->execute(['h' => $hash, 'now' => $now]);
            $row = $find->fetch();
            if (!$row) {
                return null;
            }
            return [
                'tokenHash' => $row['tokenHash'],
                'expiresAt' => (int) $row['expiresAt'],
                'user' => [
                    'id' => (int) $row['userId'],
                    'username' => $row['username'],
                    'isAdmin' => (bool) $row['isAdmin'],
                    'isBanned' => (bool) $row['isBanned'],
                    'mutedUntil' => (int) ($row['mutedUntil'] ?? 0),
                ],
            ];
        },
        'delete' => function (string $hash) use ($delete): void {
            $delete->execute(['h' => $hash]);
        },
        'deleteUser' => function (int $userId) use ($deleteUser): void {
            $deleteUser->execute(['id' => $userId]);
        },
        'purge' => function (int $now) use ($purge): void {
            $purge->execute(['now' => $now]);
        },
    ];
}

/**
 * 内容（消息 + 图片）数据访问。
 * 依赖内容加密器；cipher 传 null 时不做加密。
 */
function contentQueries(PDO $pdo, ?array $cipher): array
{
    $insertImage = $pdo->prepare('INSERT INTO images (id, uploader_id, mime_type, width, height, byte_size, data, created_at) VALUES (:id,:u,:m,:w,:h,:b,:d,:c)');
    $insertMessage = $pdo->prepare('INSERT INTO messages (user_id, username, body, image_id, preview, created_at) VALUES (:u,:n,:b,:i,:p,:c)');
    $imageById = $pdo->prepare('SELECT id, uploader_id AS uploaderId, mime_type AS mimeType, width, height, byte_size AS byteSize, data FROM images WHERE id = :id');

    $recentSql = 'SELECT m.id, m.user_id AS userId, m.username, m.body, m.created_at AS createdAt, m.image_id AS imageId, m.preview AS preview, i.mime_type AS imageMimeType, i.width AS imageWidth, i.height AS imageHeight, i.byte_size AS imageByteSize FROM messages m LEFT JOIN images i ON i.id = m.image_id';
    $recent = $pdo->prepare($recentSql . ' ORDER BY m.id DESC LIMIT :lim');
    $after = $pdo->prepare($recentSql . ' WHERE m.id > :id ORDER BY m.id ASC LIMIT :lim');

    $countMessages = $pdo->prepare('SELECT COUNT(*) AS c FROM messages');
    $countImages = $pdo->prepare('SELECT COUNT(*) AS c FROM images');
    $deleteMessages = $pdo->prepare('DELETE FROM messages');
    $deleteImages = $pdo->prepare('DELETE FROM images');

    /** 解密消息正文。 */
    $decryptBody = function (array $row) use ($cipher): string {
        if (!isset($row['body']) || $row['body'] === '') {
            return '';
        }
        if (!isEncryptedText($row['body'])) {
            return $row['body'];
        }
        if (!isset($cipher['key'])) {
            return '[消息已无法解密]';
        }
        try {
            return $cipher['decryptText']($row['body'], messageAad((int) $row['userId'], (int) $row['createdAt']));
        } catch (Throwable $e) {
            error_log('解密消息 ' . $row['id'] . ' 失败：' . $e->getMessage());
            return '[消息已无法解密]';
        }
    };

    /** 解密链接预览。preview 可能是数组（插入返回时）或加密/明文 JSON 字符串（读库时）。 */
    $decryptPreview = function (array $row) use ($cipher) {
        $preview = $row['preview'] ?? null;
        if ($preview === null || $preview === '') {
            return null;
        }
        if (is_array($preview)) {
            return $preview;
        }
        if (!isEncryptedText($preview)) {
            $decoded = json_decode($preview, true);
            return is_array($decoded) ? $decoded : null;
        }
        if (!isset($cipher['key'])) {
            return null;
        }
        try {
            $plain = $cipher['decryptText']($preview, messageAad((int) $row['userId'], (int) $row['createdAt']));
            $decoded = json_decode($plain, true);
            return is_array($decoded) ? $decoded : null;
        } catch (Throwable $e) {
            error_log('解密消息 ' . $row['id'] . ' 预览失败：' . $e->getMessage());
            return null;
        }
    };

    /** 把消息行映射为 API 消息对象。 */
    $mapMessage = function (array $row) use ($decryptBody, $decryptPreview): array {
        $message = [
            'id' => (int) $row['id'],
            'userId' => (int) $row['userId'],
            'username' => $row['username'],
            'body' => $decryptBody($row),
            'createdAt' => (int) $row['createdAt'],
            'preview' => $decryptPreview($row),
            'image' => null,
        ];
        if (!empty($row['imageId'])) {
            $message['image'] = [
                'id' => $row['imageId'],
                'url' => '/media/' . $row['imageId'],
                'mimeType' => $row['imageMimeType'],
                'width' => (int) $row['imageWidth'],
                'height' => (int) $row['imageHeight'],
                'byteSize' => (int) $row['imageByteSize'],
            ];
        }
        return $message;
    };

    return [
        /** 插入一条消息（可能含图片）。 */
        'insert' => function (array $params) use ($pdo, $cipher, $insertMessage, $insertImage, $mapMessage): array {
            $userId = $params['userId'];
            $username = $params['username'];
            $body = $params['body'];
            $image = $params['image'] ?? null;
            $preview = $params['preview'] ?? null;
            $createdAt = $params['createdAt'] ?? nowMs();

            $imageId = null;
            $storedBody = isset($cipher['key'])
                ? $cipher['encryptText']($body, messageAad($userId, $createdAt))
                : $body;
            $storedPreview = null;
            if ($preview !== null) {
                $jsonPreview = json_encode($preview, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                $storedPreview = isset($cipher['key'])
                    ? $cipher['encryptText']($jsonPreview, messageAad($userId, $createdAt))
                    : $jsonPreview;
            }

            $pdo->beginTransaction();
            try {
                if ($image !== null) {
                    $imageId = $image['id'];
                    $insertImage->execute([
                        'id' => $imageId,
                        'u' => $userId,
                        'm' => $image['mimeType'],
                        'w' => $image['width'],
                        'h' => $image['height'],
                        'b' => $image['byteSize'],
                        'd' => isset($cipher['key']) ? $cipher['encryptBytes']($image['data'], imageAad($imageId)) : $image['data'],
                        'c' => $createdAt,
                    ]);
                }

                $insertMessage->execute([
                    'u' => $userId,
                    'n' => $username,
                    'b' => $storedBody,
                    'i' => $imageId,
                    'p' => $storedPreview,
                    'c' => $createdAt,
                ]);
                $messageId = (int) $pdo->lastInsertId();
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $e;
            }

            $row = [
                'id' => $messageId,
                'userId' => $userId,
                'username' => $username,
                'body' => $body,
                'createdAt' => $createdAt,
                'preview' => $preview,
                'imageId' => $imageId,
            ];
            if ($image !== null) {
                $row['imageMimeType'] = $image['mimeType'];
                $row['imageWidth'] = $image['width'];
                $row['imageHeight'] = $image['height'];
                $row['imageByteSize'] = $image['byteSize'];
            }
            return $mapMessage($row);
        },

        /** 取最近 N 条消息（升序返回）。 */
        'recent' => function (int $limit = 100) use ($recent, $mapMessage): array {
            $recent->bindValue('lim', $limit, PDO::PARAM_INT);
            $recent->execute();
            $rows = array_reverse($recent->fetchAll());
            return array_map($mapMessage, $rows);
        },

        /** 取 id > afterId 的消息。 */
        'after' => function (int $afterId, int $limit = 200) use ($after, $mapMessage): array {
            $after->bindValue('id', $afterId, PDO::PARAM_INT);
            $after->bindValue('lim', $limit, PDO::PARAM_INT);
            $after->execute();
            $rows = $after->fetchAll();
            return array_map($mapMessage, $rows);
        },

        /** 按 ID 取图片（解密 data 后返回）。 */
        'getImage' => function (string $imageId) use ($imageById, $cipher): ?array {
            $imageById->execute(['id' => $imageId]);
            $row = $imageById->fetch();
            if (!$row) {
                return null;
            }
            $data = $row['data'];
            if (isEncryptedBytes($data)) {
                if (!isset($cipher['key'])) {
                    return null;
                }
                try {
                    $data = $cipher['decryptBytes']($data, imageAad($imageId));
                } catch (Throwable $e) {
                    error_log('解密图片 ' . $imageId . ' 失败：' . $e->getMessage());
                    return null;
                }
            }
            $row['data'] = $data;
            return $row;
        },

        'counts' => function () use ($countMessages, $countImages): array {
            $countMessages->execute();
            $countImages->execute();
            return [
                'messages' => (int) $countMessages->fetchColumn(),
                'images' => (int) $countImages->fetchColumn(),
            ];
        },

        /** 删除全部消息与图片。返回删除条数。 */
        'clear' => function () use ($pdo, $countMessages, $countImages, $deleteMessages, $deleteImages): array {
            $counts = [
                'messages' => (int) $countMessages->fetchColumn(),
                'images' => (int) $countImages->fetchColumn(),
            ];
            // ALTER TABLE 会隐式提交，因此先删除+commit，再做 AUTO_INCREMENT 重置。
            $pdo->beginTransaction();
            try {
                $deleteMessages->execute();
                $deleteImages->execute();
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $e;
            }
            $pdo->exec('ALTER TABLE messages AUTO_INCREMENT = 1');
            return $counts;
        },
    ];
}

/**
 * 注册配额、封禁/设置、用户统计等其余数据访问。
 */
function quotaAndAdminQueries(PDO $pdo): array
{
    $countRegs = $pdo->prepare('SELECT COUNT(*) AS c FROM registration_ips WHERE ip_hash = :h AND month_key = :m');
    $insertReg = $pdo->prepare('INSERT INTO registration_ips (ip_hash, month_key, user_id, created_at) VALUES (:h,:m,:u,:c)');
    $purgeRegs = $pdo->prepare('DELETE FROM registration_ips WHERE month_key < :m');
    $findIpBan = $pdo->prepare('SELECT ip, reason, created_at AS createdAt FROM ip_bans WHERE ip_hash = :h');
    $upsertIpBan = $pdo->prepare('INSERT INTO ip_bans (ip_hash, ip, reason, created_at, created_by) VALUES (:h,:i,:r,:c,:b) ON DUPLICATE KEY UPDATE ip = VALUES(ip), reason = VALUES(reason), created_at = VALUES(created_at), created_by = VALUES(created_by)');
    $deleteIpBan = $pdo->prepare('DELETE FROM ip_bans WHERE ip_hash = :h');
    $listIpBans = $pdo->prepare('SELECT ip, reason, created_at AS createdAt FROM ip_bans ORDER BY created_at DESC');
    $getSetting = $pdo->prepare('SELECT setting_val AS v FROM app_settings WHERE setting_key = :k');
    $upsertSetting = $pdo->prepare('INSERT INTO app_settings (setting_key, setting_val) VALUES (:k,:v) ON DUPLICATE KEY UPDATE setting_val = VALUES(setting_val)');
    $countUsers = $pdo->prepare('SELECT COUNT(*) AS c FROM users');

    return [
        'countRegistrations' => function (string $ipHash, string $monthKey) use ($countRegs): int {
            $countRegs->execute(['h' => $ipHash, 'm' => $monthKey]);
            return (int) $countRegs->fetchColumn();
        },
        'insertRegistration' => function (string $ipHash, string $monthKey, int $userId, int $createdAt) use ($insertReg): void {
            $insertReg->execute(['h' => $ipHash, 'm' => $monthKey, 'u' => $userId, 'c' => $createdAt]);
        },
        'purgeRegistrations' => function (string $monthKey) use ($purgeRegs): void {
            $purgeRegs->execute(['m' => $monthKey]);
        },
        'findIpBan' => function (string $ipHash) use ($findIpBan): ?array {
            $findIpBan->execute(['h' => $ipHash]);
            $row = $findIpBan->fetch();
            if (!$row) {
                return null;
            }
            return ['ip' => $row['ip'], 'reason' => $row['reason'] ?? null, 'createdAt' => (int) $row['createdAt']];
        },
        'upsertIpBan' => function (array $p) use ($upsertIpBan): void {
            $upsertIpBan->execute([
                'h' => $p['ipHash'], 'i' => $p['ip'], 'r' => $p['reason'] ?? null,
                'c' => $p['createdAt'] ?? nowMs(), 'b' => $p['createdBy'] ?? null,
            ]);
        },
        'deleteIpBan' => function (string $ipHash) use ($deleteIpBan): void {
            $deleteIpBan->execute(['h' => $ipHash]);
        },
        'listIpBans' => function () use ($listIpBans): array {
            $listIpBans->execute();
            $rows = $listIpBans->fetchAll();
            return array_map(fn ($r) => ['ip' => $r['ip'], 'reason' => $r['reason'] ?? null, 'createdAt' => (int) $r['createdAt']], $rows);
        },
        'getSetting' => function (string $key) use ($getSetting): ?string {
            $getSetting->execute(['k' => $key]);
            $v = $getSetting->fetchColumn();
            return $v === false ? null : (string) $v;
        },
        'upsertSetting' => function (string $key, string $value) use ($upsertSetting): void {
            $upsertSetting->execute(['k' => $key, 'v' => $value]);
        },
        'countUsers' => function () use ($countUsers): int {
            $countUsers->execute();
            return (int) $countUsers->fetchColumn();
        },
    ];
}

/**
 * 在事务里检查注册配额并创建用户，防止并发绕过。
 * @return array{created:bool,user?:array,registeredAt?:int}
 */
function createUserWithRegistrationSlot(PDO $pdo, array $p): array
{
    $limit = $p['limit'] ?? 1;
    $createdAt = $p['createdAt'] ?? nowMs();
    $insertUser = $pdo->prepare('INSERT INTO users (username, username_key, password_hash, created_at) VALUES (:u,:k,:h,:c)');
    $countRegs = $pdo->prepare('SELECT COUNT(*) AS c FROM registration_ips WHERE ip_hash = :h AND month_key = :m');
    $latestReg = $pdo->prepare('SELECT created_at AS c FROM registration_ips WHERE ip_hash = :h AND month_key = :m ORDER BY created_at DESC LIMIT 1');
    $insertReg = $pdo->prepare('INSERT INTO registration_ips (ip_hash, month_key, user_id, created_at) VALUES (:h,:m,:u,:c)');

    $pdo->beginTransaction();
    try {
        $countRegs->execute(['h' => $p['ipHash'], 'm' => $p['monthKey']]);
        $used = (int) $countRegs->fetchColumn();
        if ($used >= $limit) {
            $latestReg->execute(['h' => $p['ipHash'], 'm' => $p['monthKey']]);
            $latest = $latestReg->fetchColumn();
            $pdo->rollBack();
            return ['created' => false, 'registeredAt' => $latest === false ? null : (int) $latest];
        }

        $insertUser->execute(['u' => $p['username'], 'k' => $p['usernameKey'], 'h' => $p['passwordHash'], 'c' => $createdAt]);
        $userId = (int) $pdo->lastInsertId();
        $insertReg->execute(['h' => $p['ipHash'], 'm' => $p['monthKey'], 'u' => $userId, 'c' => $createdAt]);
        $pdo->commit();

        return [
            'created' => true,
            'user' => ['id' => $userId, 'username' => $p['username'], 'usernameKey' => $p['usernameKey']],
        ];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/** 创建管理员账号（绕过每 IP 每月配额），仅用于启动引导。 */
function createAdminUser(PDO $pdo, array $p): array
{
    $stmt = $pdo->prepare('INSERT INTO users (username, username_key, password_hash, created_at, is_admin) VALUES (:u,:k,:h,:c,1)');
    $stmt->execute([
        'u' => $p['username'], 'k' => $p['usernameKey'],
        'h' => $p['passwordHash'], 'c' => $p['createdAt'] ?? nowMs(),
    ]);
    return [
        'id' => (int) $pdo->lastInsertId(),
        'username' => $p['username'],
        'usernameKey' => $p['usernameKey'],
        'isAdmin' => true,
    ];
}

/** 统计概览。 */
function getStats(PDO $pdo): array
{
    return [
        'users' => (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(),
        'messages' => (int) $pdo->query('SELECT COUNT(*) FROM messages')->fetchColumn(),
        'images' => (int) $pdo->query('SELECT COUNT(*) FROM images')->fetchColumn(),
    ];
}
