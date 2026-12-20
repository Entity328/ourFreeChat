<?php

declare(strict_types=1);

/**
 * 应用逻辑：路由处理函数、会话、SSE、管理员接口等。
 * 入口由 public/index.php 调用。
 */

const SESSION_COOKIE = 'sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_JSON_BYTES = 16 * 1024;
const MAX_CHAT_BODY_BYTES = MAX_IMAGE_DATA_URL_LENGTH + 64 * 1024;
const CHAT_HISTORY_LIMIT = 100;

const HTML_CSP = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; frame-src 'none'; form-action 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-attr 'none'; img-src 'self' blob:; font-src 'self'; connect-src 'self'; worker-src 'none'; manifest-src 'none'; trusted-types 'none'; require-trusted-types-for 'script'";

/** 被封禁 IP 访问页面时返回的静态提示页；不含任何用户可控内容。 */
const BANNED_PAGE = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>访问受限</title></head><body><h1>访问受限</h1><p>该 IP 已被管理员封禁，如有疑问请联系管理员。</p></body></html>';

/** HTTP 业务异常。 */
class HttpError extends Exception
{
    public array $headers;
    public function __construct(int $status, string $message, array $headers = [])
    {
        parent::__construct($message, $status);
        $this->headers = $headers;
    }
}

/** 发送 JSON 响应并结束。 */
function sendJson(int $status, array $payload, array $extraHeaders = [], bool $exit = true): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    foreach ($extraHeaders as $k => $v) {
        header("$k: $v");
    }
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($exit) {
        exit;
    }
}

/** 302 重定向并结束。 */
function redirect(string $location, bool $exit = true): void
{
    http_response_code(302);
    header('Location: ' . $location);
    header('Content-Length: 0');
    header('Cache-Control: no-store');
    if ($exit) {
        exit;
    }
}

/** 设置统一安全响应头。 */
function setCommonHeaders(): void
{
    header('Content-Security-Policy: ' . HTML_CSP);
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('X-Permitted-Cross-Domain-Policies: none');
    header('X-XSS-Protection: 0');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
}

/** 解析 Cookie 头（取自 $_SERVER['HTTP_COOKIE']）。 */
function parseCookies(): array
{
    $cookies = [];
    $header = $_SERVER['HTTP_COOKIE'] ?? '';
    if ($header === '') {
        return $cookies;
    }
    foreach (explode(';', $header) as $part) {
        $index = strpos($part, '=');
        if ($index === false) {
            continue;
        }
        $name = trim(substr($part, 0, $index));
        $rawValue = trim(substr($part, $index + 1));
        $cookies[$name] = rawurldecode($rawValue);
    }
    return $cookies;
}

/** 跨站请求来源校验：POST 时检查 Origin 与 Sec-Fetch-Site。 */
function requestOriginIsAllowed(): bool
{
    $fetchSite = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? '';
    if (is_string($fetchSite) && $fetchSite !== '' && $fetchSite !== 'same-origin' && $fetchSite !== 'none') {
        return false;
    }

    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin === '') {
        return true; // curl 等非浏览器客户端
    }
    $parsed = parse_url($origin);
    if (!$parsed || !isset($parsed['scheme'], $parsed['host'])) {
        return false;
    }
    $scheme = strtolower($parsed['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return false;
    }
    $host = $_SERVER['HTTP_HOST'] ?? '';
    return $parsed['host'] === $host;
}

/** 读取 JSON 请求体。 */
function readJson(int $maxBytes = MAX_JSON_BYTES): array
{
    $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($contentType !== 'application/json') {
        throw new HttpError(415, '请使用 application/json 提交数据');
    }

    $raw = file_get_contents('php://input');
    if ($raw === false) {
        throw new HttpError(400, '读取请求失败');
    }
    if (strlen($raw) === 0) {
        throw new HttpError(400, '请求体不能为空');
    }
    if (strlen($raw) > $maxBytes) {
        throw new HttpError(413, '请求体过大');
    }

    $data = json_decode($raw, true);
    if (!is_array($data)) {
        throw new HttpError(400, 'JSON 格式不正确');
    }
    // 拒绝顶层 JSON 数组（与 Node 一致：必须是 JSON 对象）。
    if (array_is_list($data) && (count($data) === 0 || array_key_exists(0, $data))) {
        throw new HttpError(400, '请求体必须是 JSON 对象');
    }
    return $data;
}

/**
 * 启动并返回应用。
 */
function bootstrapApp(array $config): array
{
    $pdo = openDatabase(['dsn' => $config['db']['dsn'], 'user' => $config['db']['user'], 'pass' => $config['db']['pass']]);

    $users = userQueries($pdo);
    $sessions = sessionQueries($pdo);
    $qa = quotaAndAdminQueries($pdo);

    // 清空聊天记录后，密钥已销毁；重启（清除 chat_key_destroyed 标记）前不再生成新密钥。
    $keyDestroyed = $qa['getSetting']('chat_key_destroyed') === '1';
    $cipher = null;
    if (!$keyDestroyed) {
        $keyInfo = loadOrCreateKey($config['keyFile']);
        $cipher = createContentCipher($keyInfo['key']);
    }
    $content = contentQueries($pdo, $cipher);

    // 启动清理过期会话与旧月份注册配额。
    $sessions['purge'](nowMs());
    $qa['purgeRegistrations'](registrationMonthKey());

    // IP 摘要密钥。
    $configuredSecret = $config['ipHashSecret'];
    if ($configuredSecret !== '' && strlen($configuredSecret) < 16) {
        throw new RuntimeException('IP_HASH_SECRET 至少需要 16 个字符');
    }
    if ($configuredSecret === '') {
        $configuredSecret = $qa['getSetting']('ip_hash_secret') ?? '';
    }
    if ($configuredSecret === '') {
        $configuredSecret = bin2hex(random_bytes(32));
        $qa['upsertSetting']('ip_hash_secret', $configuredSecret);
    }

    // 管理员引导。
    bootstrapAdmin($config, $users, $sessions, $pdo);

    $keyLoaded = isset($cipher['key']);

    $previewer = createPreviewer([
        'server' => $config['veilprox']['server'],
        'serverID' => $config['veilprox']['sni'],
        'keyHex' => $config['veilprox']['key'],
        'insecure' => $config['veilprox']['insecure'],
    ]);

    return [
        'config' => $config,
        'pdo' => $pdo,
        'cipher' => $cipher,
        'users' => $users,
        'sessions' => $sessions,
        'content' => $content,
        'qa' => $qa,
        'ipHashSecret' => $configuredSecret,
        'keyLoaded' => $keyLoaded,
        'previewer' => $previewer,
        'registerMonthlyLimit' => $config['registerMonthlyLimit'],
    ];
}

/** 管理员引导：创建/提升/重置密码。 */
function bootstrapAdmin(array $config, array $users, array $sessions, PDO $pdo): void
{
    $rawUsername = $config['adminUsername'];
    $rawPassword = $config['adminPassword'];
    $resetPassword = $config['adminResetPassword'];

    if ($rawUsername === '' && $rawPassword === '') {
        return;
    }
    if ($rawUsername === '') {
        throw new RuntimeException('设置 ADMIN_PASSWORD 时必须同时设置 ADMIN_USERNAME');
    }

    $identity = parseUsername($rawUsername);
    if (!$identity['ok']) {
        throw new RuntimeException('ADMIN_USERNAME 无效：' . $identity['error']);
    }

    $existing = $users['findByKey']($identity['usernameKey']);

    if (!$existing && $rawPassword === '') {
        throw new RuntimeException('创建管理员需要同时设置 ADMIN_PASSWORD');
    }
    if ($rawPassword !== '') {
        $passwordError = passwordProblem($rawPassword);
        if ($passwordError) {
            throw new RuntimeException('ADMIN_PASSWORD 无效：' . $passwordError);
        }
    }

    $passwordHash = (!$existing || $resetPassword) && $rawPassword !== ''
        ? hashPassword($rawPassword)
        : null;

    if (!$existing) {
        createAdminUser($pdo, [
            'username' => $identity['username'],
            'usernameKey' => $identity['usernameKey'],
            'passwordHash' => $passwordHash,
        ]);
        return;
    }

    if (!$existing['isAdmin']) {
        $users['setAdmin']($existing['id'], true);
    }
    if ($passwordHash !== null) {
        $users['updatePassword']($existing['id'], $passwordHash);
        $sessions['deleteUser']($existing['id']);
    }
}

/** 设置会话 Cookie。 */
function setSessionCookie(string $token, bool $secure): void
{
    $secureFlag = $secure ? '; Secure' : '';
    header('Set-Cookie: ' . SESSION_COOKIE . '=' . $token . '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' . (int) floor(SESSION_TTL_MS / 1000) . $secureFlag);
}

function clearSessionCookie(bool $secure): void
{
    $secureFlag = $secure ? '; Secure' : '';
    header('Set-Cookie: ' . SESSION_COOKIE . '=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' . $secureFlag);
}

/** 签发一个新会话。 */
function issueSession(array $app, int $userId): string
{
    $token = createSessionToken();
    $now = nowMs();
    $app['sessions']['create'](hashSessionToken($token), $userId, $now, $now + SESSION_TTL_MS);
    return $token;
}

/** 从 Cookie 读取当前会话。 */
function getSession(array $app): ?array
{
    $cookies = parseCookies();
    $token = $cookies[SESSION_COOKIE] ?? null;
    if ($token === null || strlen($token) > 200) {
        return null;
    }
    $tokenHash = hashSessionToken($token);
    return $app['sessions']['find']($tokenHash, nowMs());
}

/**
 * 需要登录的接口统一走这里：被删除的会话返回 401，被封禁的账号立即失效返回 403。
 */
function requireSession(array $app, bool $admin = false): array
{
    $session = getSession($app);
    if (!$session) {
        throw new HttpError(401, '未登录或登录已过期');
    }
    if ($session['user']['isBanned']) {
        $app['sessions']['delete']($session['tokenHash']);
        throw new HttpError(403, '该账号已被管理员封禁');
    }
    if ($admin && !$session['user']['isAdmin']) {
        throw new HttpError(403, '需要管理员权限');
    }
    return $session;
}

/** 页面路由使用的会话检查：被封禁的账号会被立即登出。 */
function pageSession(array $app): ?array
{
    $session = getSession($app);
    if (!$session) {
        return null;
    }
    if ($session['user']['isBanned']) {
        $app['sessions']['delete']($session['tokenHash']);
        return null;
    }
    return $session;
}

/** 禁言错误。 */
function muteError(array $user, ?int $nowMs = null): ?HttpError
{
    $now = $nowMs ?? nowMs();
    if ($user['mutedUntil'] === -1) {
        return new HttpError(403, '你已被管理员永久禁言');
    }
    if ($user['mutedUntil'] > $now) {
        $minutes = max(1, (int) ceil(($user['mutedUntil'] - $now) / 60000));
        return new HttpError(403, '你已被管理员禁言，约 ' . $minutes . ' 分钟后解除');
    }
    return null;
}

/** 客户端 IP（依 trustProxy）。 */
function clientIp(array $app): string
{
    return resolveClientIp($_SERVER, $app['config']['trustProxy']);
}

/** IP 封禁的 HMAC 摘要。 */
function ipBanKey(array $app, string $ip): string
{
    return hashClientIp(ipQuotaKey($ip), $app['ipHashSecret']);
}

/** 规格化理由。 */
function normalizeReason(mixed $value): ?string
{
    if ($value === null || $value === '') {
        return null;
    }
    if (!is_string($value)) {
        throw new HttpError(400, '理由格式不正确');
    }
    $reason = trim($value);
    if ($reason === '') {
        return null;
    }
    if (mb_strlen($reason, 'UTF-8') > 200) {
        throw new HttpError(400, '理由不能超过 200 个字符');
    }
    return $reason;
}

/** 目标用户解析（按 userId）。 */
function targetUser(array $app, mixed $userId): array
{
    if (!is_int($userId) && !(is_string($userId) && ctype_digit($userId))) {
        throw new HttpError(400, 'userId 不正确');
    }
    $id = (int) $userId;
    if ($id <= 0) {
        throw new HttpError(400, 'userId 不正确');
    }
    $user = $app['users']['findById']($id);
    if (!$user) {
        throw new HttpError(404, '用户不存在');
    }
    return $user;
}

function registrationLimitError(array $app, int $now): HttpError
{
    $message = $app['registerMonthlyLimit'] === 1
        ? '该 IP 本月已注册过账号，每个 IP 每月只能注册 1 个账号'
        : '该 IP 本月注册次数已达上限（每月 ' . $app['registerMonthlyLimit'] . ' 个）';
    return new HttpError(429, $message, ['Retry-After' => (string) secondsUntilNextMonth($now)]);
}

/** 注册接口。 */
function handleRegister(array $app, array $body): void
{
    $identity = parseUsername($body['username'] ?? null);
    if (!$identity['ok']) {
        throw new HttpError(400, $identity['error']);
    }
    $passwordError = passwordProblem($body['password'] ?? null);
    if ($passwordError) {
        throw new HttpError(400, $passwordError);
    }

    $ip = clientIp($app);
    $now = nowMs();
    $currentMonth = registrationMonthKey($now);
    $ipHash = hashClientIp(ipQuotaKey($ip), $app['ipHashSecret']);

    if ($app['qa']['countRegistrations']($ipHash, $currentMonth) >= $app['registerMonthlyLimit']) {
        throw registrationLimitError($app, $now);
    }

    $passwordHash = hashPassword($body['password']);

    try {
        $result = createUserWithRegistrationSlot($app['pdo'], [
            'username' => $identity['username'],
            'usernameKey' => $identity['usernameKey'],
            'passwordHash' => $passwordHash,
            'ipHash' => $ipHash,
            'monthKey' => $currentMonth,
            'limit' => $app['registerMonthlyLimit'],
            'createdAt' => $now,
        ]);
    } catch (Throwable $e) {
        if (isUniqueConstraintError($e)) {
            throw new HttpError(409, '该用户名已被使用');
        }
        throw $e;
    }

    if (!$result['created']) {
        throw registrationLimitError($app, $now);
    }

    $token = issueSession($app, $result['user']['id']);
    setSessionCookie($token, $app['config']['cookieSecure']);
    sendJson(201, [
        'message' => '注册成功',
        'user' => ['id' => $result['user']['id'], 'username' => $result['user']['username']],
    ]);
}

/** 登录接口。 */
function handleLogin(array $app, array $body): void
{
    $username = $body['username'] ?? null;
    $password = $body['password'] ?? null;
    if (!is_string($username) || !is_string($password)) {
        throw new HttpError(400, '请输入用户名和密码');
    }

    $identity = parseUsername($username);
    $passwordIsValid = passwordProblem($password) === null;
    $inputUsernameKey = $identity['ok']
        ? $identity['usernameKey']
        : strtolower(mb_substr($username, 0, 80, 'UTF-8'));
    $ip = clientIp($app);

    $user = $identity['ok'] ? $app['users']['findByKey']($identity['usernameKey']) : null;
    $storedHash = $user['passwordHash'] ?? null;
    // 不存在用户时也执行一次同等代价哈希，降低用户名枚举时间差异。
    $passwordOk = verifyPassword($passwordIsValid ? $password : '', $storedHash);

    if (!$identity['ok'] || !$passwordIsValid || !$user || !$passwordOk) {
        throw new HttpError(401, '用户名或密码错误');
    }

    if ($user['isBanned']) {
        throw new HttpError(403, '该账号已被管理员封禁');
    }

    $existing = getSession($app);
    if ($existing) {
        $app['sessions']['delete']($existing['tokenHash']);
    }

    $token = issueSession($app, $user['id']);
    setSessionCookie($token, $app['config']['cookieSecure']);
    sendJson(200, [
        'message' => '登录成功',
        'user' => ['id' => $user['id'], 'username' => $user['username']],
    ]);
}

/** 登出接口。 */
function handleLogout(array $app): void
{
    $session = getSession($app);
    if ($session) {
        $app['sessions']['delete']($session['tokenHash']);
    }
    clearSessionCookie($app['config']['cookieSecure']);
    sendJson(200, ['ok' => true]);
}

/** 当前用户接口。 */
function handleMe(array $app): void
{
    $session = requireSession($app);
    sendJson(200, ['user' => $session['user']]);
}

/** 消息列表 / 发送。 */
function handleMessages(array $app): void
{
    $session = requireSession($app);
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

    if ($method === 'GET') {
        $after = $_GET['after'] ?? null;
        if ($after !== null) {
            if (!ctype_digit($after)) {
                throw new HttpError(400, 'after 参数不正确');
            }
            $messages = $app['content']['after']((int) $after, 200);
        } else {
            $messages = $app['content']['recent'](CHAT_HISTORY_LIMIT);
        }
        sendJson(200, ['messages' => $messages]);
        return;
    }

    if ($method !== 'POST') {
        throw new HttpError(405, '请求方法不允许', ['Allow' => 'GET, POST']);
    }

    if (!$app['keyLoaded']) {
        throw new HttpError(503, '聊天记录已清空，加密密钥已销毁；请重启服务后继续发送');
    }

    $muted = muteError($session['user']);
    if ($muted) {
        throw $muted;
    }

    $body = readJson(MAX_CHAT_BODY_BYTES);
    $hasImage = array_key_exists('image', $body) && $body['image'] !== null;

    $text = '';
    if (array_key_exists('text', $body) && $body['text'] !== null) {
        if (!is_string($body['text'])) {
            throw new HttpError(400, '消息格式不正确');
        }
        $normalized = normalizeMessage($body['text']);
        if (!$normalized['ok'] && $normalized['code'] !== 'empty') {
            throw new HttpError(400, $normalized['error']);
        }
        $text = $normalized['ok'] ? $normalized['text'] : '';
    }

    // 链接预览。
    $preview = null;
    if ($text !== '' && $app['previewer']['enabled']) {
        $url = extractUrl($text);
        if ($url !== null) {
            $preview = $app['previewer']['preview']($url);
        }
    }

    $image = null;
    if ($hasImage) {
        if (!is_array($body['image']) || array_is_list($body['image']) || !isset($body['image']['dataUrl']) || !is_string($body['image']['dataUrl'])) {
            throw new HttpError(400, '图片数据格式不正确');
        }
        $parsedImage = parseImageDataUrl($body['image']['dataUrl']);
        if (!$parsedImage['ok']) {
            throw new HttpError(400, $parsedImage['error']);
        }
        $image = $parsedImage['image'];
        $image['id'] = b64url(random_bytes(16));
    }

    if ($text === '' && $image === null) {
        throw new HttpError(400, '消息不能为空');
    }

    $message = $app['content']['insert']([
        'userId' => $session['user']['id'],
        'username' => $session['user']['username'],
        'body' => $text,
        'image' => $image,
        'preview' => $preview,
    ]);

    sendJson(201, ['message' => $message]);
}

/** 图片媒体接口。 */
function handleMedia(array $app, string $pathname): void
{
    requireSession($app);
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method !== 'GET' && $method !== 'HEAD') {
        throw new HttpError(405, '请求方法不允许', ['Allow' => 'GET, HEAD']);
    }

    $imageId = substr($pathname, strlen('/media/'));
    if (preg_match('/^[A-Za-z0-9_-]{22}$/', $imageId) !== 1) {
        throw new HttpError(404, '图片不存在');
    }

    $image = $app['content']['getImage']($imageId);
    if (!$image) {
        throw new HttpError(404, '图片不存在');
    }

    $extension = imageExtension($image['mimeType']);
    if ($extension === null) {
        throw new HttpError(404, '图片不存在');
    }

    header('Content-Type: ' . $image['mimeType']);
    header('Content-Length: ' . strlen($image['data']));
    header('Cache-Control: private, max-age=31536000, immutable');
    header('ETag: "' . $imageId . '"');
    header('Content-Disposition: inline; filename="' . $imageId . '.' . $extension . '"');
    header('Content-Security-Policy: default-src \'none\'; sandbox');
    header('X-Content-Type-Options: nosniff');

    if ($method === 'HEAD') {
        http_response_code(200);
        exit;
    }

    http_response_code(200);
    echo $image['data'];
    exit;
}

/**
 * SSE 实时推送。
 *
 * PHP-FPM 场景下长连接会占用 worker，因此采用“快照 + 轮询”：
 * 先发历史快照，然后循环轮询数据库拉取新消息，并在会话失效/封禁时推送事件。
 */
function handleSse(array $app): void
{
    $session = requireSession($app);

    header('Content-Type: text/event-stream; charset=utf-8');
    header('Cache-Control: no-cache, no-transform');
    header('X-Accel-Buffering: no');
    header('Connection: keep-alive');

    $isCli = (PHP_SAPI === 'cli');
    if (!$isCli) {
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
    }

    echo "retry: 3000\n\n";
    flushCli();

    $snapshot = $app['content']['recent'](CHAT_HISTORY_LIMIT);
    echo "event: snapshot\ndata: " . json_encode(['messages' => $snapshot], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n\n";
    flushCli();

    $lastSeenId = count($snapshot) > 0 ? $snapshot[count($snapshot) - 1]['id'] : 0;
    $presence = ['online' => 1, 'users' => [$session['user']['username']]];
    echo "event: presence\ndata: " . json_encode($presence, JSON_UNESCAPED_UNICODE) . "\n\n";
    flushCli();

    // 轮询新消息；会话失效（被删/封禁）则结束。
    $start = nowMs();
    $maxRuntime = 25 * 1000;

    while ((nowMs() - $start) < $maxRuntime) {
        $check = $app['sessions']['find']($session['tokenHash'], nowMs());
        if (!$check) {
            break;
        }
        if ($check['user']['isBanned']) {
            echo "event: banned\ndata: " . json_encode(['reason' => null]) . "\n\n";
            flushCli();
            break;
        }

        $new = $app['content']['after']($lastSeenId, 200);
        foreach ($new as $msg) {
            echo "event: chat\ndata: " . json_encode($msg, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n\n";
            if ($msg['id'] > $lastSeenId) {
                $lastSeenId = $msg['id'];
            }
        }
        if (count($new) > 0) {
            flushCli();
        }

        echo ": ping\n\n";
        flushCli();

        usleep(1500000); // 1.5s 轮询间隔
    }

    exit;
}

function flushCli(): void
{
    if (ob_get_level() > 0) {
        ob_flush();
    }
    flush();
}

/** 管理概览。 */
function handleAdminOverview(array $app): void
{
    requireSession($app, true);
    sendJson(200, [
        'now' => nowMs(),
        'keyLoaded' => $app['keyLoaded'],
        'stats' => getStats($app['pdo']),
        'users' => $app['users']['list'](),
        'ipBans' => $app['qa']['listIpBans'](),
    ]);
}

/** 封禁账号。 */
function handleAdminBanUser(array $app, array $body): void
{
    $admin = requireSession($app, true);
    $target = targetUser($app, $body['userId'] ?? null);

    if ($target['id'] === $admin['user']['id']) {
        throw new HttpError(400, '不能封禁自己');
    }
    if ($target['isAdmin']) {
        throw new HttpError(400, '不能封禁其他管理员账号');
    }

    $reason = normalizeReason($body['reason'] ?? null);
    $app['users']['setBan']($target['id'], true, $reason);
    $app['sessions']['deleteUser']($target['id']);
    sendJson(200, ['ok' => true]);
}

/** 解封账号。 */
function handleAdminUnbanUser(array $app, array $body): void
{
    requireSession($app, true);
    $target = targetUser($app, $body['userId'] ?? null);
    $app['users']['setBan']($target['id'], false, null);
    sendJson(200, ['ok' => true]);
}

/** 禁言账号。 */
function handleAdminMuteUser(array $app, array $body): void
{
    $admin = requireSession($app, true);
    $target = targetUser($app, $body['userId'] ?? null);

    if ($target['id'] === $admin['user']['id']) {
        throw new HttpError(400, '不能禁言自己');
    }
    if ($target['isAdmin']) {
        throw new HttpError(400, '不能禁言其他管理员账号');
    }

    $durationMinutes = $body['durationMinutes'] ?? null;
    if (!is_int($durationMinutes) && !(is_string($durationMinutes) && ctype_digit($durationMinutes))) {
        throw new HttpError(400, '禁言时长必须是 0（永久）或 1–525600 分钟');
    }
    $durationMinutes = (int) $durationMinutes;
    if ($durationMinutes < 0 || $durationMinutes > 525600) {
        throw new HttpError(400, '禁言时长必须是 0（永久）或 1–525600 分钟');
    }

    $reason = normalizeReason($body['reason'] ?? null);
    $mutedUntil = $durationMinutes === 0 ? -1 : nowMs() + $durationMinutes * 60 * 1000;

    $app['users']['setMute']($target['id'], $mutedUntil, $reason);
    sendJson(200, ['ok' => true, 'mutedUntil' => $mutedUntil]);
}

/** 解除禁言。 */
function handleAdminUnmuteUser(array $app, array $body): void
{
    requireSession($app, true);
    $target = targetUser($app, $body['userId'] ?? null);
    $app['users']['setMute']($target['id'], 0, null);
    sendJson(200, ['ok' => true]);
}

/** 封禁 IP。 */
function handleAdminBanIp(array $app, array $body): void
{
    $admin = requireSession($app, true);

    $ip = normalizeIp($body['ip'] ?? null);
    if (!$ip) {
        throw new HttpError(400, 'IP 地址格式不正确');
    }

    $key = ipQuotaKey($ip);
    if ($key === ipQuotaKey(clientIp($app))) {
        throw new HttpError(400, '不能封禁自己当前使用的 IP');
    }

    $reason = normalizeReason($body['reason'] ?? null);
    $app['qa']['upsertIpBan']([
        'ipHash' => hashClientIp($key, $app['ipHashSecret']),
        'ip' => $ip,
        'reason' => $reason,
        'createdBy' => $admin['user']['id'],
    ]);
    sendJson(200, ['ok' => true]);
}

/** 解封 IP。 */
function handleAdminUnbanIp(array $app, array $body): void
{
    requireSession($app, true);
    $ip = normalizeIp($body['ip'] ?? null);
    if (!$ip) {
        throw new HttpError(400, 'IP 地址格式不正确');
    }
    $app['qa']['deleteIpBan'](hashClientIp(ipQuotaKey($ip), $app['ipHashSecret']));
    sendJson(200, ['ok' => true]);
}

/**
 * 清空聊天记录：删除全部消息与图片，然后销毁加密密钥。
 * 清空后设置 chat_key_destroyed 标记，重启（清除标记）前不再生成新密钥、拒绝发送。
 */
function clearChatHistory(array $app): array
{
    $counts = $app['content']['clear']();
    destroyKeyFile($app['config']['keyFile']);
    $app['qa']['upsertSetting']('chat_key_destroyed', '1');
    $app['keyLoaded'] = false;
    return [
        'messages' => $counts['messages'],
        'images' => $counts['images'],
        'keyDestroyed' => true,
        'requiresRestart' => true,
    ];
}

/** 清空聊天记录接口。 */
function handleAdminClearHistory(array $app, array $body): void
{
    requireSession($app, true);
    if (($body['confirm'] ?? null) !== 'CLEAR') {
        throw new HttpError(400, '请输入 CLEAR 以确认清空聊天记录');
    }
    $result = clearChatHistory($app);
    sendJson(200, array_merge(['ok' => true], $result));
}

/** 统一错误处理。 */
function handleAppError(Throwable $e): void
{
    if ($e instanceof HttpError) {
        $headers = $e->headers;
        if (isset($headers['Retry-After'])) {
            header('Retry-After: ' . $headers['Retry-After']);
        }
        sendJson($e->getCode(), ['error' => $e->getMessage()]);
        return;
    }
    error_log('[' . date('c') . '] ' . $e->getMessage() . "\n" . $e->getTraceAsString());
    sendJson(500, ['error' => '服务器内部错误']);
}
