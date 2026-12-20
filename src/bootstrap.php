<?php

declare(strict_types=1);

/**
 * 引导：加载所有依赖库并初始化应用单例。
 * 每个请求都会执行一次。
 */

require_once __DIR__ . '/validation.php';
require_once __DIR__ . '/registration.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/content-crypto.php';
require_once __DIR__ . '/client-ip.php';
require_once __DIR__ . '/rate-limit.php';
require_once __DIR__ . '/image.php';
require_once __DIR__ . '/veilprox.php';
require_once __DIR__ . '/link-preview.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/app.php';

// 加载配置。
$config = loadConfig();

// 校验 IP_HASH_SECRET 长度。
if (($config['ipHashSecret'] ?? '') !== '' && strlen($config['ipHashSecret']) < 16) {
    throw new RuntimeException('IP_HASH_SECRET 至少需要 16 个字符');
}

// 初始化应用（连接 DB、加载密钥、引导管理员）。
$instance = bootstrapApp($config);

// 把应用实例放进全局，供路由使用。
$GLOBALS['__app'] = $instance;

/**
 * 返回应用实例（路由用）。
 */
function app(): array
{
    return $GLOBALS['__app'];
}
