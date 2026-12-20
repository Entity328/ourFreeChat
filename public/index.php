<?php

declare(strict_types=1);

/**
 * 前端控制器 / 路由器（public 目录的唯一入口）。
 * 所有页面、API、媒体、SSE 请求都从这里分发。
 *
 * 使用 PHP 内置服务器时：
 *   php -S 0.0.0.0:3000 -t public public/index.php
 * 或用 Apache/Nginx 把 public 作为文档根目录，index.php 处理请求。
 */

require_once dirname(__DIR__) . '/src/bootstrap.php';

setCommonHeaders();

try {
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    $path = $path === false ? '/' : (string) $path;
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

    $app = app();

    // POST 请求做跨站来源校验。
    if ($method === 'POST' && !requestOriginIsAllowed()) {
        throw new HttpError(403, '非法请求来源');
    }

    // 每个请求按 IP 做封禁检查。
    $ip = clientIp($app);
    $ipBan = $app['qa']['findIpBan'](ipBanKey($app, $ip));
    if ($ipBan) {
        if (str_starts_with($path, '/api/') || str_starts_with($path, '/media/')) {
            $reason = $ipBan['reason'] ? '该 IP 已被管理员封禁：' . $ipBan['reason'] : '该 IP 已被管理员封禁';
            throw new HttpError(403, $reason);
        }
        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        echo BANNED_PAGE;
        exit;
    }

    // 页面路由。
    if ($method === 'GET' || $method === 'HEAD') {
        if ($path === '/' || $path === '/index.html') {
            redirect(pageSession($app) ? '/chat' : '/login');
        }
        if ($path === '/login') {
            if (pageSession($app)) {
                redirect('/chat');
            }
            servePage($app, 'login.html');
        }
        if ($path === '/register') {
            if (pageSession($app)) {
                redirect('/chat');
            }
            servePage($app, 'register.html');
        }
        if ($path === '/chat') {
            if (!pageSession($app)) {
                redirect('/login');
            }
            servePage($app, 'chat.html');
        }
        if ($path === '/admin') {
            $session = pageSession($app);
            if (!$session) {
                redirect('/login');
            }
            if (!$session['user']['isAdmin']) {
                redirect('/chat');
            }
            servePage($app, 'admin.html');
        }
        if (str_starts_with($path, '/media/')) {
            handleMedia($app, $path);
        }
        if ($path === '/style.css') {
            serveAsset($app, 'style.css', 'text/css; charset=utf-8');
        }
        if ($path === '/auth.js') {
            serveAsset($app, 'auth.js', 'text/javascript; charset=utf-8');
        }
        if ($path === '/chat.js') {
            serveAsset($app, 'chat.js', 'text/javascript; charset=utf-8');
        }
        if ($path === '/admin.js') {
            serveAsset($app, 'admin.js', 'text/javascript; charset=utf-8');
        }
        if ($path === '/favicon.ico') {
            http_response_code(204);
            exit;
        }
    }

    // API 路由。
    if ($path === '/api/register') {
        if ($method === 'HEAD') {
            throw new HttpError(405, '请求方法不允许', ['Allow' => 'POST']);
        }
        handleRegister($app, readJson());
    }
    if ($path === '/api/login') {
        handleLogin($app, readJson());
    }
    if ($path === '/api/logout') {
        handleLogout($app);
    }
    if ($path === '/api/me') {
        handleMe($app);
    }
    if ($path === '/api/messages') {
        handleMessages($app);
    }
    if ($path === '/api/stream') {
        handleSse($app);
    }
    if ($path === '/api/admin/overview') {
        handleAdminOverview($app);
    }
    if ($path === '/api/admin/ban-user') {
        handleAdminBanUser($app, readJson());
    }
    if ($path === '/api/admin/unban-user') {
        handleAdminUnbanUser($app, readJson());
    }
    if ($path === '/api/admin/mute-user') {
        handleAdminMuteUser($app, readJson());
    }
    if ($path === '/api/admin/unmute-user') {
        handleAdminUnmuteUser($app, readJson());
    }
    if ($path === '/api/admin/ban-ip') {
        handleAdminBanIp($app, readJson());
    }
    if ($path === '/api/admin/unban-ip') {
        handleAdminUnbanIp($app, readJson());
    }
    if ($path === '/api/admin/clear-history') {
        handleAdminClearHistory($app, readJson());
    }

    if (str_starts_with($path, '/api/')) {
        throw new HttpError(404, '接口不存在');
    }

    throw new HttpError(404, '页面不存在');
} catch (Throwable $e) {
    handleAppError($e);
}

/** 渲染静态页面。 */
function servePage(array $app, string $filename): void
{
    $file = $app['config']['publicDir'] . '/' . $filename;
    if (!is_file($file)) {
        throw new HttpError(404, '页面不存在');
    }
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    readfile($file);
    exit;
}

/** 渲染静态资源（JS/CSS）。 */
function serveAsset(array $app, string $filename, string $contentType): void
{
    $file = $app['config']['publicDir'] . '/' . $filename;
    if (!is_file($file)) {
        throw new HttpError(404, '页面不存在');
    }
    header('Content-Type: ' . $contentType);
    header('Cache-Control: no-cache');
    readfile($file);
    exit;
}
