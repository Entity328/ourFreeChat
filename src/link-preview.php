<?php

declare(strict_types=1);

/**
 * 链接预览：从消息文本里找出首个 URL，通过 VeilProx 代理抓取目标页面，
 * 提取 <title> 与 meta description，安全地展示在消息里。
 *
 * - 只取纯文本，绝不执行源站脚本 / 加载源站资源
 * - 只信任 <title>、<meta name="description"> 与 og: 标题/描述
 * - 输出由前端用 textContent 渲染，杜绝 HTML 注入
 */

const MAX_PREVIEW_BODY = 64 * 1024; // 只解析前 64 KB HTML
const FETCH_TIMEOUT_MS = 8000;
const MAX_TITLE = 120;
const MAX_DESCRIPTION = 300;

/** 只接受 http/https；排除本地/回环/内网，避免 SSRF。 */
const DISALLOWED_HOST_RE = '/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.|::1$|localhost$|\[?::ffff:)/i';
const URL_RE = '|https?://[^\s<>"\']+|i';

/** 从文本里提取候选 URL；多个时取第一个。返回 URL 字符串或 null。 */
function extractUrl(string $text): ?string
{
    if (preg_match(URL_RE, $text, $m) !== 1) {
        return null;
    }
    $candidate = $m[0];
    $parsed = parse_url($candidate);
    if (!$parsed || !isset($parsed['scheme']) || !isset($parsed['host'])) {
        return null;
    }
    $scheme = strtolower($parsed['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }
    return $candidate;
}

/** 校验目标地址，返回可抓取的 URL；不合规（内网等）返回 null。 */
function sanitizeTargetUrl(string $url): ?string
{
    $parsed = parse_url($url);
    if (!$parsed || !isset($parsed['host'])) {
        return null;
    }
    $hostname = strtolower($parsed['host']);
    if (preg_match(DISALLOWED_HOST_RE, $hostname) === 1) {
        return null;
    }
    // 拒绝带用户名密码的 URL
    if (isset($parsed['user']) || isset($parsed['pass'])) {
        return null;
    }
    $scheme = strtolower($parsed['scheme'] ?? '');
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }
    $result = $scheme . '://' . $hostname;
    if (isset($parsed['port'])) {
        $result .= ':' . $parsed['port'];
    }
    $result .= $parsed['path'] ?? '/';
    if (isset($parsed['query'])) {
        $result .= '?' . $parsed['query'];
    }
    if (isset($parsed['fragment'])) {
        $result .= '#' . $parsed['fragment'];
    }
    return $result;
}

function cleanText(string $value, int $maxLength): ?string
{
    $text = str_replace("\x00", '', $value);
    $text = preg_replace('/[\t\r\n ]+/', ' ', $text);
    $text = trim($text);
    if ($text === '') {
        return null;
    }
    return mb_substr($text, 0, $maxLength, 'UTF-8');
}

function decodeEntities(string $value): string
{
    $value = preg_replace('/&nbsp;/i', ' ', $value);
    return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/** 从 HTML 里提取标题与描述。优先 og:title / og:description。 */
function parseHtmlPreview(string $html): ?array
{
    if ($html === '') {
        return null;
    }

    $ogTitle = '';
    $ogDescription = '';
    $titleTag = '';
    $metaDescription = '';

    if (preg_match('/<title[^>]*>([\s\S]*?)<\/title>/i', $html, $tm)) {
        $titleTag = decodeEntities($tm[1]);
    }

    if (preg_match_all('/<meta[^>]*>/i', $html, $metaMatches)) {
        foreach ($metaMatches[0] as $tag) {
            $name = '';
            if (preg_match('/name=["\']([^"\']+)["\']/i', $tag, $m)) {
                $name = $m[1];
            } elseif (preg_match('/property=["\']([^"\']+)["\']/i', $tag, $m)) {
                $name = $m[1];
            }
            $content = '';
            if (preg_match('/content=["\']([^"\']*)["\']/i', $tag, $m)) {
                $content = $m[1];
            }
            $key = strtolower(trim($name));

            if ($key === 'og:title' && $ogTitle === '') {
                $ogTitle = decodeEntities($content);
            } elseif ($key === 'og:description' && $ogDescription === '') {
                $ogDescription = decodeEntities($content);
            } elseif ($key === 'description' && $metaDescription === '') {
                $metaDescription = decodeEntities($content);
            }
        }
    }

    $title = cleanText($ogTitle !== '' ? $ogTitle : $titleTag, MAX_TITLE);
    if ($title === null) {
        $title = '无标题';
    }
    $description = cleanText($ogDescription !== '' ? $ogDescription : $metaDescription, MAX_DESCRIPTION);

    return [
        'title' => $title,
        'description' => $description !== null ? $description : null,
    ];
}

/** 是否需要尝试预览：文本里含 http(s) URL。 */
function messageHasUrl(string $text): bool
{
    return $text !== '' && preg_match(URL_RE, $text) === 1;
}

/**
 * 代理连接池：复用一条 VeilProx 会话。连接失败时丢弃并下次重连。
 *
 * options: { server, serverID, keyHex, insecure, enabled }
 * 返回 { enabled, preview, close }。
 * preview(url) 抓取并返回 {url, finalUrl, title, description}；失败返回 null。
 */
function createPreviewer(array $options = []): array
{
    $server = $options['server'] ?? '';
    $serverID = $options['serverID'] ?? '';
    $keyHex = $options['keyHex'] ?? '';
    $insecure = $options['insecure'] ?? true;
    $enabled = $options['enabled'] ?? (($server !== '' && $keyHex !== ''));

    $session = null;

    return [
        'enabled' => $enabled,

        'preview' => function (string $url) use (&$session, $server, $serverID, $keyHex, $insecure, $enabled): ?array {
            if (!$enabled) {
                return null;
            }

            $target = sanitizeTargetUrl($url);
            if ($target === null) {
                return null;
            }

            try {
                if ($session === null) {
                    $session = veilproxConnect([
                        'server' => $server,
                        'serverID' => $serverID,
                        'keyHex' => $keyHex,
                        'insecure' => $insecure,
                        'timeoutMs' => FETCH_TIMEOUT_MS,
                    ]);
                }

                $raw = $session['fetch']($target, false); // 裸透传抓取 HTML
                if ($raw['status'] < 200 || $raw['status'] >= 300 || $raw['data'] === null) {
                    return null;
                }

                $meta = parseHtmlPreview(mb_substr($raw['data'], 0, MAX_PREVIEW_BODY, 'UTF-8'));
                if ($meta === null) {
                    return null;
                }

                return [
                    'url' => $target,
                    'finalUrl' => $raw['finalUrl'] ?: $target,
                    'title' => $meta['title'],
                    'description' => $meta['description'],
                ];
            } catch (Throwable $e) {
                if ($session !== null) {
                    try {
                        $session['close']();
                    } catch (Throwable $ignored) {
                        // 忽略
                    }
                    $session = null;
                }
                return null;
            }
        },

        'close' => function () use (&$session): void {
            if ($session !== null) {
                try {
                    $session['close']();
                } catch (Throwable $ignored) {
                    // 忽略
                }
                $session = null;
            }
        },
    ];
}
