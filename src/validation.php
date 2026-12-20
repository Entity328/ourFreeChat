<?php

declare(strict_types=1);

/**
 * 输入校验（与原 lib/validation.js 等价）。
 *
 * 用户名：NFKC 归一化 + 去首尾空白，2–20 字符，
 * 只允许 Unicode 文字、数字、下划线或短横线；不区分大小写。
 * 密码：8–128 字符，不能全为空白，不能含空字符。
 * 消息：允许制表符/换行，拒绝其它 C0/C1 控制字符，最长 500 字符。
 */

/**
 * 解析并校验用户名。
 * @return array{ok:bool, username?:string, usernameKey?:string, error?:string}
 */
function parseUsername(mixed $value): array
{
    if (!is_string($value)) {
        return ['ok' => false, 'error' => '用户名格式不正确'];
    }

    // NFKC 归一化（若 intl 扩展可用）并去掉首尾空白。
    $username = $value;
    if (class_exists('Normalizer')) {
        $normalized = Normalizer::normalize($username, Normalizer::FORM_KC);
        if ($normalized !== false) {
            $username = $normalized;
        }
    }
    $username = trim($username);

    $length = mb_strlen($username, 'UTF-8');
    if ($length < 2 || $length > 20) {
        return [
            'ok' => false,
            'error' => '用户名需为 2–20 个字符，只能包含文字、数字、下划线或短横线',
        ];
    }

    // 逐码点校验：Unicode 文字/数字、下划线、短横线。
    for ($i = 0; $i < $length; $i++) {
        $char = mb_substr($username, $i, 1, 'UTF-8');
        if (preg_match('/^[\p{L}\p{N}_-]$/u', $char) !== 1) {
            return [
                'ok' => false,
                'error' => '用户名需为 2–20 个字符，只能包含文字、数字、下划线或短横线',
            ];
        }
    }

    return [
        'ok' => true,
        'username' => $username,
        'usernameKey' => mb_strtolower($username, 'UTF-8'),
    ];
}

/** 返回 null 表示密码可用，否则返回错误文案。 */
function passwordProblem(mixed $value): ?string
{
    if (!is_string($value)) {
        return '密码格式不正确';
    }
    $length = mb_strlen($value, 'UTF-8');
    if ($length < 8 || $length > 128) {
        return '密码长度需为 8–128 个字符';
    }
    if (trim($value) === '') {
        return '密码不能全部为空白字符';
    }
    if (strpos($value, "\0") !== false) {
        return '密码不能包含空字符';
    }
    return null;
}

/**
 * 消息归一化。返回数组（等价 JS 的 {ok, code, error, text}）。
 * code 为 'ok' | 'empty' | 'too_long' | 'invalid_control' | 'invalid_type'。
 */
function normalizeMessage(mixed $value): array
{
    if (!is_string($value)) {
        return ['ok' => false, 'code' => 'invalid_type', 'error' => '消息格式不正确'];
    }

    $text = str_replace(["\r\n", "\r"], "\n", $value);
    $text = trim($text);

    if ($text === '') {
        return ['ok' => false, 'code' => 'empty', 'error' => '消息不能为空'];
    }
    $length = mb_strlen($text, 'UTF-8');
    if ($length > 500) {
        return ['ok' => false, 'code' => 'too_long', 'error' => '消息不能超过 500 个字符'];
    }

    // 允许制表符和换行，其余 C0/C1 控制字符一律拒绝。
    // 加 /u 让匹配按 Unicode 码点进行，避免把多字节字符的续字节误判为控制字符。
    if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/u', $text) === 1) {
        return ['ok' => false, 'code' => 'invalid_control', 'error' => '消息包含非法控制字符'];
    }

    return ['ok' => true, 'code' => 'ok', 'error' => null, 'text' => $text];
}
