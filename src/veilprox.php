<?php

declare(strict_types=1);

/**
 * VeilProx 取页代理客户端（PHP 版）。
 *
 * 与 Go 端 veilprox 服务端互通，实现 v2 线路协议（Init 握手 → Fetch 取页）。
 * 通过 VeilProx 代理抓取目标页面 HTML，绕过聊天室源站直连。
 *
 * 注：PHP 的 stream 栈无法在 TCP 与 TLS 之间插入自定义“流混淆层”，
 * 因此本实现直接以 TLS 连接 VeilProx 服务端并发送标准帧（不应用混淆层）。
 * 需要 VeilProx 服务端配置为接受非混淆的 TLS 帧（v2 协议体相同）。
 *
 * 这是可选功能；未配置 VEILPROX_SERVER/KEY 时自动禁用链接预览。
 */

class VeilProxError extends Exception
{
}

/** VeilProx v2 帧类型。 */
const FRAME_INIT = 0x15;
const FRAME_INIT_OK = 0x2c;
const FRAME_INIT_ERR = 0x44;
const FRAME_FETCH = 0x6b;
const FRAME_RESULT = 0x87;
const FRAME_ERROR = 0x91;
const FRAME_PING = 0xb0;
const FRAME_PONG = 0xd5;

const MAX_FRAME = 16 << 20; // 16 MiB

/** 写入一帧。 */
function writeFrame($socket, int $type, ?string $payload): void
{
    $header = chr($type) . pack('N', $payload !== null ? strlen($payload) : 0);
    $data = $payload !== null ? $header . $payload : $header;
    $written = 0;
    $total = strlen($data);
    while ($written < $total) {
        $n = fwrite($socket, substr($data, $written));
        if ($n === false || $n === 0) {
            throw new VeilProxError('写入帧失败');
        }
        $written += $n;
    }
}

/** 读取一帧。 */
function readFrame($socket): array
{
    $header = '';
    while (strlen($header) < 5) {
        $chunk = fread($socket, 5 - strlen($header));
        if ($chunk === false || $chunk === '') {
            throw new VeilProxError('读取帧失败（连接已关闭）');
        }
        $header .= $chunk;
    }
    $type = ord($header[0]);
    $len = unpack('N', substr($header, 1, 4))[1];
    if ($len > MAX_FRAME) {
        throw new VeilProxError('帧超过上限');
    }
    $payload = '';
    while (strlen($payload) < $len) {
        $chunk = fread($socket, $len - strlen($payload));
        if ($chunk === false || $chunk === '') {
            throw new VeilProxError('读取帧体失败');
        }
        $payload .= $chunk;
    }
    return ['type' => $type, 'payload' => $payload];
}

/** 生成客户端证明（与原 Go 端 serverIDForProof 为空一致）。 */
function clientProof(string $key, string $nonceHex, int $ts): string
{
    return hash_hmac('sha256', $key, "veilprox-client||" . $nonceHex . "|" . $ts);
}

function serverProof(string $key, string $nonceHex): string
{
    return hash_hmac('sha256', $key, "veilprox-server|" . $nonceHex);
}

/**
 * 连接 VeilProx 并完成握手，返回可 fetch 的会话。
 * options: { server, serverID, keyHex, insecure, timeoutMs }
 */
function veilproxConnect(array $options): array
{
    $server = $options['server'] ?? '';
    $serverID = $options['serverID'] ?? '';
    $keyHex = $options['keyHex'] ?? '';
    $insecure = $options['insecure'] ?? true;
    $timeoutMs = $options['timeoutMs'] ?? 20000;

    if (!is_string($server) || strpos($server, ':') === false) {
        throw new VeilProxError('server 必须是 host:port');
    }
    $key = hex2bin((string) $keyHex);
    if ($key === false || strlen($key) !== 32) {
        throw new VeilProxError('keyHex 必须是 32 字节（64 位 hex）');
    }

    [$host, $portStr] = explode(':', $server, 2);
    $port = (int) $portStr;

    $ctx = stream_context_create([
        'ssl' => [
            'peer_name' => $serverID !== '' ? $serverID : $host,
            'verify_peer' => !$insecure,
            'verify_peer_name' => !$insecure,
            'allow_self_signed' => $insecure,
            'SNI_enabled' => true,
        ],
    ]);

    $errno = 0;
    $errstr = '';
    $socket = @stream_socket_client(
        "tls://$host:$port",
        $errno,
        $errstr,
        $timeoutMs / 1000,
        STREAM_CLIENT_CONNECT,
        $ctx,
    );
    if ($socket === false) {
        throw new VeilProxError("无法连接 VeilProx：$errstr ($errno)");
    }
    stream_set_timeout($socket, (int) ceil($timeoutMs / 1000));
    stream_set_blocking($socket, true);

    // 协议握手
    $nonce = random_bytes(16);
    $nonceHex = bin2hex($nonce);
    $ts = (int) floor(nowMs() / 1000);

    writeFrame($socket, FRAME_INIT, json_encode([
        'v' => 2,
        'n' => $nonceHex,
        'ts' => $ts,
        'pf' => clientProof($key, $nonceHex, $ts),
    ]));

    $initFrame = readFrame($socket);
    if ($initFrame['type'] === FRAME_INIT_ERR) {
        $msg = $initFrame['payload'] !== '' ? $initFrame['payload'] : '拒绝';
        fclose($socket);
        throw new VeilProxError("握手失败：$msg");
    }
    if ($initFrame['type'] !== FRAME_INIT_OK) {
        fclose($socket);
        throw new VeilProxError('握手响应类型异常');
    }

    $resp = json_decode($initFrame['payload'], true);
    if (!is_array($resp)) {
        fclose($socket);
        throw new VeilProxError('握手响应不是合法 JSON');
    }
    $expectedSp = serverProof($key, $nonceHex);
    if (!isset($resp['sp']) || !hash_equals($expectedSp, (string) $resp['sp'])) {
        fclose($socket);
        throw new VeilProxError('服务端回证不匹配（可能密钥错误）');
    }

    return [
        'server' => $server,
        'fetch' => function (string $url, bool $wrapped = true) use ($socket): array {
            writeFrame($socket, FRAME_FETCH, json_encode([
                'url' => $url,
                'wrapped' => $wrapped,
            ]));
            $frame = readFrame($socket);
            if ($frame['type'] === FRAME_ERROR) {
                $msg = $frame['payload'] !== '' ? $frame['payload'] : '取页失败';
                throw new VeilProxError($msg);
            }
            if ($frame['type'] !== FRAME_RESULT) {
                throw new VeilProxError('取页响应类型异常');
            }
            $result = json_decode($frame['payload'], true);
            if (!is_array($result)) {
                throw new VeilProxError('取页响应不是合法 JSON');
            }
            $data = null;
            if (isset($result['body_b64']) && is_string($result['body_b64'])) {
                $decoded = base64_decode($result['body_b64'], true);
                if ($decoded !== false) {
                    $data = $decoded;
                }
            } elseif (isset($result['body']) && is_string($result['body'])) {
                $data = $result['body'];
            }
            return [
                'status' => $result['status'] ?? 0,
                'finalUrl' => $result['final_url'] ?? null,
                'contentType' => $result['content_type'] ?? null,
                'wrapped' => (bool) ($result['wrapped'] ?? false),
                'bytes' => $result['bytes'] ?? null,
                'data' => $data,
            ];
        },
        'close' => function () use ($socket): void {
            @fclose($socket);
        },
    ];
}
