/**
 * VeilProx 协议客户端（Node.js 版）。
 *
 * 与 Go 端 veilprox 服务端互通，实现 v2 线路协议：
 *
 *   TCP → 16B 会话盐 → 流混淆（方向分离，记录 = magic+len+HMAC+payload）
 *         → TLS 1.3 → 帧协议（Init 握手 → Fetch 取页）
 *
 * 本项目只做“取页代理”，不引入 Go 运行时：用 Node 内置的 net/tls/crypto。
 * 服务端只需校验 magic 与每记录的 HMAC，因此填充与分块内容可用随机源，
 * 不需要复刻 Go 的 HMAC-CTR PRNG。
 *
 * 使用示例：
 *   const vp = await veilproxConnect({
 *     server: '127.0.0.1:8443',
 *     serverID: 'veilprox.local',
 *     keyHex: '…32 字节 hex…',
 *     insecure: true,
 *   });
 *   const result = await vp.fetch('https://example.com/', { wrapped: true });
 *   await vp.close();
 */

import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { Duplex } from 'node:stream';

const FrameType = {
  Init: 0x15,
  InitOK: 0x2c,
  InitErr: 0x44,
  Fetch: 0x6b,
  Result: 0x87,
  Error: 0x91,
  Ping: 0xb0,
  Pong: 0xd5,
};

const SALT_LEN = 16;
const OBF_HEADER_SIZE = 12; // magic(2) + len(2) + mac(8)
const MAX_FRAME = 16 << 20; // 16 MiB
const MAX_RECORD = 8192;

// 混淆记录里的分块尺寸范围（与服务端兼容即可）。
const MIN_CHUNK = 256;
const MAX_CHUNK = 4096;
const MAX_PAD = 192;

const HandshakeTTL_MS = 60 * 1000;

export class VeilProxError extends Error {
  constructor(message, { code = 'VEILPROX_ERROR' } = {}) {
    super(message);
    this.name = 'VeilProxError';
    this.code = code;
  }
}

function hmacSha256(key, ...inputs) {
  const mac = crypto.createHmac('sha256', key);
  for (const input of inputs) mac.update(input);
  return mac.digest();
}

function hex(buf) {
  return Buffer.from(buf).toString('hex');
}

/** HMAC(HMAC(key, label), salt) 的前 n 字节（对应 Go deriveWithSalt）。 */
function deriveWithSalt(key, label, salt, n) {
  const inner = crypto.createHmac('sha256', key).update(label).digest();
  const outer = crypto.createHmac('sha256', inner).update(salt).digest();
  return outer.subarray(0, n);
}

function clientProof(key, nonceHex, ts) {
  // Go 端 serverIDForProof 为空，因此格式是 "veilprox-client||<nonce>|<ts>"（两个 |）。
  return hmacSha256(key, `veilprox-client||${nonceHex}|${ts}`).toString('hex');
}

function serverProof(key, nonceHex) {
  return hmacSha256(key, `veilprox-server|${nonceHex}`).toString('hex');
}

/**
 * 方向混淆器：负责本方向记录加密。
 */
class Obfuscator {
  constructor(key, salt, role) {
    this.magic = deriveWithSalt(key, 'obf-magic', salt, 2);
    this.macKey = deriveWithSalt(key, `obf-mac-${role}`, salt, 32);
  }

  /** 生成一条数据/填充记录。 */
  buildRecord(payload, isPad) {
    if (payload.length > MAX_RECORD) {
      throw new VeilProxError('混淆记录超过上限', { code: 'RECORD_TOO_LONG' });
    }

    let lenField = payload.length;
    if (isPad) lenField |= 0x8000;

    const hdr = Buffer.alloc(OBF_HEADER_SIZE);
    this.magic.copy(hdr, 0, 0, 2);
    hdr.writeUInt16BE(lenField, 2);
    hmacSha256(this.macKey, hdr.subarray(0, 4), payload).copy(hdr, 4, 0, 8);

    return Buffer.concat([hdr, payload]);
  }
}

/**
 * 混淆流记录读取器：逐条解析，丢弃填充，校验 MAC。
 */
class RecordReader {
  constructor(socket, macKey, magic) {
    this.socket = socket;
    this.macKey = macKey;
    this.magic = magic;
    this.buffer = Buffer.alloc(0);
  }

  push(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
  }

  /** 尝试取出一条完整数据记录；不足时返回 null。 */
  next() {
    while (this.buffer.length >= OBF_HEADER_SIZE) {
      const magicOk =
        this.buffer[0] === this.magic[0] && this.buffer[1] === this.magic[1];
      if (!magicOk) {
        throw new VeilProxError('混淆层 magic 不匹配', { code: 'OBF_MAGIC' });
      }

      const lenField = this.buffer.readUInt16BE(2);
      const isPad = (lenField & 0x8000) !== 0;
      const len = lenField & 0x7fff;
      if (len > MAX_RECORD) {
        throw new VeilProxError('混淆记录过长', { code: 'RECORD_TOO_LONG' });
      }

      const total = OBF_HEADER_SIZE + len;
      if (this.buffer.length < total) return null;

      const record = this.buffer.subarray(0, total);
      this.buffer = this.buffer.subarray(total);

      const mac = hmacSha256(
        this.macKey,
        record.subarray(0, 4),
        record.subarray(OBF_HEADER_SIZE),
      ).subarray(0, 8);
      if (!crypto.timingSafeEqual(mac, record.subarray(4, 12))) {
        throw new VeilProxError('混淆层 MAC 校验失败', { code: 'OBF_MAC' });
      }

      if (isPad) continue; // 填充记录丢弃
      return Buffer.from(record.subarray(OBF_HEADER_SIZE));
    }
    return null;
  }
}

/**
 * 把底层 TCP socket 包装成“已混淆”的 Duplex，供 tls.connect 复用：
 * - 写入时按 c2s 混淆成记录
 * - 读取时按 s2c 解析、去填充
 * - 建立后先把 16B 会话盐明文发到 socket
 */
function makeObfuscatedDuplex(socket, key, salt) {
  // 方向命名与 Go 端一致：客户端出站（发给服务端）用 s2c，入站（来自服务端）用 c2s。
  const writeOb = new Obfuscator(key, salt, 's2c');
  const readOb = new Obfuscator(key, salt, 'c2s');

  let saltSent = false;
  let socketEnded = false;

  const read = new RecordReader(socket, readOb.macKey, readOb.magic);

  const duplex = new Duplex({
    allowHalfOpen: false,
    read() {
      // 由内部 buffered 数据驱动；这里无需做任何事。
    },
    write(chunk, encoding, callback) {
      if (!saltSent) {
        socket.write(salt);
        saltSent = true;
      }
      try {
        const records = [];
        let offset = 0;
        while (offset < chunk.length) {
          const remaining = chunk.length - offset;
          const size = Math.min(
            MAX_CHUNK,
            Math.max(MIN_CHUNK, Math.min(remaining, MAX_CHUNK)),
          );
          const part = chunk.subarray(offset, offset + size);
          records.push(writeOb.buildRecord(part, false));
          offset += size;
          // 偶发小填充，隐藏请求边界。
          if (Math.random() < 0.3) {
            const padLen = Math.floor(Math.random() * (MAX_PAD + 1));
            if (padLen > 0) {
              records.push(
                writeOb.buildRecord(crypto.randomBytes(padLen), true),
              );
            }
          }
        }
        socket.write(Buffer.concat(records), callback);
      } catch (error) {
        callback(error);
      }
    },
    final(callback) {
      socket.end(callback);
    },
    _destroy(error, callback) {
      socket.destroy(error);
      callback();
    },
  });

  // 转发底层数据给记录解析器
  socket.on('data', (chunk) => {
    read.push(chunk);
    try {
      let record;
      while ((record = read.next()) !== null) {
        if (!duplex.push(record)) {
          socket.pause();
          socket.once('drain', () => socket.resume());
        }
      }
    } catch (error) {
      duplex.destroy(error);
    }
  });

  socket.on('end', () => {
    if (!socketEnded) {
      socketEnded = true;
      duplex.push(null);
    }
  });
  socket.on('error', (error) => {
    if (!duplex.destroyed) duplex.destroy(error);
  });
  socket.on('close', () => {
    if (!duplex.destroyed) duplex.destroy();
  });

  return duplex;
}

/** 从一条已解析的帧里读 type + payload。 */
function parseFrame(buffer) {
  if (buffer.length < 5) return null;
  const type = buffer[0];
  const len = buffer.readUInt32BE(1);
  if (len > MAX_FRAME) throw new VeilProxError('帧超过上限', { code: 'FRAME_TOO_LARGE' });
  if (buffer.length < 5 + len) return null;
  return { type, payload: buffer.subarray(5, 5 + len) };
}

/** 读取一帧（基于可读流回调）。 */
function readFrame(socket) {
  return new Promise((resolve, reject) => {
    const buffer = [];
    let buffered = 0;

    const onData = (chunk) => {
      buffer.push(chunk);
      buffered += chunk.length;
      const all = Buffer.concat(buffer);

      try {
        if (buffered < 5) return;
        const len = all.readUInt32BE(1);
        if (len > MAX_FRAME) {
          reject(new VeilProxError('帧超过上限', { code: 'FRAME_TOO_LARGE' }));
          cleanup();
          return;
        }
        if (buffered < 5 + len) return;

        const frame = parseFrame(all);
        if (frame) {
          cleanup();
          resolve(frame);
        }
      } catch (error) {
        cleanup();
        reject(error);
      }
    };

    const onError = (error) => {
      cleanup();
      reject(error);
    };
    const onEnd = () => {
      cleanup();
      reject(new VeilProxError('连接已关闭', { code: 'CONN_CLOSED' }));
    };

    function cleanup() {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
    }

    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('end', onEnd);
  });
}

function writeFrame(socket, type, payload) {
  const header = Buffer.alloc(5);
  header[0] = type;
  header.writeUInt32BE(payload ? payload.length : 0, 1);
  return new Promise((resolve, reject) => {
    socket.write(payload ? Buffer.concat([header, payload]) : header, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

/**
 * 连接并完成 VeilProx 握手。
 * options: { server, serverID, keyHex, insecure, timeoutMs }
 */
export async function veilproxConnect(options) {
  const {
    server,
    serverID,
    keyHex,
    insecure = true,
    timeoutMs = 20000,
  } = options;

  if (typeof server !== 'string' || !server.includes(':')) {
    throw new VeilProxError('server 必须是 host:port', { code: 'BAD_ARGS' });
  }
  const key = Buffer.from(String(keyHex), 'hex');
  if (key.length !== 32) {
    throw new VeilProxError('keyHex 必须是 32 字节（64 位 hex）', {
      code: 'BAD_ARGS',
    });
  }

  const salt = crypto.randomBytes(SALT_LEN);
  const [host, portStr] = server.split(':');
  const port = Number(portStr);

  // 1) 建立 TCP
  const rawSocket = net.connect({ host, port });

  const tlsSocket = await new Promise((resolve, reject) => {
    let settled = false;

    const obf = makeObfuscatedDuplex(rawSocket, key, salt);
    const t = tls.connect({
      socket: obf,
      servername: serverID,
      rejectUnauthorized: !insecure,
      ALPNProtocols: ['h2', 'http/1.1'],
    });

    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        t.destroy();
        reject(new VeilProxError('连接超时', { code: 'TIMEOUT' }));
      }
    }, timeoutMs);

    t.once('secureConnect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      resolve(t);
    });
    t.once('error', (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      reject(error);
    });
  });

  // 2) 协议握手
  const nonce = crypto.randomBytes(16);
  const nonceHex = hex(nonce);
  const ts = Math.floor(Date.now() / 1000);

  await writeFrame(
    tlsSocket,
    FrameType.Init,
    Buffer.from(
      JSON.stringify({
        v: 2,
        n: nonceHex,
        ts,
        pf: clientProof(key, nonceHex, ts),
      }),
      'utf8',
    ),
  );

  const initFrame = await readFrame(tlsSocket);

  if (initFrame.type === FrameType.InitErr) {
    const msg = initFrame.payload ? initFrame.payload.toString('utf8') : '拒绝';
    // 形如 "bad proof @<unix>"：可据此提示时钟偏差，但这里直接抛出。
    throw new VeilProxError(`握手失败：${msg}`, { code: 'AUTH_FAILED' });
  }
  if (initFrame.type !== FrameType.InitOK) {
    throw new VeilProxError('握手响应类型异常', { code: 'AUTH_FAILED' });
  }

  let resp;
  try {
    resp = JSON.parse(initFrame.payload.toString('utf8'));
  } catch {
    throw new VeilProxError('握手响应不是合法 JSON', { code: 'AUTH_FAILED' });
  }

  const expectedSp = serverProof(key, nonceHex);
  if (resp.sp !== expectedSp) {
    throw new VeilProxError('服务端回证不匹配（可能密钥错误）', {
      code: 'AUTH_FAILED',
    });
  }

  let closed = false;

  return {
    server,
    serverID,
    fetch: async (url, { wrapped = true } = {}) => {
      if (closed) throw new VeilProxError('会话已关闭', { code: 'CLOSED' });

      const payload = Buffer.from(
        JSON.stringify({
          url: String(url),
          wrapped: wrapped === undefined ? undefined : wrapped,
        }),
        'utf8',
      );
      await writeFrame(tlsSocket, FrameType.Fetch, payload);
      const frame = await readFrame(tlsSocket);

      if (frame.type === FrameType.Error) {
        const msg = frame.payload ? frame.payload.toString('utf8') : '取页失败';
        throw new VeilProxError(msg, { code: 'FETCH_ERROR' });
      }
      if (frame.type !== FrameType.Result) {
        throw new VeilProxError('取页响应类型异常', { code: 'FETCH_ERROR' });
      }

      let result;
      try {
        result = JSON.parse(frame.payload.toString('utf8'));
      } catch {
        throw new VeilProxError('取页响应不是合法 JSON', {
          code: 'FETCH_ERROR',
        });
      }

      // body_b64 存在则解出原始字节，否则用 body 文本。
      let data = null;
      if (result.body_b64) {
        data = Buffer.from(result.body_b64, 'base64');
      } else if (typeof result.body === 'string') {
        data = Buffer.from(result.body, 'utf8');
      }

      return {
        status: result.status,
        finalUrl: result.final_url,
        contentType: result.content_type,
        wrapped: Boolean(result.wrapped),
        bytes: result.bytes,
        data,
      };
    },

    ping: async () => {
      await writeFrame(tlsSocket, FrameType.Ping, null);
      const frame = await readFrame(tlsSocket);
      return frame.type === FrameType.Pong;
    },

    close: () => {
      if (closed) return;
      closed = true;
      try {
        tlsSocket.end();
      } catch {
        // 忽略
      }
      try {
        tlsSocket.destroy();
      } catch {
        // 忽略
      }
    },
  };
}
