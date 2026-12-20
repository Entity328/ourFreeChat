const IMAGE_EXTENSIONS = new Map([
  ['image/png', 'png'],
  ['image/jpeg', 'jpg'],
  ['image/gif', 'gif'],
  ['image/webp', 'webp'],
]);

export const IMAGE_MAX_BYTES = 4 * 1024 * 1024;
export const IMAGE_MAX_DIMENSION = 8192;
export const IMAGE_MAX_PIXELS = 25_000_000;

const MAX_BASE64_LENGTH = 4 * Math.ceil(IMAGE_MAX_BYTES / 3);
export const MAX_IMAGE_DATA_URL_LENGTH = MAX_BASE64_LENGTH + 64;

const DATA_URL_RE =
  /^data:(image\/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/]+={0,2})$/;

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_START_OF_FRAME = new Set([
  0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf,
]);

/**
 * PNG 中保留下来的块：
 * - 显示所必需的关键块：IHDR / PLTE / IDAT / IEND
 * - 影响显示效果、但不含个人信息的辅助块：色彩、透明、物理尺寸等
 * - APNG 动画块（acTL / fcTL / fdAT），丢弃会破坏动图
 * 其余块（eXIf、tEXt、zTXt、iTXt、tIME 以及未知辅助块）都会被删除。
 */
const PNG_KEEP_CHUNKS = new Set([
  'IHDR', 'PLTE', 'IDAT', 'IEND',
  'tRNS', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'sBIT', 'bKGD', 'pHYs', 'hIST',
  'sPLT', 'acTL', 'fcTL', 'fdAT',
]);

/** GIF 中可以安全丢弃的扩展块标签：注释与纯文本。 */
const GIF_DROP_EXTENSIONS = new Set([0xfe, 0x01]);
/** GIF 应用扩展标识符：只保留循环控制，其余（含 XMP）丢弃。 */
const GIF_KEEP_APPLICATION_IDS = new Set(['NETSCAPE2.0', 'ANIMEXTS1.0']);

function invalid(message = '图片内容无效、已损坏或格式不受支持') {
  return { ok: false, error: message };
}

function imageTooLarge() {
  return invalid('图片大小不能超过 4 MB');
}

function hasRange(buffer, offset, length) {
  return (
    Number.isInteger(offset) &&
    Number.isInteger(length) &&
    offset >= 0 &&
    length >= 0 &&
    offset + length <= buffer.length
  );
}

function dimensionsAreSafe(width, height) {
  return (
    Number.isInteger(width) &&
    Number.isInteger(height) &&
    width > 0 &&
    height > 0 &&
    width <= IMAGE_MAX_DIMENSION &&
    height <= IMAGE_MAX_DIMENSION &&
    width * height <= IMAGE_MAX_PIXELS
  );
}

/**
 * PNG：检查签名和块结构，只保留到 IEND 为止，去掉尾随的附加内容。
 */
function parsePng(buffer) {
  if (buffer.length < 33 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    return null;
  }

  const ihdrLength = buffer.readUInt32BE(8);
  const ihdrType = buffer.toString('latin1', 12, 16);
  if (ihdrLength !== 13 || ihdrType !== 'IHDR') return null;

  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);

  let offset = 8;
  let seenData = false;
  let endOffset = -1;

  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('latin1', offset + 4, offset + 8);
    const chunkEnd = offset + 12 + length;

    if (chunkEnd > buffer.length) return null;
    if (type === 'IDAT') seenData = true;
    if (type === 'IEND') {
      endOffset = chunkEnd;
      break;
    }

    offset = chunkEnd;
  }

  if (!seenData || endOffset < 0) return null;

  return {
    data: buffer.subarray(0, endOffset),
    mimeType: 'image/png',
    width,
    height,
  };
}

function findFirstJpegEnd(buffer, start) {
  for (let index = start; index < buffer.length - 1; index += 1) {
    if (buffer[index] === 0xff && buffer[index + 1] === 0xd9) {
      return index + 2;
    }
  }
  return -1;
}

/**
 * JPEG：解析文件头与帧头取得尺寸，找到扫描数据结束后的第一个 EOI，
 * 并在 EOI 处截断尾随内容。不解码像素数据。
 */
function parseJpeg(buffer) {
  if (
    buffer.length < 4 ||
    buffer[0] !== 0xff ||
    buffer[1] !== 0xd8
  ) {
    return null;
  }

  let offset = 2;
  let width = 0;
  let height = 0;

  while (offset + 1 < buffer.length) {
    if (buffer[offset] !== 0xff) return null;

    while (offset < buffer.length && buffer[offset] === 0xff) offset += 1;
    if (offset >= buffer.length) break;

    const marker = buffer[offset];
    offset += 1;

    if (marker === 0xd9) return null;
    if (marker === 0x00) return null;
    if (marker === 0x01 || marker === 0xd8) continue;
    if (marker >= 0xd0 && marker <= 0xd7) continue;

    if (!hasRange(buffer, offset, 2)) return null;
    const segmentLength = buffer.readUInt16BE(offset);
    if (segmentLength < 2 || !hasRange(buffer, offset, segmentLength)) {
      return null;
    }

    if (JPEG_START_OF_FRAME.has(marker)) {
      if (segmentLength < 7) return null;
      height = buffer.readUInt16BE(offset + 3);
      width = buffer.readUInt16BE(offset + 5);
    }

    if (marker === 0xda) {
      if (width === 0 || height === 0) return null;

      const scanStart = offset + segmentLength;
      const endOffset = findFirstJpegEnd(buffer, scanStart);
      if (endOffset < 0) return null;

      return {
        data: buffer.subarray(0, endOffset),
        mimeType: 'image/jpeg',
        width,
        height,
      };
    }

    offset += segmentLength;
  }

  return null;
}

function skipGifSubBlocks(buffer, start) {
  let offset = start;

  while (offset < buffer.length) {
    const size = buffer[offset];
    offset += 1;
    if (size === 0) return offset;
    offset += size;
    if (offset > buffer.length) return -1;
  }

  return -1;
}

/**
 * GIF：走一遍块结构以确认图片帧和结尾标记，尾随数据会被裁掉。
 */
function parseGif(buffer) {
  if (buffer.length < 14) return null;

  const header = buffer.toString('latin1', 0, 6);
  if (header !== 'GIF87a' && header !== 'GIF89a') return null;

  const width = buffer.readUInt16LE(6);
  const height = buffer.readUInt16LE(8);
  const packed = buffer[10];

  let offset = 13;
  if (packed & 0x80) {
    offset += 3 * (1 << ((packed & 0x07) + 1));
  }
  if (offset > buffer.length) return null;

  let frames = 0;

  while (offset < buffer.length) {
    const introducer = buffer[offset];
    offset += 1;

    if (introducer === 0x3b) {
      if (frames === 0) return null;
      return {
        data: buffer.subarray(0, offset),
        mimeType: 'image/gif',
        width,
        height,
      };
    }

    if (introducer === 0x21) {
      // 扩展块：标签后是若干“长度 + 数据”子块，以 0 长度结束。
      if (offset >= buffer.length) return null;
      offset += 1;
      offset = skipGifSubBlocks(buffer, offset);
      if (offset < 0) return null;
      continue;
    }

    if (introducer === 0x2c) {
      // 图像描述符 9 字节
      if (!hasRange(buffer, offset, 9)) return null;
      const imagePacked = buffer[offset + 8];
      offset += 9;

      if (imagePacked & 0x80) {
        offset += 3 * (1 << ((imagePacked & 0x07) + 1));
      }
      if (offset >= buffer.length) return null;

      offset += 1; // LZW 最小码长
      offset = skipGifSubBlocks(buffer, offset);
      if (offset < 0) return null;

      frames += 1;
      continue;
    }

    return null;
  }

  return null;
}

/**
 * WebP：校验 RIFF 长度与 VP8/VP8L/VP8X 头部，并去掉 RIFF 声明之外的数据。
 */
function parseWebp(buffer) {
  if (
    buffer.length < 20 ||
    buffer.toString('latin1', 0, 4) !== 'RIFF' ||
    buffer.toString('latin1', 8, 12) !== 'WEBP'
  ) {
    return null;
  }

  const riffSize = buffer.readUInt32LE(4);
  const totalSize = riffSize + 8;
  if (riffSize < 12 || totalSize > buffer.length) return null;

  const data = buffer.subarray(0, totalSize);
  let offset = 12;
  let width = 0;
  let height = 0;

  while (offset + 8 <= data.length) {
    const chunkType = data.toString('latin1', offset, offset + 4);
    const chunkSize = data.readUInt32LE(offset + 4);
    const chunkDataStart = offset + 8;
    const chunkDataEnd = chunkDataStart + chunkSize;

    if (chunkDataEnd > data.length) return null;

    if (chunkType === 'VP8X') {
      if (chunkSize < 10) return null;
      width = 1 + data.readUIntLE(chunkDataStart + 4, 3);
      height = 1 + data.readUIntLE(chunkDataStart + 7, 3);
    } else if (chunkType === 'VP8 ') {
      if (
        chunkSize < 10 ||
        data[chunkDataStart + 3] !== 0x9d ||
        data[chunkDataStart + 4] !== 0x01 ||
        data[chunkDataStart + 5] !== 0x2a
      ) {
        return null;
      }
      width = data.readUInt16LE(chunkDataStart + 6) & 0x3fff;
      height = data.readUInt16LE(chunkDataStart + 8) & 0x3fff;
    } else if (chunkType === 'VP8L') {
      if (chunkSize < 5 || data[chunkDataStart] !== 0x2f) return null;
      const bits = data.readUInt32LE(chunkDataStart + 1);
      width = (bits & 0x3fff) + 1;
      height = ((bits >>> 14) & 0x3fff) + 1;
    }

    if (width > 0 && height > 0) break;

    offset = chunkDataEnd + (chunkSize & 1);
  }

  if (width === 0 || height === 0) return null;

  return {
    data,
    mimeType: 'image/webp',
    width,
    height,
  };
}

function detectImage(buffer) {
  const parsers = [parsePng, parseJpeg, parseGif, parseWebp];
  for (const parser of parsers) {
    const result = parser(buffer);
    if (result) return result;
  }
  return null;
}

/**
 * 重新拼装 PNG：丢弃 eXIf / 文本 / 时间等元数据块。
 * 遇到无法识别的关键块时整体失败（返回 null）：PNG 规范要求解码器忽略
 * 不认识的关键块，静默删除会让图片显示异常，因此交给上层拒绝更安全。
 */
function stripPngMetadata(buffer) {
  const parts = [PNG_SIGNATURE];
  let offset = 8;
  let removed = false;
  let seenEnd = false;

  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('latin1', offset + 4, offset + 8);
    const chunkEnd = offset + 12 + length;
    if (chunkEnd > buffer.length) return null;

    if (PNG_KEEP_CHUNKS.has(type)) {
      parts.push(buffer.subarray(offset, chunkEnd));
    } else if ((type.charCodeAt(0) & 0x20) === 0) {
      // 首字母大写 = 关键块，不能静默删除
      return null;
    } else {
      removed = true;
    }

    offset = chunkEnd;
    if (type === 'IEND') {
      seenEnd = true;
      break;
    }
  }

  if (!seenEnd) return null;
  return { data: Buffer.concat(parts), removed };
}

/**
 * 判断 JPEG 段是否保留。
 * APP1 承载 EXIF / XMP，APP13 承载 IPTC，COM 是注释，都会被丢弃；
 * APP0（JFIF）、APP2（仅 ICC 色彩配置）、APP14（Adobe 色彩变换）保留。
 */
function shouldKeepJpegSegment(marker, buffer, offset, length) {
  if (marker === 0xe0 || marker === 0xee) return true;
  if (marker === 0xe2) {
    const identifier = buffer.toString(
      'latin1',
      offset + 2,
      Math.min(offset + 2 + 12, offset + length),
    );
    return identifier === 'ICC_PROFILE\0';
  }
  if (marker >= 0xe1 && marker <= 0xef) return false;
  if (marker === 0xfe) return false;
  return true;
}

/**
 * 找到扫描数据之后的标记位置：扫描数据内部只会出现 FF00（填充）和
 * FFD0–FFD7（重启标记），遇到其它 FFxx 说明进入下一个标记段。
 */
function findJpegScanEnd(buffer, start) {
  let index = start;

  while (index + 1 < buffer.length) {
    if (buffer[index] !== 0xff) {
      index += 1;
      continue;
    }

    const next = buffer[index + 1];
    if (next === 0x00 || (next >= 0xd0 && next <= 0xd7) || next === 0xff) {
      index += 1;
      continue;
    }

    return index;
  }

  return -1;
}

/**
 * 重新拼装 JPEG：逐段复制，丢掉 APP1/APP13/COM 等元数据段，
 * 熵编码数据原样保留，因此不需要重新编码、画质不会有任何损失。
 */
function stripJpegMetadata(buffer) {
  if (buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) {
    return null;
  }

  const parts = [Buffer.from([0xff, 0xd8])];
  let offset = 2;
  let removed = false;
  let sawScan = false;

  while (offset + 1 < buffer.length) {
    if (buffer[offset] !== 0xff) return null;

    const markerStart = offset;
    while (offset < buffer.length && buffer[offset] === 0xff) offset += 1;
    if (offset >= buffer.length) return null;

    const marker = buffer[offset];
    offset += 1;

    if (marker === 0xd9) {
      if (!sawScan) return null;
      parts.push(Buffer.from([0xff, 0xd9]));
      return { data: Buffer.concat(parts), removed };
    }
    if (marker === 0xd8 || marker === 0x00) return null;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      parts.push(buffer.subarray(markerStart, offset));
      continue;
    }

    if (!hasRange(buffer, offset, 2)) return null;
    const segmentLength = buffer.readUInt16BE(offset);
    const segmentEnd = offset + segmentLength;
    if (segmentLength < 2 || segmentEnd > buffer.length) return null;

    if (shouldKeepJpegSegment(marker, buffer, offset, segmentLength)) {
      parts.push(buffer.subarray(markerStart, segmentEnd));
    } else {
      removed = true;
    }
    offset = segmentEnd;

    if (marker === 0xda) {
      sawScan = true;
      const scanEnd = findJpegScanEnd(buffer, offset);
      if (scanEnd < 0) return null;
      parts.push(buffer.subarray(offset, scanEnd));
      offset = scanEnd;
    }
  }

  return null;
}

/**
 * 重新拼装 GIF：丢弃注释、纯文本和 XMP 等应用扩展，
 * 保留图形控制扩展与 NETSCAPE 循环扩展，动图行为不变。
 */
function stripGifMetadata(buffer) {
  if (buffer.length < 14) return null;
  const header = buffer.toString('latin1', 0, 6);
  if (header !== 'GIF87a' && header !== 'GIF89a') return null;

  const packed = buffer[10];
  let offset = 13;
  if (packed & 0x80) {
    offset += 3 * (1 << ((packed & 0x07) + 1));
  }
  if (offset > buffer.length) return null;

  const parts = [buffer.subarray(0, offset)];
  let removed = false;
  let frames = 0;

  while (offset < buffer.length) {
    const introducer = buffer[offset];

    if (introducer === 0x3b) {
      if (frames === 0) return null;
      parts.push(buffer.subarray(offset, offset + 1));
      return { data: Buffer.concat(parts), removed };
    }

    if (introducer === 0x21) {
      const blockStart = offset;
      if (offset + 2 > buffer.length) return null;
      const label = buffer[offset + 1];
      const subBlockEnd = skipGifSubBlocks(buffer, offset + 2);
      if (subBlockEnd < 0) return null;

      if (shouldKeepGifExtension(label, buffer, blockStart, subBlockEnd)) {
        parts.push(buffer.subarray(blockStart, subBlockEnd));
      } else {
        removed = true;
      }
      offset = subBlockEnd;
      continue;
    }

    if (introducer === 0x2c) {
      const blockStart = offset;
      if (!hasRange(buffer, offset + 1, 9)) return null;
      const imagePacked = buffer[offset + 1 + 8];
      offset += 1 + 9;

      if (imagePacked & 0x80) {
        offset += 3 * (1 << ((imagePacked & 0x07) + 1));
      }
      if (offset >= buffer.length) return null;

      offset += 1; // LZW 最小码长
      offset = skipGifSubBlocks(buffer, offset);
      if (offset < 0) return null;

      parts.push(buffer.subarray(blockStart, offset));
      frames += 1;
      continue;
    }

    return null;
  }

  return null;
}

function shouldKeepGifExtension(label, buffer, blockStart, blockEnd) {
  if (GIF_DROP_EXTENSIONS.has(label)) return false;

  if (label === 0xff) {
    // 0x21 0xFF <0x0B> <11 字节标识符> ...
    const identifierStart = blockStart + 3;
    if (blockEnd - identifierStart < 11) return false;
    const identifier = buffer.toString(
      'latin1',
      identifierStart,
      identifierStart + 11,
    );
    return GIF_KEEP_APPLICATION_IDS.has(identifier);
  }

  return true;
}

/**
 * 重新拼装 WebP：删除 EXIF / XMP 块，并清掉 VP8X 中对应的标志位，
 * 其它块（VP8 / VP8L / ALPH / ANIM / ANMF / ICCP）原样保留。
 */
function stripWebpMetadata(buffer) {
  if (
    buffer.length < 20 ||
    buffer.toString('latin1', 0, 4) !== 'RIFF' ||
    buffer.toString('latin1', 8, 12) !== 'WEBP'
  ) {
    return null;
  }

  const riffSize = buffer.readUInt32LE(4);
  if (riffSize < 12 || riffSize + 8 > buffer.length) return null;

  const end = riffSize + 8;
  const chunks = [];
  let offset = 12;
  let removed = false;

  while (offset + 8 <= end) {
    const chunkType = buffer.toString('latin1', offset, offset + 4);
    const chunkSize = buffer.readUInt32LE(offset + 4);
    const dataStart = offset + 8;
    const dataEnd = dataStart + chunkSize;
    const paddedEnd = dataEnd + (chunkSize & 1);

    if (paddedEnd > end) return null;

    if (chunkType === 'EXIF' || chunkType === 'XMP ') {
      removed = true;
    } else if (chunkType === 'VP8X') {
      if (chunkSize < 10) return null;
      const data = Buffer.from(buffer.subarray(dataStart, dataEnd));
      data[0] &= ~0x0c; // 清除 EXIF(0x08) 与 XMP(0x04) 标志位
      chunks.push({ type: chunkType, data });
    } else {
      chunks.push({
        type: chunkType,
        data: buffer.subarray(dataStart, dataEnd),
      });
    }

    offset = paddedEnd;
  }

  if (offset !== end) return null;

  const parts = [];
  let total = 4; // "WEBP"
  for (const chunk of chunks) {
    const padding = chunk.data.length & 1;
    const header = Buffer.alloc(8);
    header.write(chunk.type, 0, 'latin1');
    header.writeUInt32LE(chunk.data.length, 4);
    parts.push(header, chunk.data);
    if (padding) parts.push(Buffer.from([0]));
    total += 8 + chunk.data.length + padding;
  }

  const header = Buffer.alloc(12);
  header.write('RIFF', 0, 'latin1');
  header.writeUInt32LE(total, 4);
  header.write('WEBP', 8, 'latin1');

  return { data: Buffer.concat([header, ...parts]), removed };
}

const METADATA_STRIPPERS = new Map([
  ['image/png', stripPngMetadata],
  ['image/jpeg', stripJpegMetadata],
  ['image/gif', stripGifMetadata],
  ['image/webp', stripWebpMetadata],
]);

/**
 * 清除图片中的隐私元数据（EXIF、XMP、IPTC、注释、拍摄时间等）。
 * 只重排容器结构，不解码也不重新编码像素，因此画质不受影响。
 */
export function stripImageMetadata(image) {
  const strip = METADATA_STRIPPERS.get(image.mimeType);
  if (!strip) return null;
  return strip(image.data);
}

/**
 * 接受 data URL，不信任声明的 MIME：
 * - 只允许 PNG/JPEG/GIF/WebP
 * - 按文件头重新识别格式
 * - 校验尺寸与像素上限
 * - 裁掉尾随数据，降低“图片 + 其它载荷”多态文件风险
 * - 自动清除 EXIF / XMP / IPTC / 注释等隐私元数据
 */
export function parseImageDataUrl(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return invalid('图片数据格式不正确');
  }
  if (value.length > MAX_IMAGE_DATA_URL_LENGTH) {
    return imageTooLarge();
  }

  const match = DATA_URL_RE.exec(value);
  if (!match) {
    return invalid('图片格式仅支持 PNG、JPEG、GIF、WebP');
  }

  const declaredMime = match[1];
  const base64 = match[2];
  if (base64.length % 4 !== 0) {
    return invalid('图片数据不是有效的 Base64');
  }

  let buffer;
  try {
    buffer = Buffer.from(base64, 'base64');
  } catch {
    return invalid('图片数据不是有效的 Base64');
  }

  if (buffer.length === 0) return invalid('图片内容为空');
  if (buffer.length > IMAGE_MAX_BYTES) return imageTooLarge();

  const detected = detectImage(buffer);
  if (!detected) {
    return invalid();
  }
  if (detected.mimeType !== declaredMime) {
    return invalid('图片内容与声明的格式不一致');
  }
  if (!dimensionsAreSafe(detected.width, detected.height)) {
    return invalid('图片尺寸不能超过 8192×8192 或 2500 万像素');
  }

  // 清除元数据后重新解析一遍，确认容器结构仍然有效、尺寸未变。
  // 这里采用“失败即拒绝”策略：宁可让用户换一张图片，也不把带 EXIF 的原图存进数据库。
  const stripped = stripImageMetadata(detected);
  if (!stripped) {
    return invalid('图片元数据清理失败，请换一张图片重试');
  }

  const verified = detectImage(stripped.data);
  if (
    !verified ||
    verified.mimeType !== detected.mimeType ||
    verified.width !== detected.width ||
    verified.height !== detected.height
  ) {
    return invalid('图片元数据清理失败，请换一张图片重试');
  }

  const extension = IMAGE_EXTENSIONS.get(verified.mimeType);
  if (!extension) return invalid();

  return {
    ok: true,
    image: {
      mimeType: verified.mimeType,
      extension,
      width: verified.width,
      height: verified.height,
      byteSize: stripped.data.length,
      data: stripped.data,
      metadataRemoved: stripped.removed,
    },
  };
}

export function imageExtension(mimeType) {
  return IMAGE_EXTENSIONS.get(mimeType) ?? null;
}
