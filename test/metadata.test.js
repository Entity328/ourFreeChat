import assert from 'node:assert/strict';
import test from 'node:test';
import { crc32 } from 'node:zlib';

import { parseImageDataUrl } from '../lib/image.js';

// 1×1 的真实图片，仅用于解析器测试。
const PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2n1cAAAAASUVORK5CYII=';
const JPEG_BASE64 =
  '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABBQJ//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPwF//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAgEBPwF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF//9oADAMBAAIAAwAAABD/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAEDAQE/EB//xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAECAQE/EB//xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oACAEBAAE/EB//2Q==';
const GIF_BASE64 = 'R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==';
const WEBP_BASE64 =
  'UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA';

const PNG = Buffer.from(PNG_BASE64, 'base64');
const JPEG = Buffer.from(JPEG_BASE64, 'base64');
const GIF = Buffer.from(GIF_BASE64, 'base64');
const WEBP = Buffer.from(WEBP_BASE64, 'base64');

function toDataUrl(mimeType, buffer) {
  return `data:${mimeType};base64,${buffer.toString('base64')}`;
}

function pngChunk(type, data = Buffer.alloc(0)) {
  const header = Buffer.alloc(8);
  header.writeUInt32BE(data.length, 0);
  header.write(type, 4, 'latin1');

  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([header.subarray(4), data])) >>> 0, 0);
  return Buffer.concat([header, data, crc]);
}

/** 在 IHDR 之后插入一批 PNG 元数据块。 */
function withPngMetadata(chunks) {
  return Buffer.concat([
    PNG.subarray(0, 33), // 签名 + IHDR
    ...chunks,
    PNG.subarray(33),
  ]);
}

function pngChunkTypes(buffer) {
  const types = [];
  let offset = 8;
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('latin1', offset + 4, offset + 8);
    types.push(type);
    offset += 12 + length;
    if (type === 'IEND') break;
  }
  return types;
}

function jpegSegment(marker, payload) {
  const header = Buffer.from([0xff, marker, 0, 0]);
  header.writeUInt16BE(payload.length + 2, 2);
  return Buffer.concat([header, payload]);
}

function withJpegMetadata(segments) {
  return Buffer.concat([JPEG.subarray(0, 2), ...segments, JPEG.subarray(2)]);
}

function dummyExif() {
  // 结构上像 EXIF：Exif\0\0 + TIFF 头 + 一段“相机信息”
  const tiff = Buffer.from([
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x0f, 0x01, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x1a, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
  return Buffer.concat([
    Buffer.from('Exif\0\0', 'latin1'),
    tiff,
    Buffer.from('Camera X100\0', 'latin1'),
  ]);
}

function gifSubBlocks(data) {
  const parts = [];
  for (let offset = 0; offset < data.length; offset += 255) {
    const slice = data.subarray(offset, offset + 255);
    parts.push(Buffer.from([slice.length]), slice);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function gifExtension(label, header, data) {
  return Buffer.concat([
    Buffer.from([0x21, label]),
    header,
    gifSubBlocks(data),
  ]);
}

function gifWithMetadata() {
  const appExtension = (identifier, data) =>
    gifExtension(
      0xff,
      Buffer.concat([
        Buffer.from([0x0b]),
        Buffer.from(identifier, 'latin1'),
      ]),
      data,
    );

  const extensions = Buffer.concat([
    gifExtension(0xfe, Buffer.alloc(0), Buffer.from('拍摄于家中', 'utf8')),
    appExtension('XMP DataXMP', Buffer.from('<x:xmpmeta>GPS</x:xmpmeta>')),
    appExtension('NETSCAPE2.0', Buffer.from([0x01, 0x00, 0x00])),
  ]);

  const insertion = 13 + 6; // 文件头 + 逻辑屏幕描述符 + 全局色表
  return Buffer.concat([
    GIF.subarray(0, insertion),
    extensions,
    GIF.subarray(insertion),
  ]);
}

function webpChunk(type, data) {
  const header = Buffer.alloc(8);
  header.write(type, 0, 'latin1');
  header.writeUInt32LE(data.length, 4);
  const padding = data.length & 1 ? Buffer.from([0]) : Buffer.alloc(0);
  return Buffer.concat([header, data, padding]);
}

function buildWebp(chunks) {
  const body = Buffer.concat(chunks);
  const header = Buffer.alloc(12);
  header.write('RIFF', 0, 'latin1');
  header.writeUInt32LE(body.length + 4, 4);
  header.write('WEBP', 8, 'latin1');
  return Buffer.concat([header, body]);
}

function webpChunkTypes(buffer) {
  const types = [];
  const end = buffer.readUInt32LE(4) + 8;
  let offset = 12;
  while (offset + 8 <= end) {
    const type = buffer.toString('latin1', offset, offset + 4);
    const size = buffer.readUInt32LE(offset + 4);
    types.push({ type, size, dataStart: offset + 8 });
    offset += 8 + size + (size & 1);
  }
  return types;
}

test('PNG：删除 eXIf、文本、时间和 XMP 块，保留显示相关块', () => {
  const xmp = Buffer.concat([
    Buffer.from('XML:com.adobe.xmp\0\0\0\0\0', 'latin1'),
    Buffer.from('<x:xmpmeta>定位</x:xmpmeta>', 'utf8'),
  ]);
  const source = withPngMetadata([
    pngChunk('tEXt', Buffer.from('Author\0Alice', 'latin1')),
    pngChunk('eXIf', dummyExif()),
    pngChunk('iTXt', xmp),
    pngChunk('tIME', Buffer.from([0x07, 0xe9, 12, 9, 20, 19, 0])),
    pngChunk('iCCP', Buffer.from('sRGB\0\0compressed', 'latin1')),
    pngChunk('pHYs', Buffer.from([0, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1])),
  ]);

  const result = parseImageDataUrl(toDataUrl('image/png', source));
  assert.equal(result.ok, true);

  const { data } = result.image;
  assert.equal(result.image.metadataRemoved, true);
  assert.ok(data.length < source.length);
  assert.equal(result.image.width, 1);
  assert.equal(result.image.height, 1);
  assert.equal(result.image.byteSize, data.length);

  const types = pngChunkTypes(data);
  assert.deepEqual(types, [
    'IHDR',
    'iCCP',
    'pHYs',
    'IDAT',
    'IEND',
  ]);

  const text = data.toString('latin1');
  for (const needle of ['eXIf', 'Author', 'Alice', 'xmpmeta', 'tIME', 'Exif']) {
    assert.equal(text.includes(needle), false, `不应保留 ${needle}`);
  }

  // 原图未被修改
  assert.ok(source.includes(Buffer.from('eXIf', 'latin1')));
});

test('JPEG：删除 EXIF/XMP/IPTC/注释段，像素数据完全不变', () => {
  const icc = jpegSegment(
    0xe2,
    Buffer.concat([
      Buffer.from('ICC_PROFILE\0', 'latin1'),
      Buffer.from([1, 1]),
      Buffer.from('fake-icc-profile', 'latin1'),
    ]),
  );
  const source = withJpegMetadata([
    jpegSegment(
      0xe1,
      Buffer.concat([
        Buffer.from('Exif\0\0', 'latin1'),
        Buffer.from('GPS 31.2304N 121.4737E', 'latin1'),
      ]),
    ),
    jpegSegment(
      0xe1,
      Buffer.concat([
        Buffer.from('http://ns.adobe.com/xap/1.0/\0', 'latin1'),
        Buffer.from('<x:xmpmeta>home</x:xmpmeta>', 'latin1'),
      ]),
    ),
    icc,
    jpegSegment(0xed, Buffer.from('Photoshop 3.0\0IPTC', 'latin1')),
    jpegSegment(0xfe, Buffer.from('拍摄于办公室', 'utf8')),
  ]);

  const result = parseImageDataUrl(toDataUrl('image/jpeg', source));
  assert.equal(result.ok, true);
  assert.equal(result.image.metadataRemoved, true);
  assert.equal(result.image.width, 1);
  assert.equal(result.image.height, 1);

  const { data } = result.image;
  const text = data.toString('latin1');
  for (const needle of [
    'Exif',
    'GPS',
    'xmpmeta',
    'Photoshop',
    '拍摄于办公室',
    'IPTC',
  ]) {
    assert.equal(text.includes(needle), false, `不应保留 ${needle}`);
  }

  // ICC 色彩配置保留，避免广色域图片偏色
  assert.ok(text.includes('ICC_PROFILE'));
  // 除保留下来的 ICC 段外，剩余结构与原始 JPEG 完全一致
  const expected = Buffer.concat([JPEG.subarray(0, 2), icc, JPEG.subarray(2)]);
  assert.deepEqual(data, expected);
  assert.equal(result.image.byteSize, expected.length);
});

test('GIF：删除注释与 XMP 扩展，保留循环控制和图像帧', () => {
  const source = gifWithMetadata();
  const result = parseImageDataUrl(toDataUrl('image/gif', source));
  assert.equal(result.ok, true);
  assert.equal(result.image.metadataRemoved, true);
  assert.equal(result.image.width, 1);
  assert.equal(result.image.height, 1);
  assert.equal(result.image.byteSize, result.image.data.length);

  const text = result.image.data.toString('latin1');
  assert.equal(text.includes('拍摄于家中'), false);
  assert.equal(text.includes('XMP DataXMP'), false);
  assert.equal(text.includes('xmpmeta'), false);
  assert.ok(text.includes('NETSCAPE2.0'), '应保留动图循环控制');
  assert.equal(result.image.data[0], 0x47); // 'G'
  assert.equal(result.image.data.at(-1), 0x3b); // trailer
});

test('WebP：删除 EXIF/XMP 块并清掉 VP8X 标志位', () => {
  const vp8x = Buffer.alloc(10);
  vp8x[0] = 0x0c; // EXIF + XMP
  vp8x.writeUIntLE(0, 4, 3); // width - 1
  vp8x.writeUIntLE(0, 7, 3); // height - 1

  const vp8Chunk = WEBP.subarray(12); // 原文件的 "VP8 " 块
  const source = buildWebp([
    webpChunk('VP8X', vp8x),
    vp8Chunk,
    webpChunk('EXIF', dummyExif()),
    webpChunk('XMP ', Buffer.from('<x:xmpmeta>home</x:xmpmeta>', 'latin1')),
  ]);

  const result = parseImageDataUrl(toDataUrl('image/webp', source));
  assert.equal(result.ok, true);
  assert.equal(result.image.metadataRemoved, true);
  assert.equal(result.image.width, 1);
  assert.equal(result.image.height, 1);

  const { data } = result.image;
  assert.equal(data.readUInt32LE(4) + 8, data.length, 'RIFF 长度应被重算');

  const chunks = webpChunkTypes(data);
  assert.deepEqual(
    chunks.map((chunk) => chunk.type),
    ['VP8X', 'VP8 '],
  );
  assert.equal(chunks[0].size, 10);
  assert.equal(data[chunks[0].dataStart] & 0x0c, 0, 'VP8X 标志位应被清除');
});

test('没有元数据的图片保持原样，不产生额外改动', () => {
  for (const [mimeType, buffer] of [
    ['image/png', PNG],
    ['image/jpeg', JPEG],
    ['image/gif', GIF],
    ['image/webp', WEBP],
  ]) {
    const result = parseImageDataUrl(toDataUrl(mimeType, buffer));
    assert.equal(result.ok, true, `${mimeType} 应被接受`);
    assert.equal(result.image.metadataRemoved, false);
    assert.deepEqual(result.image.data, buffer);
  }
});

test('无法安全清理时拒绝图片，而不是存下带元数据的原图', () => {
  const unknownCritical = withPngMetadata([
    pngChunk('ZZZZ', Buffer.from('critical', 'latin1')),
  ]);
  const result = parseImageDataUrl(toDataUrl('image/png', unknownCritical));
  assert.equal(result.ok, false);
  assert.match(result.error, /元数据清理失败/);
});
