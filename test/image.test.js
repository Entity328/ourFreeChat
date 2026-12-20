import assert from 'node:assert/strict';
import test from 'node:test';

import {
  imageExtension,
  MAX_IMAGE_DATA_URL_LENGTH,
  parseImageDataUrl,
} from '../lib/image.js';

// 均为 1×1 的真实图片，仅用于解析器测试。
const PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2n1cAAAAASUVORK5CYII=';
const JPEG_BASE64 =
  '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABBQJ//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPwF//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAgEBPwF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF//9oADAMBAAIAAwAAABD/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAEDAQE/EB//xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oACAECAQE/EB//xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oACAEBAAE/EB//2Q==';
const GIF_BASE64 = 'R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==';
const WEBP_BASE64 =
  'UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA';

function toDataUrl(mimeType, base64) {
  return `data:${mimeType};base64,${base64}`;
}

test('接受并识别 PNG、JPEG、GIF、WebP 图片', () => {
  const fixtures = [
    ['image/png', PNG_BASE64, 'png'],
    ['image/jpeg', JPEG_BASE64, 'jpg'],
    ['image/gif', GIF_BASE64, 'gif'],
    ['image/webp', WEBP_BASE64, 'webp'],
  ];

  for (const [mimeType, base64, extension] of fixtures) {
    const result = parseImageDataUrl(toDataUrl(mimeType, base64));
    assert.equal(result.ok, true, `${mimeType} 应被接受`);
    assert.equal(result.image.mimeType, mimeType);
    assert.equal(result.image.extension, extension);
    assert.equal(result.image.width, 1);
    assert.equal(result.image.height, 1);
    assert.ok(result.image.byteSize > 0);
    assert.equal(imageExtension(mimeType), extension);
  }
});

test('拒绝 SVG、伪造 MIME、损坏数据和非法 Base64', () => {
  const svg = Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
  ).toString('base64');
  assert.equal(
    parseImageDataUrl(toDataUrl('image/svg+xml', svg)).ok,
    false,
  );

  assert.equal(
    parseImageDataUrl(toDataUrl('image/png', JPEG_BASE64)).ok,
    false,
  );
  assert.equal(
    parseImageDataUrl(
      toDataUrl('image/png', Buffer.from('<script>alert(1)</script>').toString('base64')),
    ).ok,
    false,
  );
  assert.equal(parseImageDataUrl('data:image/png;base64,not-base64!').ok, false);
  assert.equal(parseImageDataUrl('not a data url').ok, false);
  assert.equal(parseImageDataUrl('data:image/bmp;base64,AAAA').ok, false);

  const truncated = Buffer.from(PNG_BASE64, 'base64').subarray(0, 40);
  assert.equal(
    parseImageDataUrl(toDataUrl('image/png', truncated.toString('base64'))).ok,
    false,
  );
});

test('拒绝超出尺寸/像素上限的图片', () => {
  const png = Buffer.from(PNG_BASE64, 'base64');
  png.writeUInt32BE(9000, 16);
  const result = parseImageDataUrl(
    toDataUrl('image/png', png.toString('base64')),
  );

  assert.equal(result.ok, false);
  assert.match(result.error, /尺寸/);
});

test('拒绝过大的请求数据', () => {
  const oversized = `data:image/png;base64,${'A'.repeat(MAX_IMAGE_DATA_URL_LENGTH)}`;
  const result = parseImageDataUrl(oversized);
  assert.equal(result.ok, false);
  assert.match(result.error, /4 MB/);
});

test('随机和截断输入不会导致解析器抛出异常', () => {
  let seed = 0x6d2b79f5;
  const nextRandom = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed;
  };
  const mimeTypes = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];

  for (let iteration = 0; iteration < 300; iteration += 1) {
    const length = nextRandom() % 257;
    const bytes = Buffer.alloc(length);
    for (let index = 0; index < length; index += 1) {
      bytes[index] = nextRandom() & 0xff;
    }
    const mimeType = mimeTypes[nextRandom() % mimeTypes.length];
    assert.doesNotThrow(() => {
      parseImageDataUrl(toDataUrl(mimeType, bytes.toString('base64')));
    });
  }

  for (const original of [
    PNG_BASE64,
    JPEG_BASE64,
    GIF_BASE64,
    WEBP_BASE64,
  ]) {
    const bytes = Buffer.from(original, 'base64');
    for (let cut = 0; cut < bytes.length; cut += 7) {
      assert.doesNotThrow(() => {
        parseImageDataUrl(
          toDataUrl('image/png', bytes.subarray(0, cut).toString('base64')),
        );
      });
    }
  }
});

test('裁掉图片尾随的附加载荷', () => {
  const payload = Buffer.from(
    '<script>alert("polyglot")</script>\xff\xd9',
  );

  for (const [mimeType, base64] of [
    ['image/png', PNG_BASE64],
    ['image/jpeg', JPEG_BASE64],
  ]) {
    const original = Buffer.from(base64, 'base64');
    const polyglot = Buffer.concat([original, payload]);
    const result = parseImageDataUrl(
      toDataUrl(mimeType, polyglot.toString('base64')),
    );

    assert.equal(result.ok, true);
    assert.equal(result.image.data.length, original.length);
    assert.equal(result.image.data.includes(payload), false);
  }
});
