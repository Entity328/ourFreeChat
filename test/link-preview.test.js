import assert from 'node:assert/strict';
import test from 'node:test';

import {
  extractUrl,
  messageHasUrl,
  parseHtmlPreview,
  sanitizeTargetUrl,
} from '../lib/link-preview.js';

test('URL 提取：识别 http(s) 并忽略非 URL 文本', () => {
  assert.equal(
    extractUrl('看这个 https://example.com/path?a=1#frag')?.href,
    'https://example.com/path?a=1#frag',
  );
  assert.equal(extractUrl('http://example.com/x')?.hostname, 'example.com');
  assert.equal(extractUrl('没有链接的文本'), null);
  assert.equal(extractUrl('ftp://example.com/x'), null);
  assert.equal(extractUrl('随便写个 http:// 不完整'), null);
});

test('messageHasUrl 判断消息里是否含 URL', () => {
  assert.equal(messageHasUrl('去 https://a.com 看看'), true);
  assert.equal(messageHasUrl('今天天气不错'), false);
  assert.equal(messageHasUrl(''), false);
});

test('SSRF 防护：拒绝本地/回环/内网地址', () => {
  const blocked = [
    'http://127.0.0.1/x',
    'http://127.0.0.1.nip.io/x',
    'http://10.0.0.1/x',
    'http://192.168.1.1/x',
    'http://172.16.0.1/x',
    'http://172.31.255.255/x',
    'http://169.254.169.254/latest/meta-data/',
    'http://localhost/x',
    'http://0.0.0.0/x',
  ];
  for (const value of blocked) {
    assert.equal(
      sanitizeTargetUrl(new URL(value)),
      null,
      `${value} 应被拒绝`,
    );
  }

  assert.equal(
    sanitizeTargetUrl(new URL('https://example.com/path'))?.href,
    'https://example.com/path',
  );
  assert.equal(sanitizeTargetUrl(new URL('http://user:pass@example.com/')), null);
});

test('HTML 预览解析：优先 og:，其次 title/meta description，转义实体', () => {
  const html = `<html><head>
    <title>Plain &lt;Title&gt;</title>
    <meta name="description" content="A &amp; B">
    <meta property="og:title" content="OG Title">
    <meta property="og:description" content="OG desc &amp; more">
  </head></html>`;

  const meta = parseHtmlPreview(html);
  assert.equal(meta.title, 'OG Title');
  assert.equal(meta.description, 'OG desc & more');
});

test('HTML 预览：无 og: 时退回 title/meta，空白折叠', () => {
  const meta = parseHtmlPreview(
    '<html><head><title>  My\n Title  </title>' +
      '<meta name="description" content="  一段   描述  "></head></html>',
  );
  assert.equal(meta.title, 'My Title');
  assert.equal(meta.description, '一段 描述');
});

test('HTML 预览：空输入与无标题处理', () => {
  assert.equal(parseHtmlPreview(''), null);
  const meta = parseHtmlPreview('<html><head><title></title></head></html>');
  assert.equal(meta.title, '无标题');
  assert.equal(meta.description, null);
});
