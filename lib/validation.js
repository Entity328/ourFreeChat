const USERNAME_RE = /^[\p{L}\p{N}_-]+$/u;
const FORBIDDEN_MESSAGE_CONTROLS =
  // 允许制表符和换行，其余 C0/C1 控制字符一律拒绝。
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;

export function parseUsername(value) {
  if (typeof value !== 'string') {
    return { ok: false, error: '用户名格式不正确' };
  }

  // NFKC 归一化并去掉首尾空白，避免全角/半角字符绕过重名检查。
  const username = value.normalize('NFKC').trim();
  const length = [...username].length;

  if (length < 2 || length > 20 || !USERNAME_RE.test(username)) {
    return {
      ok: false,
      error: '用户名需为 2–20 个字符，只能包含文字、数字、下划线或短横线',
    };
  }

  return {
    ok: true,
    username,
    usernameKey: username.toLowerCase(),
  };
}

/** 返回 null 表示密码可用，否则返回错误文案。 */
export function passwordProblem(password) {
  if (typeof password !== 'string') return '密码格式不正确';
  if (password.length < 8 || password.length > 128) {
    return '密码长度需为 8–128 个字符';
  }
  if (password.trim().length === 0) return '密码不能全部为空白字符';
  if (password.includes('\0')) return '密码不能包含空字符';
  return null;
}

export function normalizeMessage(value) {
  if (typeof value !== 'string') {
    return { ok: false, code: 'invalid_type', error: '消息格式不正确' };
  }

  const text = value.replace(/\r\n?/g, '\n').trim();
  if (!text) return { ok: false, code: 'empty', error: '消息不能为空' };
  if (text.length > 500) {
    return { ok: false, code: 'too_long', error: '消息不能超过 500 个字符' };
  }
  if (FORBIDDEN_MESSAGE_CONTROLS.test(text)) {
    return {
      ok: false,
      code: 'invalid_control',
      error: '消息包含非法控制字符',
    };
  }

  return { ok: true, code: 'ok', text };
}
