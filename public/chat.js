'use strict';

const elements = {
  currentUser: document.querySelector('#current-user'),
  adminLink: document.querySelector('#admin-link'),
  onlineCount: document.querySelector('#online-count'),
  connectionStatus: document.querySelector('#connection-status'),
  logoutButton: document.querySelector('#logout-button'),
  error: document.querySelector('#chat-error'),
  emptyLog: document.querySelector('#empty-log'),
  log: document.querySelector('#chat-log'),
  form: document.querySelector('#message-form'),
  input: document.querySelector('#message-input'),
  sendButton: document.querySelector('#send-button'),
  charCount: document.querySelector('#char-count'),
  imageInput: document.querySelector('#image-input'),
  attachmentPreview: document.querySelector('#attachment-preview'),
  attachmentImage: document.querySelector('#attachment-image'),
  attachmentMeta: document.querySelector('#attachment-meta'),
  removeImage: document.querySelector('#remove-image'),
};

const MESSAGE_MAX_LENGTH = 500;
const IMAGE_MAX_BYTES = 4 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
]);
const IMAGE_URL_RE = /^\/media\/[A-Za-z0-9_-]{22}$/;

let currentUser = null;
let stream = null;
let firstSnapshot = true;
let sending = false;
let authProbeTimer = null;
let selectedImage = null;
// 用户是否停留在聊天框底部；上翻查看历史时不要把他拽回底部。
let stickToBottom = true;

const seenMessageIds = new Set();

function showError(message) {
  elements.error.textContent = message;
}

function setStatus(message) {
  elements.connectionStatus.textContent = message;
}

function updateCharacterCount() {
  elements.charCount.textContent = String(elements.input.value.length);
}

function isNearBottom() {
  const log = elements.log;
  return log.scrollHeight - log.scrollTop - log.clientHeight < 60;
}

function scrollToBottom() {
  const log = elements.log;
  log.scrollTop = log.scrollHeight;
  // 等浏览器完成一次布局后再校准，避免图片等元素撑高内容后停在中间。
  requestAnimationFrame(() => {
    log.scrollTop = log.scrollHeight;
  });
}

function clearLog() {
  seenMessageIds.clear();
  elements.log.replaceChildren();
  elements.emptyLog.hidden = false;
}

function describeMute(mutedUntil) {
  if (mutedUntil === -1) return '你已被管理员永久禁言';
  if (typeof mutedUntil === 'number' && mutedUntil > Date.now()) {
    const minutes = Math.max(1, Math.ceil((mutedUntil - Date.now()) / 60000));
    return `你已被管理员禁言，约 ${minutes} 分钟后解除`;
  }
  return '';
}

function pad2(value) {
  return String(value).padStart(2, '0');
}

// 消息时间统一显示为“年-月-日 时:分”，方便区分不同日期。
function formatTime(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return '';

  const day = [
    date.getFullYear(),
    pad2(date.getMonth() + 1),
    pad2(date.getDate()),
  ].join('-');

  return `${day} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function appendImage(message, item) {
  const image = message.image;
  if (!image || typeof image.url !== 'string' || !IMAGE_URL_RE.test(image.url)) {
    return;
  }

  const link = document.createElement('a');
  link.className = 'message-image-link';
  link.href = image.url;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';

  const img = document.createElement('img');
  img.className = 'message-image';
  img.alt = '聊天图片';
  img.loading = 'lazy';
  img.decoding = 'async';
  img.referrerPolicy = 'no-referrer';

  // 图片解码后高度可能变化，停留在底部时重新贴到底部。
  img.addEventListener(
    'load',
    () => {
      if (stickToBottom) scrollToBottom();
    },
    { once: true },
  );

  img.src = image.url;

  if (
    Number.isInteger(image.width) &&
    Number.isInteger(image.height) &&
    image.width > 0 &&
    image.height > 0 &&
    image.width <= 8192 &&
    image.height <= 8192
  ) {
    img.width = image.width;
    img.height = image.height;
  }

  link.append(img);
  item.append(link);
}

function appendPreview(message, item) {
  const preview = message.preview;
  if (
    !preview ||
    typeof preview !== 'object' ||
    typeof preview.url !== 'string'
  ) {
    return;
  }

  const safeUrl = preview.url;
  const card = document.createElement('div');
  card.className = 'link-preview';

  const link = document.createElement('a');
  link.className = 'link-preview-link';
  link.href = safeUrl;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = preview.title || '查看链接';

  card.append(link);

  if (preview.description) {
    const desc = document.createElement('p');
    desc.className = 'link-preview-desc';
    desc.textContent = preview.description;
    card.append(desc);
  }

  const urlLine = document.createElement('span');
  urlLine.className = 'link-preview-url';
  urlLine.textContent = preview.url;
  card.append(urlLine);

  item.append(card);
}

function appendMessage(message, { scroll = true } = {}) {
  if (
    !message ||
    typeof message.id !== 'number' ||
    typeof message.body !== 'string' ||
    seenMessageIds.has(message.id)
  ) {
    return false;
  }

  seenMessageIds.add(message.id);
  const shouldScroll = scroll && isNearBottom();

  const item = document.createElement('li');
  item.className =
    'message' + (currentUser && message.userId === currentUser.id ? ' self' : '');
  item.dataset.id = String(message.id);

  const meta = document.createElement('div');
  meta.className = 'message-meta';

  const author = document.createElement('span');
  author.className = 'message-author';
  author.textContent = String(message.username ?? '未知用户');

  const separator = document.createTextNode(' · ');

  const time = document.createElement('time');
  const date = new Date(message.createdAt);
  if (!Number.isNaN(date.getTime())) {
    time.dateTime = date.toISOString();
  }
  time.textContent = formatTime(message.createdAt);

  meta.append(author, separator, time);
  item.append(meta);

  if (message.body) {
    const body = document.createElement('div');
    body.className = 'message-body';
    body.textContent = message.body;
    item.append(body);
  }

  appendImage(message, item);
  appendPreview(message, item);

  elements.log.append(item);
  elements.emptyLog.hidden = true;

  if (shouldScroll) scrollToBottom();
  return true;
}

function parseEventData(event) {
  try {
    const data = JSON.parse(event.data);
    return data && typeof data === 'object' ? data : null;
  } catch {
    return null;
  }
}

function scheduleAuthProbe() {
  if (authProbeTimer !== null) return;

  authProbeTimer = window.setTimeout(async () => {
    authProbeTimer = null;
    try {
      const response = await fetch('/api/me', {
        cache: 'no-store',
        credentials: 'same-origin',
      });
      if (response.status === 401) {
        window.location.replace('/login');
      }
    } catch {
      // 网络仍然不可用，等待 EventSource 自己重连
    }
  }, 2500);
}

function connectStream() {
  if (stream) stream.close();

  setStatus('连接中…');
  stream = new EventSource('/api/stream');

  stream.addEventListener('open', () => {
    setStatus('已连接');
  });

  stream.addEventListener('snapshot', (event) => {
    const data = parseEventData(event);
    if (!data || !Array.isArray(data.messages)) return;

    const initialLoad = firstSnapshot;
    const shouldScroll = initialLoad || stickToBottom;
    for (const message of data.messages) {
      appendMessage(message, { scroll: false });
    }
    if (shouldScroll) scrollToBottom();
    if (initialLoad) {
      // 图片等元素可能在首帧之后才完成布局，稍后再校准一次。
      window.setTimeout(() => {
        if (stickToBottom) scrollToBottom();
      }, 250);
    }
    firstSnapshot = false;
    setStatus('已连接');
  });

  stream.addEventListener('chat', (event) => {
    const message = parseEventData(event);
    if (message) appendMessage(message);
  });

  stream.addEventListener('presence', (event) => {
    const data = parseEventData(event);
    if (data && Number.isInteger(data.online)) {
      elements.onlineCount.textContent = String(data.online);
    }
  });

  stream.addEventListener('clear', () => {
    clearLog();
    setStatus('已连接');
    showError('聊天记录已被管理员清空');
  });

  stream.addEventListener('banned', () => {
    if (stream) stream.close();
    showError('你已被管理员封禁');
    window.setTimeout(() => {
      window.location.replace('/login');
    }, 1200);
  });

  stream.addEventListener('muted', (event) => {
    const data = parseEventData(event);
    showError(data ? describeMute(data.mutedUntil) : '禁言状态已更新');
  });

  stream.addEventListener('error', () => {
    setStatus('连接中断，正在重试…');
    scheduleAuthProbe();
  });
}

function clearImagePreview() {
  if (selectedImage) {
    URL.revokeObjectURL(selectedImage.previewUrl);
    selectedImage = null;
  }

  elements.attachmentImage.removeAttribute('src');
  elements.attachmentMeta.textContent = '';
  elements.attachmentPreview.hidden = true;
}

function clearSelectedImage() {
  clearImagePreview();
  elements.imageInput.value = '';
}

function handleImageSelection() {
  clearImagePreview();

  const file = elements.imageInput.files?.[0] ?? null;
  if (!file) return;

  if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
    elements.imageInput.value = '';
    showError('图片格式仅支持 PNG、JPEG、GIF、WebP');
    return;
  }
  if (file.size > IMAGE_MAX_BYTES) {
    elements.imageInput.value = '';
    showError('图片大小不能超过 4 MB');
    return;
  }

  const previewUrl = URL.createObjectURL(file);
  selectedImage = { file, previewUrl };
  elements.attachmentImage.src = previewUrl;
  elements.attachmentMeta.textContent =
    `${file.type} · ${formatBytes(file.size)}`;
  elements.attachmentPreview.hidden = false;
  showError('');
}

function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        resolve(reader.result);
      } else {
        reject(new Error('读取图片失败'));
      }
    };
    reader.onerror = () => reject(new Error('读取图片失败'));
    reader.readAsDataURL(file);
  });
}

async function sendMessage() {
  if (sending) return;

  showError('');
  const rawValue = elements.input.value;
  const text = rawValue.trim();
  const hasImage = selectedImage !== null;

  if (!text && !hasImage) {
    showError('请输入消息或选择一张图片');
    return;
  }
  if (text.length > MESSAGE_MAX_LENGTH) {
    showError(`消息不能超过 ${MESSAGE_MAX_LENGTH} 个字符`);
    return;
  }

  sending = true;
  elements.sendButton.disabled = true;
  elements.sendButton.textContent = '发送中…';
  elements.imageInput.disabled = true;
  elements.removeImage.disabled = true;

  try {
    const body = { text };
    if (selectedImage) {
      body.image = {
        dataUrl: await fileToDataUrl(selectedImage.file),
      };
    }

    const response = await fetch('/api/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(body),
    });

    if (response.status === 401) {
      window.location.replace('/login');
      return;
    }

    let payload = {};
    try {
      payload = await response.json();
    } catch {
      // 使用通用错误文案
    }

    if (!response.ok) {
      throw new Error(payload.error || `发送失败（HTTP ${response.status}）`);
    }

    if (payload.message) {
      appendMessage(payload.message);
    }

    // 如果发送期间用户没有继续输入，才清空输入框。
    if (elements.input.value === rawValue) {
      elements.input.value = '';
    }
    clearSelectedImage();
    updateCharacterCount();
  } catch (error) {
    showError(
      error instanceof TypeError
        ? '无法连接服务器，消息未发送'
        : error.message || '发送失败，请稍后重试',
    );
  } finally {
    sending = false;
    elements.sendButton.disabled = false;
    elements.sendButton.textContent = '发送';
    elements.imageInput.disabled = false;
    elements.removeImage.disabled = false;
  }
}

async function logout() {
  elements.logoutButton.disabled = true;
  showError('');

  try {
    const response = await fetch('/api/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: '{}',
    });

    if (!response.ok) {
      throw new Error('退出失败，请稍后重试');
    }

    if (stream) stream.close();
    window.location.replace('/login');
  } catch (error) {
    showError(error.message || '退出失败，请稍后重试');
    elements.logoutButton.disabled = false;
  }
}

async function boot() {
  let response;
  try {
    response = await fetch('/api/me', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
  } catch {
    showError('无法连接服务器，请刷新页面重试');
    setStatus('未连接');
    return;
  }

  if (response.status === 401) {
    window.location.replace('/login');
    return;
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    // 下面统一报错
  }

  if (!response.ok || !payload.user) {
    showError(payload.error || '加载账号信息失败，请刷新页面重试');
    setStatus('未连接');
    return;
  }

  currentUser = payload.user;
  elements.currentUser.textContent = currentUser.username;
  if (currentUser.isAdmin) {
    elements.adminLink.hidden = false;
  }

  connectStream();
  updateCharacterCount();
  elements.input.focus();
}

elements.form.addEventListener('submit', (event) => {
  event.preventDefault();
  void sendMessage();
});

elements.input.addEventListener('input', updateCharacterCount);

elements.imageInput.addEventListener('change', handleImageSelection);

elements.removeImage.addEventListener('click', () => {
  clearSelectedImage();
  showError('');
});

elements.input.addEventListener('keydown', (event) => {
  if (
    event.key === 'Enter' &&
    !event.shiftKey &&
    !event.isComposing &&
    event.keyCode !== 229
  ) {
    event.preventDefault();
    elements.form.requestSubmit();
  }
});

elements.logoutButton.addEventListener('click', () => {
  void logout();
});

elements.log.addEventListener(
  'scroll',
  () => {
    stickToBottom = isNearBottom();
  },
  { passive: true },
);

window.addEventListener('pagehide', () => {
  if (stream) stream.close();
});

window.addEventListener('pageshow', (event) => {
  // 从 bfcache 恢复时，EventSource 已在 pagehide 中关闭，需要重新连接。
  if (event.persisted && currentUser) {
    connectStream();
  }
});

void boot();
