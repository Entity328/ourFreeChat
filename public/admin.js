'use strict';

const elements = {
  adminName: document.querySelector('#admin-name'),
  logoutButton: document.querySelector('#logout-button'),
  error: document.querySelector('#admin-error'),
  notice: document.querySelector('#admin-notice'),
  statUsers: document.querySelector('#stat-users'),
  statMessages: document.querySelector('#stat-messages'),
  statImages: document.querySelector('#stat-images'),
  statCrypto: document.querySelector('#stat-crypto'),
  ipForm: document.querySelector('#ip-ban-form'),
  ipInput: document.querySelector('#ip-input'),
  ipReason: document.querySelector('#ip-reason'),
  ipRows: document.querySelector('#ip-ban-rows'),
  ipEmpty: document.querySelector('#ip-empty'),
  userRows: document.querySelector('#user-rows'),
  clearConfirm: document.querySelector('#clear-confirm'),
  clearButton: document.querySelector('#clear-button'),
  clearResult: document.querySelector('#clear-result'),
};

const MUTE_OPTIONS = [
  { label: '10 分钟', minutes: 10 },
  { label: '1 小时', minutes: 60 },
  { label: '1 天', minutes: 1440 },
  { label: '7 天', minutes: 10080 },
  { label: '永久', minutes: 0 },
];

let currentUser = null;

function showError(message) {
  elements.error.textContent = message ?? '';
}

function showNotice(message) {
  elements.notice.textContent = message ?? '';
}

function formatTime(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString('zh-CN', { hour12: false });
}

function createCell(text) {
  const cell = document.createElement('td');
  cell.textContent = text;
  return cell;
}

async function api(path, body) {
  const response = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    cache: 'no-store',
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (response.status === 401) {
    window.location.replace('/login');
    throw new Error('登录已过期');
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    // 使用下面的通用错误
  }

  if (!response.ok) {
    throw new Error(payload.error || `请求失败（HTTP ${response.status}）`);
  }
  return payload;
}

function muteStatus(user) {
  if (user.mutedUntil === -1) return '永久禁言';
  if (user.mutedUntil > Date.now()) return `禁言至 ${formatTime(user.mutedUntil)}`;
  return '未禁言';
}

function accountStatus(user) {
  if (user.isBanned) {
    return user.banReason ? `已封禁：${user.banReason}` : '已封禁';
  }
  return muteStatus(user);
}

function createMuteSelect(userId) {
  const select = document.createElement('select');
  select.className = 'mute-duration';
  select.setAttribute('aria-label', '禁言时长');

  for (const option of MUTE_OPTIONS) {
    const item = document.createElement('option');
    item.value = String(option.minutes);
    item.textContent = option.label;
    select.append(item);
  }

  select.dataset.userId = String(userId);
  return select;
}

function renderUsers(users) {
  elements.userRows.replaceChildren();

  for (const user of users) {
    const row = document.createElement('tr');
    row.dataset.userId = String(user.id);

    row.append(
      createCell(String(user.id)),
      createCell(user.username),
      createCell(user.isAdmin ? '管理员' : '普通用户'),
      createCell(accountStatus(user)),
    );

    const actions = document.createElement('td');
    actions.className = 'row-actions';

    if (user.isAdmin) {
      actions.textContent = '—';
    } else {
      const banButton = document.createElement('button');
      banButton.type = 'button';
      banButton.className = 'small-button';
      banButton.textContent = user.isBanned ? '解封' : '封禁';
      banButton.addEventListener('click', () => {
        void toggleBan(user);
      });
      actions.append(banButton);

      if (user.isBanned) {
        // 已封禁的账号只需处理解封
      } else if (user.mutedUntil !== 0) {
        const unmuteButton = document.createElement('button');
        unmuteButton.type = 'button';
        unmuteButton.className = 'small-button';
        unmuteButton.textContent = '解除禁言';
        unmuteButton.addEventListener('click', () => {
          void unmute(user);
        });
        actions.append(unmuteButton);
      } else {
        const select = createMuteSelect(user.id);
        actions.append(select);

        const muteButton = document.createElement('button');
        muteButton.type = 'button';
        muteButton.className = 'small-button';
        muteButton.textContent = '禁言';
        muteButton.addEventListener('click', () => {
          void mute(user, Number(select.value));
        });
        actions.append(muteButton);
      }
    }

    row.append(actions);
    elements.userRows.append(row);
  }
}

function renderIpBans(ipBans) {
  elements.ipRows.replaceChildren();
  elements.ipEmpty.hidden = ipBans.length > 0;

  for (const ban of ipBans) {
    const row = document.createElement('tr');
    row.append(
      createCell(ban.ip),
      createCell(ban.reason || '—'),
      createCell(formatTime(ban.createdAt)),
    );

    const actions = document.createElement('td');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'small-button';
    button.textContent = '解封';
    button.addEventListener('click', () => {
      void unbanIp(ban.ip);
    });
    actions.append(button);
    row.append(actions);
    elements.ipRows.append(row);
  }
}

async function loadOverview() {
  const data = await api('/api/admin/overview');

  elements.statUsers.textContent = String(data.stats.users);
  elements.statMessages.textContent = String(data.stats.messages);
  elements.statImages.textContent = String(data.stats.images);
  elements.statCrypto.textContent = data.keyLoaded
    ? '已启用'
    : '密钥已销毁，需重启';

  renderUsers(data.users);
  renderIpBans(data.ipBans);
}

async function runAction(action, successMessage) {
  showError('');
  showNotice('');
  try {
    await action();
    showNotice(successMessage);
    await loadOverview();
  } catch (error) {
    showError(error.message || '操作失败，请重试');
  }
}

async function toggleBan(user) {
  const path = user.isBanned ? '/api/admin/unban-user' : '/api/admin/ban-user';
  let reason = null;

  if (!user.isBanned) {
    const answer = window.prompt('封禁理由（可留空）', '');
    if (answer === null) return;
    reason = answer;
  }

  await runAction(
    () => api(path, reason === null ? { userId: user.id } : { userId: user.id, reason }),
    user.isBanned ? `已解封 ${user.username}` : `已封禁 ${user.username}`,
  );
}

async function mute(user, durationMinutes) {
  await runAction(
    () => api('/api/admin/mute-user', { userId: user.id, durationMinutes }),
    durationMinutes === 0
      ? `已永久禁言 ${user.username}`
      : `已禁言 ${user.username} ${durationMinutes} 分钟`,
  );
}

async function unmute(user) {
  await runAction(
    () => api('/api/admin/unmute-user', { userId: user.id }),
    `已解除 ${user.username} 的禁言`,
  );
}

async function unbanIp(ip) {
  if (!window.confirm(`确定解除对 ${ip} 的封禁？`)) return;
  await runAction(
    () => api('/api/admin/unban-ip', { ip }),
    `已解除对 ${ip} 的封禁`,
  );
}

async function logout() {
  elements.logoutButton.disabled = true;
  try {
    await fetch('/api/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: '{}',
    });
    window.location.replace('/login');
  } catch {
    showError('退出失败，请稍后重试');
    elements.logoutButton.disabled = false;
  }
}

async function clearHistory() {
  showError('');
  showNotice('');
  elements.clearResult.textContent = '';

  if (elements.clearConfirm.value.trim() !== 'CLEAR') {
    showError('请输入 CLEAR 以确认清空');
    return;
  }
  if (!window.confirm('确定清空全部聊天记录？此操作不可撤销。')) return;

  elements.clearButton.disabled = true;
  try {
    const result = await api('/api/admin/clear-history', { confirm: 'CLEAR' });
    elements.clearResult.textContent =
      `已删除 ${result.messages} 条消息、${result.images} 张图片；` +
      '加密密钥已销毁，重启服务后会自动生成新密钥。';
    elements.clearConfirm.value = '';

    showNotice('聊天记录已清空，密钥已销毁；重启服务后可继续发送消息');
    await loadOverview();
  } catch (error) {
    showError(error.message || '清空失败，请重试');
  } finally {
    elements.clearButton.disabled = false;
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
    showError(payload.error || '加载账号信息失败');
    return;
  }

  currentUser = payload.user;
  if (!currentUser.isAdmin) {
    window.location.replace('/chat');
    return;
  }

  elements.adminName.textContent = currentUser.username;

  try {
    await loadOverview();
  } catch (error) {
    showError(error.message || '加载管理数据失败');
  }
}

async function banIp() {
  showError('');
  showNotice('');

  const ip = elements.ipInput.value.trim();
  const reason = elements.ipReason.value.trim();
  if (!ip) {
    showError('请输入要封禁的 IP');
    return;
  }

  try {
    await api('/api/admin/ban-ip', reason ? { ip, reason } : { ip });
    showNotice(`已封禁 ${ip}`);
    elements.ipInput.value = '';
    elements.ipReason.value = '';
    await loadOverview();
  } catch (error) {
    showError(error.message || '封禁失败，请重试');
  }
}

elements.ipForm.addEventListener('submit', (event) => {
  event.preventDefault();
  void banIp();
});

elements.clearButton.addEventListener('click', () => {
  void clearHistory();
});

elements.logoutButton.addEventListener('click', () => {
  void logout();
});

void boot();
