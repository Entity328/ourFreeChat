'use strict';

const form = document.querySelector('#auth-form');
const errorBox = document.querySelector('#auth-error');

if (form && errorBox) {
  const mode = form.dataset.mode;
  const endpoint = form.dataset.endpoint;
  const submitButton = form.querySelector('button[type="submit"]');

  function showError(message) {
    errorBox.textContent = message;
  }

  form.addEventListener('input', () => showError(''));

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showError('');

    const username = form.elements.namedItem('username').value.trim();
    const password = form.elements.namedItem('password').value;

    if (mode === 'register') {
      const confirmation = form.elements.namedItem('confirm-password').value;
      if (password !== confirmation) {
        showError('两次输入的密码不一致');
        form.elements.namedItem('confirm-password').focus();
        return;
      }
    }

    submitButton.disabled = true;
    form.setAttribute('aria-busy', 'true');
    const originalText = submitButton.textContent;
    submitButton.textContent = '请稍候…';

    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ username, password }),
      });

      let payload = {};
      try {
        payload = await response.json();
      } catch {
        // 保留空对象，使用下面的通用错误文案
      }

      if (!response.ok) {
        throw new Error(payload.error || `请求失败（HTTP ${response.status}）`);
      }

      window.location.replace('/chat');
    } catch (error) {
      showError(
        error instanceof TypeError
          ? '无法连接服务器，请稍后重试'
          : error.message || '操作失败，请稍后重试',
      );
    } finally {
      submitButton.disabled = false;
      submitButton.textContent = originalText;
      form.removeAttribute('aria-busy');
    }
  });
}
