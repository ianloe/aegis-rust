document.addEventListener('DOMContentLoaded', () => {
  const { showToast } = window.AegisDom;
  const toastEl = document.getElementById('secToast');

  async function loadSecurity() {
    const res = await fetch('/api/auth/security');
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.getElementById('mfaBadge');
    if (data.mfaEnabled) {
      badge.textContent = 'Enabled';
      badge.className = 'px-2 py-0.5 text-xs rounded bg-emerald-50 text-emerald-700 font-medium';
      document.getElementById('mfaDisableBox').classList.remove('hidden');
      document.getElementById('mfaEnableBox').classList.add('hidden');
    } else {
      badge.textContent = 'Not Enabled';
      badge.className = 'px-2 py-0.5 text-xs rounded bg-slate-100 text-slate-600';
      document.getElementById('mfaEnableBox').classList.remove('hidden');
      document.getElementById('mfaDisableBox').classList.add('hidden');
    }
  }

  const startBtn = document.getElementById('startMfaSetupBtn');
  if (startBtn) {
    startBtn.addEventListener('click', async () => {
      const pwdInput = document.getElementById('setupMfaPw');
      const res = await fetch('/api/auth/security', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'setup_mfa',
          currentPassword: pwdInput ? pwdInput.value : '',
        }),
      });
      const data = await res.json();
      if (res.ok) {
        document.getElementById('mfaSecret').textContent = data.secret;
        document.getElementById('mfaUri').textContent = data.otpauthUri;
        document.getElementById('mfaSetupPanel').classList.remove('hidden');
      } else {
        showToast(toastEl, data.error || 'Failed to start MFA setup.', false);
      }
    });
  }

  document.getElementById('verifyMfaForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/auth/security', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'verify_mfa', code: document.getElementById('verifyMfaCode').value }),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(toastEl, 'MFA enabled.');
      document.getElementById('mfaSetupPanel').classList.add('hidden');
      loadSecurity();
    } else {
      showToast(toastEl, data.error || 'Invalid code.', false);
    }
  });

  document.getElementById('disableMfaForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/auth/security', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'disable_mfa',
        currentPassword: document.getElementById('disableMfaPw').value,
        code: document.getElementById('disableMfaCode') ? document.getElementById('disableMfaCode').value : '',
      }),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(toastEl, 'MFA disabled.');
      loadSecurity();
    } else {
      showToast(toastEl, data.error || 'Failed to disable MFA.', false);
    }
  });

  document.getElementById('changePwForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/auth/security', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'change_password',
        currentPassword: document.getElementById('curPw').value,
        newPassword: document.getElementById('newPw').value,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(toastEl, 'Password updated.');
      e.target.reset();
    } else {
      showToast(toastEl, data.error || 'Failed to update password.', false);
    }
  });

  loadSecurity();
});
