document.addEventListener('DOMContentLoaded', () => {
  const { showToast, el, text } = window.AegisDom;
  const toastEl = document.getElementById('secToast');

  function b64urlToBuf(b64url) {
    const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(b64);
    const arr = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) arr[i] = raw.charCodeAt(i);
    return arr.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function renderPasskeys(passkeys) {
    const listEl = document.getElementById('passkeyList');
    const badge = document.getElementById('passkeyCountBadge');
    if (!listEl) return;
    const items = Array.isArray(passkeys) ? passkeys : [];
    if (badge) {
      badge.textContent = `${items.length} registered`;
    }
    if (items.length === 0) {
      listEl.replaceChildren(
        el('div', { className: 'text-slate-400 italic' }, ['No passkeys registered yet.'])
      );
      return;
    }

    const rows = items.map((pk) => {
      const removeBtn = el(
        'button',
        {
          type: 'button',
          className: 'px-2.5 py-1 bg-red-50 text-red-700 border border-red-200 rounded hover:bg-red-100',
        },
        ['Remove']
      );
      removeBtn.addEventListener('click', async () => {
        const currentPassword = window.prompt('Enter your current password to remove this passkey:');
        if (!currentPassword) return;
        const code = window.prompt('Enter your 6-digit authenticator code (leave blank if MFA is not enabled):') || undefined;
        const res = await fetch(`/api/auth/passkey?id=${encodeURIComponent(pk.id)}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword, code }),
        });
        const body = await res.json();
        if (res.ok) {
          showToast(toastEl, 'Passkey removed.');
          loadSecurity();
        } else {
          showToast(toastEl, body.error || 'Failed to remove passkey.', false);
        }
      });

      return el(
        'div',
        {
          className:
            'flex items-center justify-between p-3 bg-slate-50 border border-slate-200 rounded-md',
        },
        [
          el('div', {}, [
            el('div', { className: 'font-medium text-slate-800' }, [pk.deviceName || 'Passkey']),
            el('div', { className: 'text-[11px] text-slate-500' }, [
              `Added: ${new Date(pk.createdAt).toLocaleDateString()}${
                pk.lastUsedAt ? ` · Last used: ${new Date(pk.lastUsedAt).toLocaleDateString()}` : ''
              }`,
            ]),
          ]),
          removeBtn,
        ]
      );
    });
    listEl.replaceChildren(...rows);
  }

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
    renderPasskeys(data.passkeys);
  }

  const startBtn = document.getElementById('startMfaSetupBtn');
  if (startBtn) {
    startBtn.addEventListener('click', async () => {
      const pwdInput = document.getElementById('setupMfaPw');
      const currentPassword = pwdInput ? pwdInput.value : '';
      if (!currentPassword) {
        showToast(toastEl, 'Please enter your current password first.', false);
        if (pwdInput) pwdInput.focus();
        return;
      }
      const res = await fetch('/api/auth/security', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'setup_mfa',
          currentPassword,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        const qrImg = document.getElementById('mfaQrImg');
        if (qrImg && data.qrDataUrl) {
          qrImg.src = data.qrDataUrl;
          qrImg.classList.remove('hidden');
        }
        document.getElementById('mfaSecret').textContent = data.secret || '';
        document.getElementById('mfaUri').textContent = data.otpauthUri || '';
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
    const newPassword = document.getElementById('newPw').value;
    const confirmEl = document.getElementById('confirmNewPw');
    const confirmPassword = confirmEl ? confirmEl.value : newPassword;
    if (newPassword !== confirmPassword) {
      showToast(toastEl, 'New passwords do not match.', false);
      if (confirmEl) confirmEl.focus();
      return;
    }
    const res = await fetch('/api/auth/security', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'change_password',
        currentPassword: document.getElementById('curPw').value,
        newPassword,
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

  const regPasskeyBtn = document.getElementById('registerPasskeyBtn');
  if (regPasskeyBtn) {
    regPasskeyBtn.addEventListener('click', async () => {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        showToast(toastEl, 'WebAuthn Passkeys are not supported in this browser.', false);
        return;
      }
      try {
        const currentPassword = window.prompt('Enter your current password to register a passkey:');
        if (!currentPassword) return;
        const code = window.prompt('Enter your 6-digit authenticator code (leave blank if MFA is not enabled):') || undefined;
        const optRes = await fetch('/api/auth/passkey/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword, code }),
        });
        const optData = await optRes.json();
        if (!optRes.ok) {
          showToast(toastEl, optData.error || 'Failed to start passkey registration.', false);
          return;
        }
        const pk = optData.publicKey;
        const publicKey = {
          ...pk,
          challenge: b64urlToBuf(pk.challenge),
          user: { ...pk.user, id: b64urlToBuf(pk.user.id) },
          excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
            ...c,
            id: b64urlToBuf(c.id),
          })),
        };
        const cred = await navigator.credentials.create({ publicKey });
        if (!cred) return;
        const payload = {
          challengeToken: optData.challengeToken,
          deviceName: document.getElementById('passkeyDeviceName').value || 'Passkey',
          credential: {
            id: cred.id,
            rawId: bufToB64url(cred.rawId),
            type: cred.type,
            response: {
              attestationObject: bufToB64url(cred.response.attestationObject),
              clientDataJSON: bufToB64url(cred.response.clientDataJSON),
            },
          },
        };
        const verRes = await fetch('/api/auth/passkey/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const verData = await verRes.json();
        if (verRes.ok) {
          showToast(toastEl, 'Passkey registered.');
          document.getElementById('passkeyDeviceName').value = '';
          loadSecurity();
        } else {
          showToast(toastEl, verData.error || 'Passkey verification failed.', false);
        }
      } catch (err) {
        showToast(toastEl, err.message || 'Passkey registration cancelled.', false);
      }
    });
  }

  loadSecurity();
});
