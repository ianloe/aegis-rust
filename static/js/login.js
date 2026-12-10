document.addEventListener('DOMContentLoaded', () => {
  let challengeToken = null;
  const form = document.getElementById('loginForm');
  const errEl = document.getElementById('err');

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

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errEl.classList.add('hidden');
      const payload = challengeToken
        ? { challengeToken, mfaCode: document.getElementById('mfaCode').value }
        : { email: document.getElementById('email').value, password: document.getElementById('password').value };

      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        errEl.textContent = data.error || 'Sign-in failed.';
        errEl.classList.remove('hidden');
        return;
      }
      if (data.mfaRequired) {
        challengeToken = data.challengeToken;
        document.getElementById('mfaBox').classList.remove('hidden');
        return;
      }
      window.location.href = '/';
    });
  }

  const passkeyBtn = document.getElementById('passkeyLoginBtn');
  if (passkeyBtn) {
    passkeyBtn.addEventListener('click', async () => {
      errEl.classList.add('hidden');
      if (!window.PublicKeyCredential || !navigator.credentials) {
        errEl.textContent = 'WebAuthn Passkeys are not supported in this browser.';
        errEl.classList.remove('hidden');
        return;
      }
      try {
        const optRes = await fetch('/api/auth/passkey/login/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        });
        const optData = await optRes.json();
        if (!optRes.ok) {
          errEl.textContent = optData.error || 'Failed to start passkey sign-in.';
          errEl.classList.remove('hidden');
          return;
        }
        const pk = optData.publicKey;
        const publicKey = {
          ...pk,
          challenge: b64urlToBuf(pk.challenge),
          allowCredentials: (pk.allowCredentials || []).map((c) => ({
            ...c,
            id: b64urlToBuf(c.id),
          })),
        };
        const assertion = await navigator.credentials.get({ publicKey });
        if (!assertion) return;
        const verRes = await fetch('/api/auth/passkey/login/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            challengeToken: optData.challengeToken,
            credential: {
              id: assertion.id,
              rawId: bufToB64url(assertion.rawId),
              type: assertion.type,
              response: {
                authenticatorData: bufToB64url(assertion.response.authenticatorData),
                clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
                signature: bufToB64url(assertion.response.signature),
                userHandle: assertion.response.userHandle
                  ? bufToB64url(assertion.response.userHandle)
                  : null,
              },
            },
          }),
        });
        const verData = await verRes.json();
        if (!verRes.ok) {
          errEl.textContent = verData.error || 'Passkey sign-in failed.';
          errEl.classList.remove('hidden');
          return;
        }
        window.location.href = '/';
      } catch (err) {
        errEl.textContent = err.message || 'Passkey sign-in cancelled.';
        errEl.classList.remove('hidden');
      }
    });
  }
});
