document.addEventListener('DOMContentLoaded', () => {
  let challengeToken = null;
  const form = document.getElementById('loginForm');
  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('err');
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
});
