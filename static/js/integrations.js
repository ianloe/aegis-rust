document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, showToast } = window.AegisDom;
  const toastEl = document.getElementById('intToast');

  async function loadIntegrations() {
    const [keysRes, alertsRes] = await Promise.all([
      fetch('/api/telemetry/keys'),
      fetch('/api/alerts'),
    ]);

    if (keysRes.ok) {
      const { keys } = await keysRes.json();
      const tbody = document.getElementById('keysTable');
      if (!keys || keys.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No telemetry API keys issued.'));
      } else {
        tbody.replaceChildren(
          ...keys.map((k) => {
            const toggleBtn = el('button', {
              className: 'text-sky-700 hover:underline mr-2',
              textContent: k.isActive ? 'Revoke' : 'Activate',
            });
            toggleBtn.addEventListener('click', async () => {
              await fetch('/api/telemetry/keys', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: k.id, isActive: !k.isActive }),
              });
              loadIntegrations();
            });

            const delBtn = el('button', {
              className: 'text-red-600 hover:underline',
              textContent: 'Delete',
            });
            delBtn.addEventListener('click', async () => {
              await fetch(`/api/telemetry/keys?id=${encodeURIComponent(k.id)}`, { method: 'DELETE' });
              loadIntegrations();
            });

            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: k.name }),
              el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: `${k.keyPrefix}...` }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: (k.allowedAssetCodes || []).join(', ') }),
              el('td', { className: 'px-4 py-3' }, [
                el('span', {
                  className: `px-2 py-0.5 text-xs rounded ${k.isActive ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`,
                  textContent: k.isActive ? 'Active' : 'Revoked',
                }),
              ]),
              el('td', { className: 'px-4 py-3 text-xs' }, [toggleBtn, delBtn]),
            ]);
          })
        );
      }
    }

    if (alertsRes.ok) {
      const { rules } = await alertsRes.json();
      const tbody = document.getElementById('rulesTable');
      tbody.replaceChildren(
        ...(rules || []).map((r) => {
          const chSelect = el('select', { className: 'px-2 py-1 border border-slate-300 rounded text-xs' }, [
            el('option', { value: 'IN_APP', textContent: 'IN_APP' }),
            el('option', { value: 'WEBHOOK', textContent: 'WEBHOOK' }),
            el('option', { value: 'TELEGRAM', textContent: 'TELEGRAM' }),
          ]);
          chSelect.value = r.channel;

          const whInput = el('input', {
            type: 'text',
            placeholder: 'Webhook URL or Bot Token',
            className: 'w-full px-2 py-1 border border-slate-300 rounded text-xs',
          });
          const tgInput = el('input', {
            type: 'text',
            value: r.telegramChatId || '',
            placeholder: 'Telegram Chat ID',
            className: 'w-full px-2 py-1 border border-slate-300 rounded text-xs',
          });
          const enCheck = el('input', { type: 'checkbox', checked: r.isEnabled });

          const saveBtn = el('button', {
            className: 'px-3 py-1 bg-sky-700 text-white rounded text-xs',
            textContent: 'Save',
          });
          saveBtn.addEventListener('click', async () => {
            const body = {
              id: r.id,
              isEnabled: enCheck.checked,
              channel: chSelect.value,
              telegramChatId: tgInput.value,
            };
            const wh = whInput.value.trim();
            if (wh) body.webhookUrl = wh;
            const res = await fetch('/api/alerts', {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body),
            });
            if (res.ok) showToast(toastEl, 'Alert rule saved.');
            else showToast(toastEl, 'Failed to save alert rule.', false);
          });

          return el('tr', {}, [
            el('td', { className: 'px-4 py-3' }, [
              el('div', { className: 'font-medium text-slate-800', textContent: r.label }),
              el('div', { className: 'text-xs text-slate-500', textContent: r.eventType }),
            ]),
            el('td', { className: 'px-4 py-3' }, [chSelect]),
            el('td', { className: 'px-4 py-3 space-y-1' }, [whInput, tgInput]),
            el('td', { className: 'px-4 py-3' }, [enCheck]),
            el('td', { className: 'px-4 py-3' }, [saveBtn]),
          ]);
        })
      );
    }
  }

  document.getElementById('createKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const codes = document.getElementById('kAssets').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await fetch('/api/telemetry/keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: document.getElementById('kName').value, allowedAssetCodes: codes }),
    });
    const data = await res.json();
    if (res.ok) {
      document.getElementById('newKeyValue').textContent = data.key.rawKey;
      document.getElementById('newKeyBanner').classList.remove('hidden');
      e.target.reset();
      loadIntegrations();
    } else {
      showToast(toastEl, data.error || 'Failed to generate key.', false);
    }
  });

  const digestBtn = document.getElementById('runDigestBtn');
  if (digestBtn) {
    digestBtn.addEventListener('click', async () => {
      const res = await fetch('/api/alerts', { method: 'POST' });
      const data = await res.json();
      if (res.ok) {
        showToast(
          toastEl,
          `Digest complete: ${data.digest.appetiteBreaches} risk breaches, ${data.digest.overdueActions} overdue actions, ${data.digest.overdueAppraisals} overdue appraisals.`
        );
      } else {
        showToast(toastEl, 'Failed to run digest.', false);
      }
    });
  }

  loadIntegrations();
});
