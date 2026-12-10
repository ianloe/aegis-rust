document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, safeHref, showToast } = window.AegisDom;
  const toastEl = document.getElementById('evToast');

  let evMode = 'FILE';
  const modeFileBtn = document.getElementById('evModeFileBtn');
  const modeLinkBtn = document.getElementById('evModeLinkBtn');
  const fileIn = document.getElementById('evFile');
  const urlIn = document.getElementById('evUrl');

  function setMode(m) {
    evMode = m;
    if (m === 'FILE') {
      modeFileBtn.className = 'px-2.5 py-1 rounded bg-slate-900 text-white';
      modeLinkBtn.className = 'px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700';
      fileIn.classList.remove('hidden');
      urlIn.classList.add('hidden');
    } else {
      modeLinkBtn.className = 'px-2.5 py-1 rounded bg-slate-900 text-white';
      modeFileBtn.className = 'px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700';
      urlIn.classList.remove('hidden');
      fileIn.classList.add('hidden');
    }
  }
  modeFileBtn.addEventListener('click', () => setMode('FILE'));
  modeLinkBtn.addEventListener('click', () => setMode('LINK'));

  // Default action due date to +14 days
  const dueEl = document.getElementById('actDue');
  if (dueEl && !dueEl.value) {
    dueEl.value = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  }

  async function loadAll() {
    const [aRes, evRes, actRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/evidence'),
      fetch('/api/actions'),
    ]);

    if (aRes.ok) {
      const assets = (await aRes.json()).assets || [];
      const opts = assets.map((a) => el('option', { value: a.id, textContent: `${a.assetCode} - ${a.name}` }));
      document.getElementById('evAsset').replaceChildren(...opts.map((o) => o.cloneNode(true)));
      document.getElementById('actAsset').replaceChildren(
        el('option', { value: '', textContent: 'Portfolio-Wide (No specific asset)' }),
        ...opts
      );
    }

    if (evRes.ok) {
      const { evidence } = await evRes.json();
      const tbody = document.getElementById('evTable');
      if (!evidence || evidence.length === 0) {
        tbody.replaceChildren(emptyRow(4, 'No evidence uploaded yet.'));
      } else {
        tbody.replaceChildren(
          ...evidence.map((ev) => {
            const linkNode =
              ev.type === 'FILE'
                ? el('a', {
                    href: `/api/evidence/${encodeURIComponent(ev.id)}/download`,
                    className: 'text-sky-700 hover:underline',
                    textContent: ev.originalFilename || 'Download',
                  })
                : el('a', {
                    href: safeHref(ev.url),
                    target: '_blank',
                    rel: 'noopener noreferrer',
                    className: 'text-sky-700 hover:underline',
                    textContent: ev.url || '-',
                  });

            const delBtn = el('button', { type: 'button', className: 'text-red-600 hover:underline', textContent: 'Delete' });
            delBtn.addEventListener('click', async () => {
              const r = await fetch(`/api/evidence?id=${encodeURIComponent(ev.id)}`, { method: 'DELETE' });
              if (r.ok) {
                showToast(toastEl, 'Evidence removed.');
                loadAll();
              } else {
                const err = await r.json().catch(() => ({}));
                showToast(toastEl, err.error || 'Failed to delete evidence.', false);
              }
            });

            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: ev.title }),
              el('td', { className: 'px-4 py-3 text-xs font-mono', textContent: ev.type }),
              el('td', { className: 'px-4 py-3 text-xs' }, [linkNode]),
              el('td', { className: 'px-4 py-3 text-xs' }, [delBtn]),
            ]);
          })
        );
      }
    }

    if (actRes.ok) {
      const { actions } = await actRes.json();
      const box = document.getElementById('actList');
      if (!actions || actions.length === 0) {
        box.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No governance actions recorded.' }));
      } else {
        const now = Date.now();
        box.replaceChildren(
          ...actions.map((a) => {
            const overdue = a.status !== 'DONE' && a.dueDate && new Date(a.dueDate).getTime() < now;
            const btns = [];
            if (a.status === 'OPEN') {
              const progBtn = el('button', { type: 'button', className: 'text-sky-700 hover:underline mr-2', textContent: 'In Progress' });
              progBtn.addEventListener('click', async () => {
                await fetch('/api/actions', {
                  method: 'PATCH',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ id: a.id, status: 'IN_PROGRESS' }),
                });
                loadAll();
              });
              btns.push(progBtn);
            }
            if (a.status !== 'DONE') {
              const doneBtn = el('button', { type: 'button', className: 'text-emerald-700 hover:underline', textContent: 'Complete' });
              doneBtn.addEventListener('click', async () => {
                await fetch('/api/actions', {
                  method: 'PATCH',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ id: a.id, status: 'DONE' }),
                });
                loadAll();
              });
              btns.push(doneBtn);
            }

            return el('div', { className: 'p-3 rounded border border-slate-200 bg-slate-50 flex items-center justify-between gap-2' }, [
              el('div', {}, [
                el('div', { className: 'font-medium text-slate-900', textContent: a.title }),
                el('div', {
                  className: overdue ? 'text-[11px] text-red-600 font-semibold' : 'text-[11px] text-slate-500',
                  textContent: `${a.status} · Due ${a.dueDate ? new Date(a.dueDate).toLocaleDateString() : '-'}${overdue ? ' (OVERDUE)' : ''}`,
                }),
              ]),
              el('div', { className: 'shrink-0' }, btns),
            ]);
          })
        );
      }
    }
  }

  document.getElementById('evForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append('title', document.getElementById('evTitle').value);
    const assetId = document.getElementById('evAsset').value;
    if (assetId) {
      fd.append('entityType', 'AI_ASSET');
      fd.append('entityId', assetId);
    }
    if (evMode === 'LINK') {
      fd.append('url', urlIn.value);
    } else if (fileIn.files[0]) {
      fd.append('file', fileIn.files[0]);
    }
    const res = await fetch('/api/evidence', { method: 'POST', body: fd });
    if (res.ok) {
      showToast(toastEl, 'Evidence saved.');
      e.target.reset();
      loadAll();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to upload evidence.', false);
    }
  });

  document.getElementById('actForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/actions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('actAsset').value || null,
        title: document.getElementById('actTitle').value,
        description: document.getElementById('actDesc').value || null,
        dueDate: document.getElementById('actDue').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Governance action created.');
      document.getElementById('actTitle').value = '';
      document.getElementById('actDesc').value = '';
      loadAll();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to create action.', false);
    }
  });

  loadAll();
});
