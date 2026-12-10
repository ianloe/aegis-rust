document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow } = window.AegisDom;

  async function setDisc(id, status) {
    await fetch('/api/discovery', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, status }),
    });
    loadShadow();
  }

  async function loadShadow() {
    const res = await fetch('/api/discovery');
    if (!res.ok) return;
    const { candidates } = await res.json();
    const tbody = document.getElementById('shadowTable');
    if (!candidates || candidates.length === 0) {
      tbody.replaceChildren(emptyRow(7, 'No Shadow AI candidates detected yet.'));
      return;
    }

    tbody.replaceChildren(
      ...candidates.map((c) => {
        const sancBtn = el('button', { className: 'text-emerald-700 hover:underline mr-2', textContent: 'Sanction' });
        sancBtn.addEventListener('click', () => setDisc(c.id, 'SANCTIONED'));
        const blkBtn = el('button', { className: 'text-red-600 hover:underline mr-2', textContent: 'Block' });
        blkBtn.addEventListener('click', () => setDisc(c.id, 'BLOCKED'));
        const disBtn = el('button', { className: 'text-slate-500 hover:underline', textContent: 'Dismiss' });
        disBtn.addEventListener('click', () => setDisc(c.id, 'DISMISSED'));

        return el('tr', {}, [
          el('td', { className: 'px-4 py-3' }, [
            el('div', { className: 'font-medium', textContent: c.providerName }),
            el('div', { className: 'text-xs text-slate-500 font-mono', textContent: c.domain }),
          ]),
          el('td', { className: 'px-4 py-3 text-xs', textContent: c.category }),
          el('td', { className: 'px-4 py-3 text-xs font-mono', textContent: c.source }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: c.businessUnit }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: String(c.requestCount) }),
          el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: c.status }),
          el('td', { className: 'px-4 py-3 text-xs' }, [sancBtn, blkBtn, disBtn]),
        ]);
      })
    );
  }

  loadShadow();
});
