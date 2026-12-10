document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, showToast } = window.AegisDom;
  const toastEl = document.getElementById('shadowToast');

  let allCandidates = [];

  document.getElementById('shadowInsightBtn').addEventListener('click', async () => {
    const box = document.getElementById('shadowInsightBox');
    box.classList.remove('hidden');
    box.textContent = 'Generating Shadow AI triage brief...';
    const res = await fetch('/api/ai/insights', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'SHADOW_AI' }),
    });
    const data = await res.json();
    box.textContent = res.ok ? data.insight : (data.error || 'AI provider not configured.');
  });

  async function setDisc(id, actionOrStatus) {
    const payload =
      actionOrStatus === 'PROMOTE_TO_ASSET'
        ? { id, action: 'PROMOTE_TO_ASSET' }
        : { id, status: actionOrStatus };
    const res = await fetch('/api/discovery', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      showToast(toastEl, actionOrStatus === 'PROMOTE_TO_ASSET' ? 'Promoted to AI Asset Register.' : `Updated status to ${actionOrStatus}.`);
      loadShadow();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to update discovery candidate.', false);
    }
  }

  function renderShadow() {
    const q = (document.getElementById('shSearch').value || '').trim().toLowerCase();
    const src = document.getElementById('shSourceFilter').value;
    const st = document.getElementById('shStatusFilter').value;

    const openCount = allCandidates.filter((c) => c.status === 'DETECTED' || c.status === 'UNDER_REVIEW').length;
    const totalReqs = allCandidates.reduce((s, c) => s + Number(c.requestCount || 0), 0);
    const totalMb = allCandidates.reduce((s, c) => s + Number(c.bytesUploaded || 0), 0) / (1024 * 1024);
    const triaged = allCandidates.filter((c) => c.status === 'SANCTIONED' || c.status === 'BLOCKED').length;

    document.getElementById('shKpiOpen').textContent = String(openCount);
    document.getElementById('shKpiReqs').textContent = String(totalReqs);
    document.getElementById('shKpiBytes').textContent = totalMb.toFixed(1);
    document.getElementById('shKpiTriaged').textContent = String(triaged);

    const filtered = allCandidates.filter((c) => {
      if (src !== 'ALL' && c.source !== src) return false;
      if (st !== 'ALL' && c.status !== st) return false;
      if (q && !c.domain.toLowerCase().includes(q) && !(c.providerName || '').toLowerCase().includes(q) && !(c.businessUnit || '').toLowerCase().includes(q)) return false;
      return true;
    });

    const tbody = document.getElementById('shadowTable');
    if (filtered.length === 0) {
      tbody.replaceChildren(emptyRow(8, 'No Shadow AI candidates match the current filter.'));
      return;
    }

    tbody.replaceChildren(
      ...filtered.map((c) => {
        const promBtn = el('button', { type: 'button', className: 'text-sky-700 hover:underline mr-2 font-medium', textContent: 'Promote' });
        promBtn.addEventListener('click', () => setDisc(c.id, 'PROMOTE_TO_ASSET'));
        const sancBtn = el('button', { type: 'button', className: 'text-emerald-700 hover:underline mr-2', textContent: 'Sanction' });
        sancBtn.addEventListener('click', () => setDisc(c.id, 'SANCTIONED'));
        const blkBtn = el('button', { type: 'button', className: 'text-red-600 hover:underline mr-2', textContent: 'Block' });
        blkBtn.addEventListener('click', () => setDisc(c.id, 'BLOCKED'));
        const disBtn = el('button', { type: 'button', className: 'text-slate-500 hover:underline', textContent: 'Dismiss' });
        disBtn.addEventListener('click', () => setDisc(c.id, 'DISMISSED'));

        const mb = (Number(c.bytesUploaded || 0) / (1024 * 1024)).toFixed(2);
        return el('tr', {}, [
          el('td', { className: 'px-4 py-3' }, [
            el('div', { className: 'font-medium', textContent: c.providerName }),
            el('div', { className: 'text-xs text-slate-500 font-mono', textContent: c.domain }),
          ]),
          el('td', { className: 'px-4 py-3 text-xs font-mono', textContent: c.source }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: c.businessUnit }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: String(c.requestCount || 0) }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: mb }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: String(c.uniqueUsers || 0) }),
          el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: c.status }),
          el('td', { className: 'px-4 py-3 text-xs' }, [promBtn, sancBtn, blkBtn, disBtn]),
        ]);
      })
    );
  }

  async function loadShadow() {
    const res = await fetch('/api/discovery');
    if (!res.ok) return;
    allCandidates = (await res.json()).candidates || [];
    renderShadow();
  }

  ['shSearch', 'shSourceFilter', 'shStatusFilter'].forEach((id) => {
    const node = document.getElementById(id);
    node.addEventListener('input', renderShadow);
    node.addEventListener('change', renderShadow);
  });

  document.getElementById('shadowSimForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/discovery/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        events: [
          {
            domain: document.getElementById('simDomain').value,
            source: document.getElementById('simSource').value,
            businessUnit: document.getElementById('simBu').value,
            requestCount: 42,
            bytesUploaded: 1500000,
            uniqueUsers: 5,
          },
        ],
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Simulated discovery event ingested.');
      loadShadow();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Simulation failed.', false);
    }
  });

  loadShadow();
});
