document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect } = window.AegisDom;

  async function reviewGate(id, status) {
    await fetch('/api/gates', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, status }),
    });
    loadGates();
  }

  async function loadGates() {
    const [aRes, gRes] = await Promise.all([fetch('/api/assets'), fetch('/api/gates')]);
    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('gAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }
    if (gRes.ok) {
      const { requests } = await gRes.json();
      const tbody = document.getElementById('gatesTable');
      if (!requests || requests.length === 0) {
        tbody.replaceChildren(emptyRow(6, 'No stage-gate requests yet.'));
        return;
      }
      tbody.replaceChildren(
        ...requests.map((r) => {
          const actCell = el('td', { className: 'px-4 py-3 text-xs' });
          if (r.status === 'PENDING') {
            const appBtn = el('button', { className: 'text-emerald-700 hover:underline mr-2', textContent: 'Approve' });
            appBtn.addEventListener('click', () => reviewGate(r.id, 'APPROVED'));
            const rejBtn = el('button', { className: 'text-red-600 hover:underline', textContent: 'Reject' });
            rejBtn.addEventListener('click', () => reviewGate(r.id, 'REJECTED'));
            actCell.append(appBtn, rejBtn);
          } else {
            actCell.textContent = 'Reviewed';
          }

          return el('tr', {}, [
            el('td', { className: 'px-4 py-3 font-medium', textContent: r.asset?.assetCode || '' }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: r.targetLifecycleStage }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: r.targetAutonomyLevel }),
            el('td', { className: 'px-4 py-3 text-xs' }, [
              el('span', {
                className: `px-2 py-0.5 rounded ${r.readinessPassed ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700'}`,
                textContent: r.readinessPassed ? 'PASSED' : 'GAPS',
              }),
            ]),
            el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: r.status }),
            actCell,
          ]);
        })
      );
    }
  }

  document.getElementById('gateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await fetch('/api/gates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('gAsset').value,
        targetLifecycleStage: document.getElementById('gStage').value,
        targetAutonomyLevel: document.getElementById('gAut').value,
      }),
    });
    loadGates();
  });

  loadGates();
});
