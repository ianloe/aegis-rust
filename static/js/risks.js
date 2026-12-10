document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect } = window.AegisDom;

  async function loadRisks() {
    const [aRes, rRes, iRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/risks'),
      fetch('/api/incidents'),
    ]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('rAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('iAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }

    if (rRes.ok) {
      const { risks } = await rRes.json();
      const tbody = document.getElementById('risksTable');
      if (!risks || risks.length === 0) {
        tbody.replaceChildren(emptyRow(7, 'No risks recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...risks.map((r) =>
            el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: r.riskCode }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: r.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 font-medium', textContent: r.title }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: r.category }),
              el('td', { className: 'px-4 py-3 font-bold', textContent: String(r.evaluation?.residualScore ?? '') }),
              el('td', { className: 'px-4 py-3 text-xs' }, [
                el('span', {
                  className: `px-2 py-0.5 rounded ${r.evaluation?.appetiteBreached ? 'bg-red-50 text-red-700 font-semibold' : 'bg-emerald-50 text-emerald-700'}`,
                  textContent: r.evaluation?.appetiteBreached ? 'BREACH' : 'WITHIN',
                }),
              ]),
              el('td', { className: 'px-4 py-3 text-xs', textContent: r.status }),
            ])
          )
        );
      }
    }

    if (iRes.ok) {
      const { incidents } = await iRes.json();
      const tbody = document.getElementById('incidentsTable');
      if (!incidents || incidents.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No incidents recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...incidents.map((i) =>
            el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: i.incidentCode }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: i.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 font-medium', textContent: i.title }),
              el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: i.severity }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: i.status }),
            ])
          )
        );
      }
    }
  }

  document.getElementById('riskForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/risks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('rAsset').value,
        category: document.getElementById('rCat').value,
        title: document.getElementById('rTitle').value,
        inherentLikelihood: Number(document.getElementById('rInhL').value),
        inherentImpact: Number(document.getElementById('rInhI').value),
        residualLikelihood: Number(document.getElementById('rResL').value),
        residualImpact: Number(document.getElementById('rResI').value),
      }),
    });
    if (res.ok) { e.target.reset(); loadRisks(); }
  });

  document.getElementById('incForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('iAsset').value,
        severity: document.getElementById('iSev').value,
        title: document.getElementById('iTitle').value,
      }),
    });
    if (res.ok) { e.target.reset(); loadRisks(); }
  });

  loadRisks();
});
