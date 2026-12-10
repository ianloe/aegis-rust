document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('frameToast');
  let criteriaCache = [];

  async function loadFrame() {
    const [aRes, fRes, arRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/frame/assessments'),
      fetch('/api/frame/authority'),
    ]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('arAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('faAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }

    if (fRes.ok) {
      const data = await fRes.json();
      criteriaCache = data.criteria || [];
      const tbody = document.getElementById('frameTable');
      if (!data.assessments || data.assessments.length === 0) {
        tbody.replaceChildren(emptyRow(4, 'No FRAME assessments recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...data.assessments.map((a) =>
            el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: `${a.asset?.assetCode || ''} - ${a.asset?.name || ''}` }),
              el('td', { className: 'px-4 py-3 font-bold text-sky-700', textContent: `${Number(a.overallScore).toFixed(2)} / 4.00` }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: a.status }),
              el('td', { className: 'px-4 py-3 text-xs text-slate-600', textContent: a.notes || '-' }),
            ])
          )
        );
      }
    }

    if (arRes.ok) {
      const { rules } = await arRes.json();
      const tbody = document.getElementById('authTable');
      if (!rules || rules.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No authority rules defined yet.'));
      } else {
        tbody.replaceChildren(
          ...rules.map((r) =>
            el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: r.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: `v${r.version}` }),
              el('td', { className: 'px-4 py-3' }, [
                el('span', { className: 'px-2 py-0.5 text-xs rounded bg-slate-100 font-mono', textContent: r.decisionType }),
              ]),
              el('td', { className: 'px-4 py-3 text-xs', textContent: r.scopeDescription }),
              el('td', { className: 'px-4 py-3 text-xs text-slate-500', textContent: r.conditions || '-' }),
            ])
          )
        );
      }
    }
  }

  document.getElementById('authRuleForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/frame/authority', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('arAsset').value,
        decisionType: document.getElementById('arType').value,
        scopeDescription: document.getElementById('arScope').value,
        conditions: document.getElementById('arCond').value || null,
      }),
    });
    if (res.ok) { showToast(toastEl, 'Authority rule added.'); e.target.reset(); loadFrame(); }
    else showToast(toastEl, 'Failed to add authority rule.', false);
  });

  document.getElementById('frameAssessForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const scoreVal = Number(document.getElementById('faDefaultScore').value || 3);
    const scores = criteriaCache.map((c) => ({
      criterionId: c.id,
      score: scoreVal,
      rationale: 'Evaluated via FRAME UI',
      metricClassification: c.dimension === 'METRICS' ? 'BOTH' : 'NONE',
    }));
    const res = await fetch('/api/frame/assessments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('faAsset').value,
        notes: document.getElementById('faNotes').value || null,
        scores,
      }),
    });
    if (res.ok) { showToast(toastEl, 'FRAME assessment recorded.'); e.target.reset(); loadFrame(); }
    else showToast(toastEl, 'Failed to record FRAME assessment.', false);
  });

  loadFrame();
});
