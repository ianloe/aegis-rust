document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect } = window.AegisDom;

  async function loadRoi() {
    const [aRes, rRes] = await Promise.all([fetch('/api/assets'), fetch('/api/roi')]);
    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('cAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('bAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }
    if (rRes.ok) {
      const data = await rRes.json();
      const s = data.summary;
      const kpiBox = document.getElementById('roiKpis');
      kpiBox.replaceChildren(
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200' }, [
          el('div', { className: 'text-xs text-slate-500', textContent: 'Total Cost' }),
          el('div', { className: 'text-xl font-bold', textContent: `${s.currency} ${s.totalCost.toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200' }, [
          el('div', { className: 'text-xs text-slate-500', textContent: 'Measured Benefit' }),
          el('div', { className: 'text-xl font-bold text-emerald-700', textContent: `${s.currency} ${s.measuredBenefit.toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200' }, [
          el('div', { className: 'text-xs text-slate-500', textContent: 'Headline ROI' }),
          el('div', { className: 'text-xl font-bold text-sky-700', textContent: `${s.roiPercent}%` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200' }, [
          el('div', { className: 'text-xs text-slate-500', textContent: 'Risk-Adjusted ROI' }),
          el('div', { className: 'text-xl font-bold text-amber-700', textContent: `${s.riskAdjustedRoiPercent}%` }),
        ])
      );

      const costsBody = document.getElementById('costsTable');
      costsBody.replaceChildren(
        ...(!data.costs || data.costs.length === 0
          ? [emptyRow(3, 'No cost items.')]
          : data.costs.map((c) =>
              el('tr', {}, [
                el('td', { className: 'px-4 py-2.5 text-xs font-mono', textContent: c.quarter }),
                el('td', { className: 'px-4 py-2.5', textContent: c.description }),
                el('td', { className: 'px-4 py-2.5 font-medium', textContent: `${c.currency} ${c.amount}` }),
              ])
            ))
      );

      const benefitsBody = document.getElementById('benefitsTable');
      benefitsBody.replaceChildren(
        ...(!data.benefits || data.benefits.length === 0
          ? [emptyRow(3, 'No benefit items.')]
          : data.benefits.map((b) =>
              el('tr', {}, [
                el('td', { className: 'px-4 py-2.5 text-xs font-mono', textContent: b.quarter }),
                el('td', { className: 'px-4 py-2.5', textContent: `${b.description} (${b.confidence})` }),
                el('td', {
                  className: 'px-4 py-2.5 font-medium text-emerald-700',
                  textContent: `${b.currency} ${b.actualAmount || b.plannedAmount}`,
                }),
              ])
            ))
      );
    }
  }

  document.getElementById('costForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/roi', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        itemType: 'COST',
        assetId: document.getElementById('cAsset').value,
        category: document.getElementById('cCat').value,
        amount: Number(document.getElementById('cAmt').value),
        currency: document.getElementById('cCur').value,
        quarter: document.getElementById('cQ').value,
        description: document.getElementById('cDesc').value,
      }),
    });
    if (res.ok) { e.target.reset(); loadRoi(); }
  });

  document.getElementById('benefitForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const amt = Number(document.getElementById('bAmt').value);
    const res = await fetch('/api/roi', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        itemType: 'BENEFIT',
        assetId: document.getElementById('bAsset').value,
        category: 'COST_AVOIDED',
        confidence: document.getElementById('bConf').value,
        plannedAmount: amt,
        actualAmount: amt,
        currency: document.getElementById('bCur').value,
        quarter: document.getElementById('bQ').value,
        description: document.getElementById('bDesc').value,
      }),
    });
    if (res.ok) { e.target.reset(); loadRoi(); }
  });

  loadRoi();
});
