document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('roiToast');

  let currency = 'SGD';
  let assetFilter = '';
  let allAssets = [];

  const toggleBtn = document.getElementById('toggleRoiFormsBtn');
  const formsBox = document.getElementById('roiFormsBox');
  toggleBtn.addEventListener('click', () => formsBox.classList.toggle('hidden'));

  const sgdBtn = document.getElementById('roiSgdBtn');
  const usdBtn = document.getElementById('roiUsdBtn');
  const assetFilterEl = document.getElementById('roiAssetFilter');

  function setCurrency(cur) {
    currency = cur;
    if (cur === 'SGD') {
      sgdBtn.className = 'px-3 py-1.5 bg-slate-900 text-white font-medium';
      usdBtn.className = 'px-3 py-1.5 bg-white text-slate-700 hover:bg-slate-50 font-medium';
    } else {
      usdBtn.className = 'px-3 py-1.5 bg-slate-900 text-white font-medium';
      sgdBtn.className = 'px-3 py-1.5 bg-white text-slate-700 hover:bg-slate-50 font-medium';
    }
    loadRoi();
  }
  sgdBtn.addEventListener('click', () => setCurrency('SGD'));
  usdBtn.addEventListener('click', () => setCurrency('USD'));
  assetFilterEl.addEventListener('change', (e) => {
    assetFilter = e.target.value;
    loadRoi();
  });

  async function loadRoi() {
    const qs = new URLSearchParams({ currency });
    if (assetFilter) qs.set('assetId', assetFilter);
    const [aRes, rRes] = await Promise.all([fetch('/api/assets'), fetch(`/api/roi?${qs.toString()}`)]);

    if (aRes.ok) {
      allAssets = (await aRes.json()).assets || [];
      populateSelect(document.getElementById('cAsset'), allAssets, (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('bAsset'), allAssets, (a) => `${a.assetCode} - ${a.name}`);
      const prev = assetFilterEl.value;
      assetFilterEl.replaceChildren(
        el('option', { value: '', textContent: 'All AI Assets (Portfolio)' }),
        ...allAssets.map((a) => el('option', { value: a.id, textContent: `${a.assetCode} - ${a.name}` }))
      );
      assetFilterEl.value = prev;
    }

    if (rRes.ok) {
      const data = await rRes.json();
      const s = data.summary || {};
      const estAssumed = Number(s.estimatedBenefit || 0) + Number(s.assumedBenefit || 0);
      const netBenefit = Number(s.totalBenefit || 0) - Number(s.totalCost || 0);

      const kpiBox = document.getElementById('roiKpis');
      kpiBox.replaceChildren(
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Total Cost (TCO)' }),
          el('div', { className: 'text-xl font-bold text-slate-900 mt-1', textContent: `${s.currency} ${Number(s.totalCost || 0).toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Measured Benefit' }),
          el('div', { className: 'text-xl font-bold text-emerald-700 mt-1', textContent: `${s.currency} ${Number(s.measuredBenefit || 0).toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Est / Assumed' }),
          el('div', { className: 'text-xl font-bold text-slate-700 mt-1', textContent: `${s.currency} ${estAssumed.toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Net Benefit & ROI' }),
          el('div', { className: 'text-xl font-bold text-sky-700 mt-1', textContent: `${s.roiPercent ?? 0}%` }),
          el('div', { className: 'text-[11px] text-slate-500', textContent: `Net: ${s.currency} ${netBenefit.toLocaleString()}` }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Payback / NPV' }),
          el('div', { className: 'text-xl font-bold text-indigo-700 mt-1', textContent: `${s.npv !== undefined ? `${s.currency} ${Number(s.npv).toLocaleString()}` : '-'}` }),
          el('div', { className: 'text-[11px] text-slate-500', textContent: s.paybackMonths ? `${s.paybackMonths} mo payback` : 'Payback N/A' }),
        ]),
        el('div', { className: 'bg-white p-4 rounded-lg border border-slate-200 shadow-sm' }, [
          el('div', { className: 'text-[11px] font-semibold uppercase text-slate-500', textContent: 'Risk-Adjusted ROI' }),
          el('div', { className: 'text-xl font-bold text-amber-700 mt-1', textContent: `${s.riskAdjustedRoiPercent ?? 0}%` }),
          el('div', { className: 'text-[11px] text-slate-500', textContent: `VaR: ${s.currency} ${Number(s.valueAtRisk || 0).toLocaleString()}` }),
        ])
      );

      // Per-Asset Breakdown
      const assetBody = document.getElementById('roiAssetTable');
      const costsList = data.costs || [];
      const benefitsList = data.benefits || [];
      const targetAssets = assetFilter ? allAssets.filter((a) => a.id === assetFilter) : allAssets;
      if (targetAssets.length === 0) {
        assetBody.replaceChildren(emptyRow(5, 'No assets in scope.'));
      } else {
        assetBody.replaceChildren(
          ...targetAssets.map((a) => {
            const cSum = costsList.filter((c) => c.assetId === a.id).reduce((acc, c) => acc + Number(c.amount || 0), 0);
            const bMeas = benefitsList.filter((b) => b.assetId === a.id && b.confidence === 'MEASURED').reduce((acc, b) => acc + Number(b.actualAmount || b.plannedAmount || 0), 0);
            const bEst = benefitsList.filter((b) => b.assetId === a.id && b.confidence !== 'MEASURED').reduce((acc, b) => acc + Number(b.actualAmount || b.plannedAmount || 0), 0);
            const roiPct = cSum > 0 ? Math.round((((bMeas + bEst) - cSum) / cSum) * 100) : 0;
            return el('tr', {}, [
              el('td', { className: 'px-4 py-2.5 font-medium', textContent: `${a.assetCode} - ${a.name}` }),
              el('td', { className: 'px-4 py-2.5', textContent: `${currency} ${cSum.toLocaleString()}` }),
              el('td', { className: 'px-4 py-2.5 text-emerald-700 font-medium', textContent: `${currency} ${bMeas.toLocaleString()}` }),
              el('td', { className: 'px-4 py-2.5 text-slate-600', textContent: `${currency} ${bEst.toLocaleString()}` }),
              el('td', { className: 'px-4 py-2.5 font-semibold text-sky-700', textContent: `${roiPct}%` }),
            ]);
          })
        );
      }

      const costsBody = document.getElementById('costsTable');
      costsBody.replaceChildren(
        ...(costsList.length === 0
          ? [emptyRow(3, 'No cost items.')]
          : costsList.map((c) =>
              el('tr', {}, [
                el('td', { className: 'px-4 py-2.5 font-mono', textContent: c.quarter }),
                el('td', { className: 'px-4 py-2.5', textContent: c.description }),
                el('td', { className: 'px-4 py-2.5 font-medium', textContent: `${c.currency} ${c.amount}` }),
              ])
            ))
      );

      const benefitsBody = document.getElementById('benefitsTable');
      benefitsBody.replaceChildren(
        ...(benefitsList.length === 0
          ? [emptyRow(4, 'No benefit items.')]
          : benefitsList.map((b) =>
              el('tr', {}, [
                el('td', { className: 'px-4 py-2.5 font-mono', textContent: b.quarter }),
                el('td', { className: 'px-4 py-2.5', textContent: b.description }),
                el('td', { className: 'px-4 py-2.5' }, [
                  el('span', { className: 'rounded bg-slate-100 px-2 py-0.5 font-semibold', textContent: b.confidence }),
                ]),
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
        kind: 'COST',
        assetId: document.getElementById('cAsset').value,
        category: document.getElementById('cCat').value,
        amount: Number(document.getElementById('cAmt').value),
        currency: document.getElementById('cCur').value,
        quarter: document.getElementById('cQtr').value,
        description: document.getElementById('cDesc').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Cost item logged.');
      document.getElementById('cDesc').value = '';
      loadRoi();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to add cost.', false);
    }
  });

  document.getElementById('benefitForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const actual = Number(document.getElementById('bAmt').value);
    const planned = Number(document.getElementById('bPlanned').value || actual);
    const res = await fetch('/api/roi', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'BENEFIT',
        assetId: document.getElementById('bAsset').value,
        confidence: document.getElementById('bConf').value,
        plannedAmount: planned,
        actualAmount: actual,
        currency,
        quarter: document.getElementById('bQtr').value,
        description: document.getElementById('bDesc').value,
        methodologyNote: document.getElementById('bNote').value || null,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Benefit item logged.');
      document.getElementById('bDesc').value = '';
      document.getElementById('bNote').value = '';
      loadRoi();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to add benefit.', false);
    }
  });

  loadRoi();
});
