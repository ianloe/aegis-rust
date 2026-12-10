document.addEventListener('DOMContentLoaded', async () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('assetsToast');

  const toggleBtn = document.getElementById('toggleCreateAssetBtn');
  const modal = document.getElementById('createModal');
  if (toggleBtn && modal) {
    toggleBtn.addEventListener('click', () => modal.classList.toggle('hidden'));
  }

  const toggleImportBtn = document.getElementById('toggleImportAssetBtn');
  const importModal = document.getElementById('importAssetModal');
  if (toggleImportBtn && importModal) {
    toggleImportBtn.addEventListener('click', () => importModal.classList.toggle('hidden'));
  }

  const sourcingSel = document.getElementById('aSourcing');
  const vendorInput = document.getElementById('aVendor');
  sourcingSel.addEventListener('change', () => {
    if (sourcingSel.value === 'VENDOR') vendorInput.classList.remove('hidden');
    else vendorInput.classList.add('hidden');
  });

  let allAssets = [];
  let frameByAsset = new Map();
  let aaefByAsset = new Map();
  let riskCountByAsset = new Map();

  const searchEl = document.getElementById('assetSearch');
  const buFilterEl = document.getElementById('assetBuFilter');
  const countryFilterEl = document.getElementById('assetCountryFilter');
  const stageFilterEl = document.getElementById('assetStageFilter');
  const autonomyFilterEl = document.getElementById('assetAutonomyFilter');
  const agentFilterEl = document.getElementById('assetAgentFilter');
  const sourcingFilterEl = document.getElementById('assetSourcingFilter');
  const countLabelEl = document.getElementById('assetCountLabel');
  const tbody = document.getElementById('assetsTableBody');

  function renderTable() {
    const q = (searchEl.value || '').trim().toLowerCase();
    const bu = buFilterEl.value;
    const country = countryFilterEl.value;
    const stage = stageFilterEl.value;
    const autonomy = autonomyFilterEl.value;
    const agentF = agentFilterEl.value;
    const sourcing = sourcingFilterEl.value;

    const filtered = allAssets.filter((a) => {
      if (q && !a.assetCode.toLowerCase().includes(q) && !a.name.toLowerCase().includes(q) && !(a.vendorName || '').toLowerCase().includes(q)) return false;
      if (bu && a.businessUnitId !== bu) return false;
      if (country && a.country !== country) return false;
      if (stage && a.lifecycleStage !== stage) return false;
      if (autonomy && a.autonomyLevel !== autonomy) return false;
      if (agentF === 'AGENTS' && !a.isAgent) return false;
      if (agentF === 'NON_AGENTS' && a.isAgent) return false;
      if (sourcing && a.sourcingType !== sourcing) return false;
      return true;
    });

    countLabelEl.textContent = `Showing ${filtered.length} of ${allAssets.length} assets`;

    if (filtered.length === 0) {
      tbody.replaceChildren(emptyRow(9, 'No AI assets match the current filters.'));
      return;
    }

    tbody.replaceChildren(
      ...filtered.map((a) => {
        const frameScore = frameByAsset.get(a.id);
        const aaefProf = aaefByAsset.get(a.id);
        const rCount = riskCountByAsset.get(a.id) || 0;

        const nameChildren = [
          el('a', { href: `/assets/${a.id}`, className: 'font-medium text-slate-900 hover:underline', textContent: a.name }),
          el('div', { className: 'text-[11px] text-slate-500 flex flex-wrap gap-1.5 mt-0.5' }, [
            el('span', { textContent: a.assetType }),
            a.isAgent
              ? el('span', { className: 'rounded bg-sky-100 text-sky-800 px-1.5 py-0.5 text-[10px] font-semibold', textContent: 'Agent' })
              : null,
            a.vendorName ? el('span', { textContent: `· ${a.vendorName}` }) : null,
          ]),
        ];

        return el('tr', { className: 'hover:bg-slate-50' }, [
          el('td', { className: 'px-4 py-3 font-mono text-xs' }, [
            el('a', { href: `/assets/${a.id}`, className: 'text-sky-700 hover:underline mr-2', textContent: a.assetCode }),
            el('a', { href: `/assets/${a.id}?edit=1`, className: 'text-[11px] text-slate-500 hover:underline', textContent: 'Edit' }),
          ]),
          el('td', { className: 'px-4 py-3' }, nameChildren),
          el('td', { className: 'px-4 py-3 text-xs' }, [
            el('div', { textContent: a.businessUnit?.name || '-' }),
            el('div', { className: 'text-[11px] text-slate-400', textContent: a.country }),
          ]),
          el('td', { className: 'px-4 py-3 text-xs', textContent: a.lifecycleStage }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: a.autonomyLevel }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: a.owner?.name || 'Unassigned' }),
          el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: frameScore !== undefined ? `${Number(frameScore).toFixed(1)} / 4.0` : '-' }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: aaefProf || (a.isAgent ? 'Pending' : 'N/A') }),
          el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: String(rCount) }),
        ]);
      })
    );
  }

  async function loadAll() {
    const [aRes, buRes, fRes, apRes, rRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/admin/business-units'),
      fetch('/api/frame/assessments'),
      fetch('/api/aaef/appraisals'),
      fetch('/api/risks'),
    ]);

    if (aRes.ok) allAssets = (await aRes.json()).assets || [];

    if (buRes.ok) {
      const bus = (await buRes.json()).businessUnits || [];
      populateSelect(document.getElementById('aBu'), bus, (b) => `${b.code} - ${b.name}`);
      buFilterEl.replaceChildren(
        el('option', { value: '', textContent: 'All BUs' }),
        ...bus.map((b) => el('option', { value: b.id, textContent: b.name }))
      );
    }

    const countries = Array.from(new Set(allAssets.map((a) => a.country).filter(Boolean))).sort();
    countryFilterEl.replaceChildren(
      el('option', { value: '', textContent: 'All Countries' }),
      ...countries.map((c) => el('option', { value: c, textContent: c }))
    );

    frameByAsset = new Map();
    if (fRes.ok) {
      for (const f of (await fRes.json()).assessments || []) {
        if (!frameByAsset.has(f.assetId)) frameByAsset.set(f.assetId, f.overallScore);
      }
    }

    aaefByAsset = new Map();
    if (apRes.ok) {
      for (const ap of (await apRes.json()).appraisals || []) {
        if (ap.status === 'COMPLETED' && !aaefByAsset.has(ap.assetId)) {
          aaefByAsset.set(ap.assetId, ap.profileName || 'Completed');
        }
      }
    }

    riskCountByAsset = new Map();
    if (rRes.ok) {
      for (const r of (await rRes.json()).risks || []) {
        if (r.status !== 'CLOSED') riskCountByAsset.set(r.assetId, (riskCountByAsset.get(r.assetId) || 0) + 1);
      }
    }

    renderTable();
  }

  [searchEl, buFilterEl, countryFilterEl, stageFilterEl, autonomyFilterEl, agentFilterEl, sourcingFilterEl].forEach((elNode) => {
    elNode.addEventListener('input', renderTable);
    elNode.addEventListener('change', renderTable);
  });

  const form = document.getElementById('createAssetForm');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await fetch('/api/assets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: document.getElementById('aName').value,
          assetCode: document.getElementById('aCode').value || undefined,
          assetType: document.getElementById('aType').value,
          businessUnitId: document.getElementById('aBu').value || undefined,
          country: document.getElementById('aCountry').value || 'Singapore',
          lifecycleStage: document.getElementById('aStage').value,
          autonomyLevel: document.getElementById('aAutonomy').value,
          dataSensitivity: document.getElementById('aSensitivity').value,
          sourcingType: document.getElementById('aSourcing').value,
          vendorName: document.getElementById('aVendor').value || undefined,
          isAgent: document.getElementById('aIsAgent').checked,
          description: document.getElementById('aDesc').value,
        }),
      });
      if (res.ok) {
        showToast(toastEl, 'AI Asset registered.');
        modal.classList.add('hidden');
        form.reset();
        loadAll();
      } else {
        const err = await res.json().catch(() => ({}));
        showToast(toastEl, err.error || 'Failed to register asset.', false);
      }
    });
  }

  // CSV Import
  const csvFileEl = document.getElementById('assetCsvFile');
  const validateBtn = document.getElementById('validateAssetCsvBtn');
  const commitBtn = document.getElementById('commitAssetCsvBtn');
  const previewEl = document.getElementById('assetCsvPreview');

  async function runCsvImport(dryRun) {
    const file = csvFileEl.files?.[0];
    if (!file) {
      previewEl.textContent = 'Select a CSV file first.';
      return;
    }
    const text = await file.text();
    const res = await fetch('/api/assets/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csv: text, dryRun }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      previewEl.textContent = data.error || 'CSV import failed.';
      return;
    }
    if (dryRun) {
      const count = data.validCount ?? data.imported ?? 0;
      previewEl.textContent = `Validated: ${count} row(s) ready. Errors: ${(data.errors || []).length}.`;
      if (count > 0) commitBtn.classList.remove('hidden');
    } else {
      showToast(toastEl, `Imported ${data.imported ?? 0} asset(s).`);
      commitBtn.classList.add('hidden');
      importModal.classList.add('hidden');
      loadAll();
    }
  }

  validateBtn.addEventListener('click', () => runCsvImport(true));
  commitBtn.addEventListener('click', () => runCsvImport(false));

  loadAll();
});
