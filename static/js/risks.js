document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('risksToast');

  const tabs = {
    reg: { btn: document.getElementById('tabRisksRegBtn'), panel: document.getElementById('panelRisksReg') },
    ctrl: { btn: document.getElementById('tabRisksCtrlBtn'), panel: document.getElementById('panelRisksCtrl') },
    cross: { btn: document.getElementById('tabRisksCrossBtn'), panel: document.getElementById('panelRisksCross') },
    inc: { btn: document.getElementById('tabRisksIncBtn'), panel: document.getElementById('panelRisksInc') },
  };

  function setTab(name) {
    for (const [key, cfg] of Object.entries(tabs)) {
      if (key === name) {
        cfg.btn.className = 'px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 text-white';
        cfg.panel.classList.remove('hidden');
      } else {
        cfg.btn.className = 'px-3 py-1.5 rounded-md text-xs font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-50';
        cfg.panel.classList.add('hidden');
      }
    }
  }
  for (const [key, cfg] of Object.entries(tabs)) {
    cfg.btn.addEventListener('click', () => setTab(key));
  }

  let risksCache = [];
  let selectedCell = null;

  function renderHeatmapAndTable() {
    const mode = document.getElementById('heatmapMode').value;
    const grid = document.getElementById('riskHeatmapGrid');
    const clearBtn = document.getElementById('clearCellFilterBtn');
    if (selectedCell) clearBtn.classList.remove('hidden');
    else clearBtn.classList.add('hidden');

    const cells = [];
    for (let l = 5; l >= 1; l -= 1) {
      for (let i = 1; i <= 5; i += 1) {
        const count = risksCache.filter((r) => {
          const rl = mode === 'INHERENT' ? r.inherentLikelihood : r.residualLikelihood;
          const ri = mode === 'INHERENT' ? r.inherentImpact : r.residualImpact;
          return Number(rl) === l && Number(ri) === i;
        }).length;
        const score = l * i;
        const active = selectedCell && selectedCell.l === l && selectedCell.i === i;
        let bg = 'bg-emerald-50 border-emerald-200 text-emerald-900';
        if (score > 12) bg = 'bg-red-100 border-red-300 text-red-900';
        else if (score >= 8) bg = 'bg-amber-100 border-amber-300 text-amber-900';
        else if (score >= 4) bg = 'bg-sky-50 border-sky-200 text-sky-900';
        if (active) bg += ' ring-2 ring-slate-900';

        const cellBtn = el('button', { type: 'button', className: `p-2 rounded border ${bg} font-semibold` }, [
          el('div', { className: 'text-[10px] opacity-70', textContent: `${l}x${i}=${score}` }),
          el('div', { className: 'text-sm font-bold', textContent: String(count) }),
        ]);
        cellBtn.addEventListener('click', () => {
          selectedCell = active ? null : { l, i };
          renderHeatmapAndTable();
        });
        cells.push(cellBtn);
      }
    }
    grid.replaceChildren(...cells);

    const filteredRisks = selectedCell
      ? risksCache.filter((r) => {
          const rl = mode === 'INHERENT' ? r.inherentLikelihood : r.residualLikelihood;
          const ri = mode === 'INHERENT' ? r.inherentImpact : r.residualImpact;
          return Number(rl) === selectedCell.l && Number(ri) === selectedCell.i;
        })
      : risksCache;

    const breaches = risksCache.filter((r) => r.evaluation?.appetiteBreached);
    const banner = document.getElementById('riskBreachBanner');
    if (breaches.length > 0) {
      banner.classList.remove('hidden');
      banner.textContent = `Risk Appetite Breach Alert: ${breaches.length} risk(s) exceed configured residual risk appetite.`;
    } else {
      banner.classList.add('hidden');
    }

    const tbody = document.getElementById('risksTable');
    if (filteredRisks.length === 0) {
      tbody.replaceChildren(emptyRow(8, 'No risks match the current filter.'));
    } else {
      tbody.replaceChildren(
        ...filteredRisks.map((r) =>
          el('tr', {}, [
            el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: r.riskCode }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: r.asset?.assetCode || '' }),
            el('td', { className: 'px-4 py-3 font-medium', textContent: r.title }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: r.category }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: String(Number(r.inherentLikelihood || 0) * Number(r.inherentImpact || 0)) }),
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

  document.getElementById('heatmapMode').addEventListener('change', renderHeatmapAndTable);
  document.getElementById('clearCellFilterBtn').addEventListener('click', () => {
    selectedCell = null;
    renderHeatmapAndTable();
  });

  async function loadRisks() {
    const [aRes, rRes, iRes, cRes, compRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/risks'),
      fetch('/api/incidents'),
      fetch('/api/controls'),
      fetch('/api/compliance'),
    ]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('rAsset'), assets || [], (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('iAsset'), assets || [], (a) => `${a.assetCode} - ${a.name}`);
    }

    if (rRes.ok) {
      risksCache = (await rRes.json()).risks || [];
      renderHeatmapAndTable();
    }

    if (iRes.ok) {
      const { incidents } = await iRes.json();
      const tbody = document.getElementById('incidentsTable');
      tbody.replaceChildren(
        ...(!incidents || incidents.length === 0
          ? [emptyRow(5, 'No incidents recorded.')]
          : incidents.map((inc) =>
              el('tr', {}, [
                el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: inc.incidentCode }),
                el('td', { className: 'px-4 py-3 text-xs', textContent: inc.asset?.assetCode || '' }),
                el('td', { className: 'px-4 py-3 font-medium', textContent: `${inc.title}${inc.isNearMiss ? ' (Near Miss)' : ''}` }),
                el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: inc.severity }),
                el('td', { className: 'px-4 py-3 text-xs', textContent: inc.status }),
              ])
            ))
      );
    }

    if (cRes.ok) {
      const { controls } = await cRes.json();
      const ctrls = controls || [];
      populateSelect(document.getElementById('mapCtrl'), ctrls, (c) => `${c.controlCode} - ${c.title}`);

      const listEl = document.getElementById('controlsList');
      if (ctrls.length === 0) {
        listEl.replaceChildren(el('p', { className: 'text-xs text-slate-400', textContent: 'No controls defined yet.' }));
      } else {
        listEl.replaceChildren(
          ...ctrls.map((c) => {
            async function setEff(eff) {
              await fetch('/api/controls', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: c.id, effectiveness: eff }),
              });
              showToast(toastEl, `Control ${c.controlCode} marked ${eff}.`);
              loadRisks();
            }
            const effBtn = el('button', { type: 'button', className: 'px-2 py-1 text-[11px] bg-emerald-600 text-white rounded', textContent: 'Mark Effective' });
            effBtn.addEventListener('click', () => setEff('EFFECTIVE'));
            const partBtn = el('button', { type: 'button', className: 'px-2 py-1 text-[11px] bg-amber-600 text-white rounded', textContent: 'Partial' });
            partBtn.addEventListener('click', () => setEff('PARTIALLY_EFFECTIVE'));
            const ineffBtn = el('button', { type: 'button', className: 'px-2 py-1 text-[11px] bg-red-600 text-white rounded', textContent: 'Ineffective' });
            ineffBtn.addEventListener('click', () => setEff('INEFFECTIVE'));

            return el('div', { className: 'bg-white rounded-lg border border-slate-200 p-4 shadow-sm space-y-2 text-xs' }, [
              el('div', { className: 'flex items-center justify-between' }, [
                el('span', { className: 'font-semibold text-slate-900', textContent: `${c.controlCode} — ${c.title}` }),
                el('span', { className: 'rounded bg-slate-100 px-2 py-0.5 font-semibold', textContent: c.effectiveness }),
              ]),
              el('p', { className: 'text-slate-600', textContent: c.description || '-' }),
              el('div', { className: 'flex gap-1.5 pt-1' }, [effBtn, partBtn, ineffBtn]),
            ]);
          })
        );
      }
    }

    if (compRes.ok) {
      const comp = await compRes.json();
      const reqs = comp.requirements || [];
      const maps = comp.mappings || [];
      populateSelect(document.getElementById('mapReq'), reqs, (r) => `${r.code} - ${r.title}`);

      const mapBody = document.getElementById('mappingsTable');
      if (maps.length === 0) {
        mapBody.replaceChildren(emptyRow(5, 'No crosswalk mappings yet.'));
      } else {
        mapBody.replaceChildren(
          ...maps.map((m) => {
            const delBtn = el('button', { type: 'button', className: 'text-red-600 hover:underline', textContent: 'Remove' });
            delBtn.addEventListener('click', async () => {
              await fetch(`/api/compliance/mappings?id=${encodeURIComponent(m.id)}`, { method: 'DELETE' });
              loadRisks();
            });
            return el('tr', {}, [
              el('td', { className: 'px-4 py-2.5 font-medium', textContent: `${m.controlCode} - ${m.controlTitle}` }),
              el('td', { className: 'px-4 py-2.5 font-mono', textContent: m.requirementId }),
              el('td', { className: 'px-4 py-2.5', textContent: m.coverage }),
              el('td', { className: 'px-4 py-2.5', textContent: m.effectiveness || '-' }),
              el('td', { className: 'px-4 py-2.5' }, [delBtn]),
            ]);
          })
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
        financialExposure: document.getElementById('rExposure').value ? Number(document.getElementById('rExposure').value) : null,
        treatment: document.getElementById('rTreatment').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Risk logged.');
      document.getElementById('rTitle').value = '';
      loadRisks();
    } else {
      showToast(toastEl, 'Failed to add risk.', false);
    }
  });

  document.getElementById('ctrlForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/controls', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        controlCode: document.getElementById('ctrlCode').value,
        title: document.getElementById('ctrlTitle').value,
        controlType: document.getElementById('ctrlType').value,
        description: document.getElementById('ctrlDesc').value || 'Governance control',
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Control added.');
      e.target.reset();
      loadRisks();
    } else {
      showToast(toastEl, 'Failed to add control.', false);
    }
  });

  document.getElementById('mapForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/compliance/mappings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        controlId: document.getElementById('mapCtrl').value,
        requirementId: document.getElementById('mapReq').value,
        coverage: document.getElementById('mapCov').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Crosswalk mapping added.');
      loadRisks();
    } else {
      showToast(toastEl, 'Failed to add mapping.', false);
    }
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
        rootCause: document.getElementById('iRoot').value || null,
        isNearMiss: document.getElementById('iNearMiss').checked,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Incident logged.');
      document.getElementById('iTitle').value = '';
      document.getElementById('iRoot').value = '';
      loadRisks();
    } else {
      showToast(toastEl, 'Failed to log incident.', false);
    }
  });

  loadRisks();
});
