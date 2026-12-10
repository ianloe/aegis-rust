document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('frameToast');

  const DIMENSIONS = ['FOCUS', 'ROLES', 'AUTHORITY', 'METRICS', 'EVALUATION'];
  let assetsCache = [];
  let criteriaCache = [];
  let assessmentsCache = [];
  let rulesCache = [];
  let activeTab = 'heatmap';

  const tabs = {
    heatmap: { btn: document.getElementById('tabHeatmapBtn'), panel: document.getElementById('panelHeatmap') },
    assess: { btn: document.getElementById('tabAssessBtn'), panel: document.getElementById('panelAssess') },
    authority: { btn: document.getElementById('tabAuthorityBtn'), panel: document.getElementById('panelAuthority') },
    roles: { btn: document.getElementById('tabRolesBtn'), panel: document.getElementById('panelRoles') },
  };

  function setTab(name) {
    activeTab = name;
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

  function scoreBadgeClass(val) {
    if (val === null || val === undefined) return 'bg-slate-100 text-slate-500';
    if (val >= 3) return 'bg-emerald-100 text-emerald-800';
    if (val >= 2) return 'bg-sky-100 text-sky-800';
    if (val >= 1) return 'bg-amber-100 text-amber-800';
    return 'bg-red-100 text-red-800';
  }

  function computeDimAverages(assessment) {
    const sums = {};
    const counts = {};
    for (const d of DIMENSIONS) {
      sums[d] = 0;
      counts[d] = 0;
    }
    for (const s of assessment?.scores || []) {
      const d = s.criterion?.dimension;
      if (d && sums[d] !== undefined) {
        sums[d] += Number(s.score || 0);
        counts[d] += 1;
      }
    }
    const out = {};
    for (const d of DIMENSIONS) {
      out[d] = counts[d] > 0 ? sums[d] / counts[d] : null;
    }
    return out;
  }

  function renderHeatmap() {
    const tbody = document.getElementById('heatmapTable');
    if (assetsCache.length === 0) {
      tbody.replaceChildren(emptyRow(7, 'No AI assets registered yet.'));
      return;
    }

    tbody.replaceChildren(
      ...assetsCache.map((asset) => {
        const latest = assessmentsCache.find((a) => a.assetId === asset.id);
        const dims = latest ? computeDimAverages(latest) : {};
        const assetBtn = el('button', {
          type: 'button',
          className: 'text-left font-medium text-sky-700 hover:underline',
          textContent: `${asset.assetCode} - ${asset.name}`,
        });
        assetBtn.addEventListener('click', () => {
          document.getElementById('faAsset').value = asset.id;
          document.getElementById('arAsset').value = asset.id;
          updateActivityWarning();
          setTab('assess');
        });

        const dimCells = DIMENSIONS.map((d) => {
          const v = dims[d];
          return el('td', { className: 'px-4 py-3' }, [
            el('span', {
              className: `inline-block rounded px-2 py-0.5 text-xs font-semibold ${scoreBadgeClass(v)}`,
              textContent: v !== null && v !== undefined ? v.toFixed(1) : '-',
            }),
          ]);
        });

        const overall = latest ? Number(latest.overallScore) : null;
        return el('tr', {}, [
          el('td', { className: 'px-4 py-3' }, [assetBtn]),
          ...dimCells,
          el('td', { className: 'px-4 py-3' }, [
            el('span', {
              className: `inline-block rounded px-2 py-0.5 text-xs font-bold ${scoreBadgeClass(overall)}`,
              textContent: overall !== null ? `${overall.toFixed(2)} / 4.00` : 'Unassessed',
            }),
          ]),
        ]);
      })
    );
  }

  function updateActivityWarning() {
    const selectedId = document.getElementById('faAsset').value;
    const latest = assessmentsCache.find((a) => a.assetId === selectedId);
    const warnEl = document.getElementById('activityWarningBox');
    if (!latest || !latest.scores) {
      warnEl.classList.add('hidden');
      return;
    }
    const metricScores = latest.scores.filter((s) => s.criterion?.dimension === 'METRICS');
    const hasActivity = metricScores.some((s) => s.metricClassification === 'ACTIVITY');
    const hasOutcome = metricScores.some(
      (s) => s.metricClassification === 'OUTCOME' || s.metricClassification === 'BOTH'
    );
    if (hasActivity && !hasOutcome) warnEl.classList.remove('hidden');
    else warnEl.classList.add('hidden');
  }

  function renderCriteriaForm() {
    const container = document.getElementById('criteriaGroups');
    if (criteriaCache.length === 0) {
      container.replaceChildren(
        el('div', { className: 'text-xs text-slate-500', textContent: 'No FRAME criteria configured.' })
      );
      return;
    }

    container.replaceChildren(
      ...DIMENSIONS.map((dim) => {
        const items = criteriaCache.filter((c) => c.dimension === dim);
        if (items.length === 0) return null;
        return el('div', { className: 'rounded-md border border-slate-200 p-4 space-y-3 bg-slate-50/50' }, [
          el('div', { className: 'text-xs font-bold uppercase tracking-wide text-slate-700', textContent: dim }),
          ...items.map((c) => {
            const scoreSel = el(
              'select',
              {
                'data-criterion-id': c.id,
                className: 'frame-score-select px-2.5 py-1.5 border border-slate-300 rounded text-xs bg-white',
              },
              [0, 1, 2, 3, 4].map((n) => el('option', { value: String(n), textContent: `Score ${n}` }))
            );
            scoreSel.value = '3';

            const controls = [scoreSel];
            if (dim === 'METRICS') {
              const metricSel = el(
                'select',
                {
                  'data-metric-criterion-id': c.id,
                  className: 'frame-metric-select px-2.5 py-1.5 border border-slate-300 rounded text-xs bg-white',
                },
                [
                  el('option', { value: 'BOTH', textContent: 'Activity + Outcome (BOTH)' }),
                  el('option', { value: 'OUTCOME', textContent: 'OUTCOME' }),
                  el('option', { value: 'ACTIVITY', textContent: 'ACTIVITY ONLY' }),
                  el('option', { value: 'NONE', textContent: 'NONE' }),
                ]
              );
              metricSel.value = 'BOTH';
              controls.push(metricSel);
            }

            const rationaleInput = el('input', {
              type: 'text',
              'data-rationale-criterion-id': c.id,
              placeholder: 'Rationale / evidence reference',
              className: 'frame-rationale-input flex-1 min-w-48 px-2.5 py-1.5 border border-slate-300 rounded text-xs bg-white',
            });
            controls.push(rationaleInput);

            return el('div', { className: 'bg-white rounded border border-slate-200 p-3 space-y-2' }, [
              el('div', {}, [
                el('div', { className: 'text-xs font-semibold text-slate-800', textContent: `${c.code} — ${c.title}` }),
                el('div', { className: 'text-[11px] text-slate-500', textContent: c.description }),
              ]),
              el('div', { className: 'flex flex-wrap items-center gap-2' }, controls),
            ]);
          }),
        ]);
      }).filter(Boolean)
    );
  }

  function renderRoles() {
    const tbody = document.getElementById('rolesTable');
    if (assetsCache.length === 0) {
      tbody.replaceChildren(emptyRow(6, 'No AI assets registered yet.'));
      return;
    }
    tbody.replaceChildren(
      ...assetsCache.map((a) => {
        const ownerName = a.owner?.name || 'Unassigned';
        const overseerName = a.overseer?.name || 'Unassigned';
        const esc = a.escalationPath || 'Missing';
        const healthy = Boolean(a.owner?.name && a.overseer?.name && a.escalationPath);
        return el('tr', {}, [
          el('td', { className: 'px-4 py-3 font-medium', textContent: `${a.assetCode} - ${a.name}` }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: a.businessUnit?.name || '-' }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: ownerName }),
          el('td', { className: 'px-4 py-3 text-xs', textContent: overseerName }),
          el('td', { className: 'px-4 py-3 text-xs text-slate-600', textContent: esc }),
          el('td', { className: 'px-4 py-3 text-xs' }, [
            el('span', {
              className: healthy
                ? 'rounded bg-emerald-100 text-emerald-800 px-2 py-0.5 font-medium'
                : 'rounded bg-amber-100 text-amber-800 px-2 py-0.5 font-medium',
              textContent: healthy ? 'Complete' : 'Incomplete',
            }),
          ]),
        ]);
      })
    );
  }

  function populateAssetSelect(selectEl, assets) {
    if (!assets || assets.length === 0) {
      selectEl.replaceChildren(
        el('option', { value: '', textContent: 'No AI assets registered — add one in AI Assets' })
      );
      return;
    }
    populateSelect(selectEl, assets, (a) => `${a.assetCode} - ${a.name}`);
  }

  async function loadFrame() {
    const [aRes, fRes, arRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/frame/assessments'),
      fetch('/api/frame/authority'),
    ]);

    if (aRes.ok) {
      const data = await aRes.json();
      assetsCache = data.assets || [];
      populateAssetSelect(document.getElementById('arAsset'), assetsCache);
      populateAssetSelect(document.getElementById('faAsset'), assetsCache);
    } else {
      const err = await aRes.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to load AI assets.', false);
      populateAssetSelect(document.getElementById('arAsset'), []);
      populateAssetSelect(document.getElementById('faAsset'), []);
    }

    if (fRes.ok) {
      const data = await fRes.json();
      criteriaCache = data.criteria || [];
      assessmentsCache = data.assessments || [];
      renderCriteriaForm();
      const tbody = document.getElementById('frameTable');
      if (assessmentsCache.length === 0) {
        tbody.replaceChildren(emptyRow(4, 'No FRAME assessments recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...assessmentsCache.map((a) =>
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
      rulesCache = rules || [];
      const tbody = document.getElementById('authTable');
      if (rulesCache.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No authority rules defined yet.'));
      } else {
        tbody.replaceChildren(
          ...rulesCache.map((r) =>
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

    renderHeatmap();
    renderRoles();
    updateActivityWarning();
  }

  document.getElementById('faAsset').addEventListener('change', updateActivityWarning);

  document.getElementById('authRuleForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const assetId = document.getElementById('arAsset').value;
    if (!assetId) {
      showToast(toastEl, 'Please select an AI asset first.', false);
      return;
    }
    const res = await fetch('/api/frame/authority', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId,
        decisionType: document.getElementById('arType').value,
        scopeDescription: document.getElementById('arScope').value,
        conditions: document.getElementById('arCond').value || null,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Authority rule added.');
      document.getElementById('arScope').value = '';
      document.getElementById('arCond').value = '';
      loadFrame();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to add authority rule.', false);
    }
  });

  document.getElementById('frameAssessForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const assetId = document.getElementById('faAsset').value;
    if (!assetId) {
      showToast(toastEl, 'Please select an AI asset first.', false);
      return;
    }
    const scores = criteriaCache.map((c) => {
      const scoreEl = document.querySelector(`.frame-score-select[data-criterion-id="${c.id}"]`);
      const metricEl = document.querySelector(`.frame-metric-select[data-metric-criterion-id="${c.id}"]`);
      const ratEl = document.querySelector(`.frame-rationale-input[data-rationale-criterion-id="${c.id}"]`);
      return {
        criterionId: c.id,
        score: Number(scoreEl ? scoreEl.value : 3),
        rationale: (ratEl && ratEl.value.trim()) || 'Evaluated via FRAME UI',
        metricClassification: metricEl ? metricEl.value : (c.dimension === 'METRICS' ? 'BOTH' : 'NONE'),
      };
    });
    const res = await fetch('/api/frame/assessments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId,
        notes: document.getElementById('faNotes').value || null,
        scores,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'FRAME assessment recorded.');
      document.getElementById('faNotes').value = '';
      loadFrame();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to record FRAME assessment.', false);
    }
  });

  setTab(activeTab);
  loadFrame();
});
