document.addEventListener('DOMContentLoaded', async () => {
  const { el, emptyRow } = window.AegisDom;

  const btn = document.getElementById('generateInsightBtn');
  if (btn) {
    btn.addEventListener('click', async () => {
      const box = document.getElementById('insightBox');
      box.textContent = 'Generating executive briefing...';
      const res = await fetch('/api/ai/insights', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope: 'EXECUTIVE' }),
      });
      const data = await res.json();
      box.textContent = res.ok ? data.insight : (data.error || 'AI provider not configured.');
    });
  }

  const buEl = document.getElementById('dashBuFilter');
  const countryEl = document.getElementById('dashCountryFilter');
  const stageEl = document.getElementById('dashStageFilter');
  const autonomyEl = document.getElementById('dashAutonomyFilter');
  const vendorEl = document.getElementById('dashVendorFilter');
  const resetBtn = document.getElementById('dashResetFiltersBtn');

  let allAssets = [];
  let allFrames = [];
  let allAppraisals = [];
  let allRisks = [];
  let allIncidents = [];
  let allShadows = [];
  let allActions = [];

  function renderBars(containerId, items, total, barColor) {
    const box = document.getElementById(containerId);
    const denom = Math.max(total, 1);
    box.replaceChildren(
      ...items.map((item) => {
        const pct = Math.round((item.count / denom) * 100);
        const fill = el('div', { className: `h-2 rounded-full ${barColor}` });
        fill.style.width = `${pct}%`;
        return el('div', { className: 'space-y-1' }, [
          el('div', { className: 'flex justify-between text-slate-700' }, [
            el('span', { textContent: item.label }),
            el('span', { className: 'font-semibold', textContent: `${item.count}` }),
          ]),
          el('div', { className: 'h-2 w-full rounded-full bg-slate-100 overflow-hidden' }, [fill]),
        ]);
      })
    );
  }

  function applyDashboardFilters() {
    const bu = buEl.value;
    const country = countryEl.value;
    const stage = stageEl.value;
    const autonomy = autonomyEl.value;
    const vendor = vendorEl.value;

    const filteredAssets = allAssets.filter((a) => {
      if (bu && a.businessUnitId !== bu) return false;
      if (country && a.country !== country) return false;
      if (stage && a.lifecycleStage !== stage) return false;
      if (autonomy && a.autonomyLevel !== autonomy) return false;
      if (vendor && a.vendorName !== vendor) return false;
      return true;
    });

    const assetIds = new Set(filteredAssets.map((a) => a.id));

    // KPI 1: AI Assets
    const agents = filteredAssets.filter((a) => a.isAgent);
    document.getElementById('kpiAssetsVal').textContent = String(filteredAssets.length);
    document.getElementById('kpiAssetsSub').textContent = `${agents.length} AAEF Agents`;

    // KPI 2: Avg FRAME
    const latestFrameByAsset = new Map();
    for (const f of allFrames) {
      if (assetIds.has(f.assetId) && !latestFrameByAsset.has(f.assetId)) {
        latestFrameByAsset.set(f.assetId, f);
      }
    }
    const frameScores = Array.from(latestFrameByAsset.values());
    const avgFrame = frameScores.length
      ? (frameScores.reduce((s, f) => s + Number(f.overallScore || 0), 0) / frameScores.length).toFixed(2)
      : '0.00';
    document.getElementById('kpiFrameVal').textContent = avgFrame;

    // KPI 3: AAEF Risk & Profile Distribution
    const latestAaefByAsset = new Map();
    for (const ap of allAppraisals) {
      if (ap.status === 'COMPLETED' && assetIds.has(ap.assetId) && !latestAaefByAsset.has(ap.assetId)) {
        latestAaefByAsset.set(ap.assetId, ap);
      }
    }
    const profCounts = { Operational: 0, Developing: 0, Restricted: 0, 'Under Review': 0, Unappraised: 0 };
    for (const ag of agents) {
      const ap = latestAaefByAsset.get(ag.id);
      const name = ap?.profileName || 'Unappraised';
      if (profCounts[name] !== undefined) profCounts[name] += 1;
      else profCounts.Unappraised += 1;
    }
    const aaefRiskCount = profCounts.Restricted + profCounts['Under Review'];
    document.getElementById('kpiAaefVal').textContent = String(aaefRiskCount);

    // KPI 4: Risk Posture (Appetite Breaches)
    const filteredRisks = allRisks.filter((r) => assetIds.has(r.assetId));
    const openRisks = filteredRisks.filter((r) => r.status !== 'CLOSED');
    const breaches = openRisks.filter(
      (r) => Number(r.residualLikelihood || 0) * Number(r.residualImpact || 0) > 12
    );
    document.getElementById('kpiRiskVal').textContent = String(breaches.length);

    // KPI 6: Overdue Actions
    const now = Date.now();
    const overdue = allActions.filter(
      (act) => (!act.assetId || assetIds.has(act.assetId)) && act.status !== 'DONE' && new Date(act.dueDate).getTime() < now
    );
    document.getElementById('kpiActionsVal').textContent = String(overdue.length);

    // KPI 7: Shadow AI
    const openShadow = allShadows.filter((s) => s.status === 'DETECTED' || s.status === 'UNDER_REVIEW');
    const totalShadowReqs = allShadows.reduce((sum, s) => sum + Number(s.requestCount || 0), 0);
    document.getElementById('kpiShadowVal').textContent = String(openShadow.length);
    document.getElementById('kpiShadowSub').textContent = `${totalShadowReqs} Requests`;

    // Charts
    const lc = { IDEA: 0, PILOT: 0, PRODUCTION: 0, RETIRED: 0 };
    for (const a of filteredAssets) lc[a.lifecycleStage] = (lc[a.lifecycleStage] || 0) + 1;
    renderBars(
      'lifecycleChart',
      [
        { label: 'Idea', count: lc.IDEA },
        { label: 'Pilot', count: lc.PILOT },
        { label: 'Production', count: lc.PRODUCTION },
        { label: 'Retired', count: lc.RETIRED },
      ],
      filteredAssets.length,
      'bg-sky-600'
    );

    const ac = { ASSISTIVE: 0, HUMAN_IN_THE_LOOP: 0, HUMAN_ON_THE_LOOP: 0, AUTONOMOUS: 0 };
    for (const a of filteredAssets) ac[a.autonomyLevel] = (ac[a.autonomyLevel] || 0) + 1;
    renderBars(
      'autonomyChart',
      [
        { label: 'Assistive', count: ac.ASSISTIVE },
        { label: 'Human-in-the-Loop', count: ac.HUMAN_IN_THE_LOOP },
        { label: 'Human-on-the-Loop', count: ac.HUMAN_ON_THE_LOOP },
        { label: 'Autonomous', count: ac.AUTONOMOUS },
      ],
      filteredAssets.length,
      'bg-indigo-600'
    );

    renderBars(
      'aaefProfileChart',
      [
        { label: 'Operational', count: profCounts.Operational },
        { label: 'Developing', count: profCounts.Developing },
        { label: 'Restricted', count: profCounts.Restricted },
        { label: 'Under Review', count: profCounts['Under Review'] },
        { label: 'Unappraised', count: profCounts.Unappraised },
      ],
      agents.length,
      'bg-emerald-600'
    );

    // Top Open Risks table
    const topRisks = [...openRisks]
      .sort(
        (a, b) =>
          Number(b.residualLikelihood || 0) * Number(b.residualImpact || 0) -
          Number(a.residualLikelihood || 0) * Number(a.residualImpact || 0)
      )
      .slice(0, 5);
    const risksTbody = document.getElementById('dashTopRisks');
    if (topRisks.length === 0) {
      risksTbody.replaceChildren(emptyRow(4, 'No open risks in current filter.'));
    } else {
      risksTbody.replaceChildren(
        ...topRisks.map((r) => {
          const score = Number(r.residualLikelihood || 0) * Number(r.residualImpact || 0);
          return el('tr', {}, [
            el('td', { className: 'px-4 py-2.5 font-mono', textContent: r.riskCode }),
            el('td', { className: 'px-4 py-2.5', textContent: r.asset?.assetCode || '-' }),
            el('td', { className: 'px-4 py-2.5', textContent: r.title }),
            el('td', {
              className: score > 12 ? 'px-4 py-2.5 font-bold text-red-700' : 'px-4 py-2.5 font-semibold text-slate-700',
              textContent: String(score),
            }),
          ]);
        })
      );
    }

    // Recent Incidents table
    const filteredIncidents = allIncidents.filter((i) => !i.assetId || assetIds.has(i.assetId)).slice(0, 5);
    const incTbody = document.getElementById('dashRecentIncidents');
    if (filteredIncidents.length === 0) {
      incTbody.replaceChildren(emptyRow(4, 'No incidents recorded.'));
    } else {
      incTbody.replaceChildren(
        ...filteredIncidents.map((inc) =>
          el('tr', {}, [
            el('td', { className: 'px-4 py-2.5 font-mono', textContent: inc.incidentCode }),
            el('td', { className: 'px-4 py-2.5', textContent: inc.asset?.assetCode || '-' }),
            el('td', { className: 'px-4 py-2.5', textContent: inc.title }),
            el('td', { className: 'px-4 py-2.5 font-semibold', textContent: inc.severity }),
          ])
        )
      );
    }
  }

  const [aRes, fRes, apRes, rRes, incRes, dRes, actRes] = await Promise.all([
    fetch('/api/assets'),
    fetch('/api/frame/assessments'),
    fetch('/api/aaef/appraisals'),
    fetch('/api/risks'),
    fetch('/api/incidents'),
    fetch('/api/discovery'),
    fetch('/api/actions'),
  ]);

  if (aRes.ok) allAssets = (await aRes.json()).assets || [];
  if (fRes.ok) allFrames = (await fRes.json()).assessments || [];
  if (apRes.ok) allAppraisals = (await apRes.json()).appraisals || [];
  if (rRes.ok) allRisks = (await rRes.json()).risks || [];
  if (incRes.ok) allIncidents = (await incRes.json()).incidents || [];
  if (dRes.ok) allShadows = (await dRes.json()).candidates || [];
  if (actRes.ok) allActions = (await actRes.json()).actions || [];

  // Populate dynamic filter options
  const buMap = new Map();
  const countries = new Set();
  const vendors = new Set();
  for (const a of allAssets) {
    if (a.businessUnitId && a.businessUnit?.name) buMap.set(a.businessUnitId, a.businessUnit.name);
    if (a.country) countries.add(a.country);
    if (a.vendorName) vendors.add(a.vendorName);
  }
  for (const [id, name] of Array.from(buMap.entries()).sort((x, y) => x[1].localeCompare(y[1]))) {
    buEl.appendChild(el('option', { value: id, textContent: name }));
  }
  for (const c of Array.from(countries).sort()) {
    countryEl.appendChild(el('option', { value: c, textContent: c }));
  }
  for (const v of Array.from(vendors).sort()) {
    vendorEl.appendChild(el('option', { value: v, textContent: v }));
  }

  [buEl, countryEl, stageEl, autonomyEl, vendorEl].forEach((sel) =>
    sel.addEventListener('change', applyDashboardFilters)
  );
  resetBtn.addEventListener('click', () => {
    buEl.value = '';
    countryEl.value = '';
    stageEl.value = '';
    autonomyEl.value = '';
    vendorEl.value = '';
    applyDashboardFilters();
  });

  applyDashboardFilters();
});
