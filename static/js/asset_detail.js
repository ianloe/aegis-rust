document.addEventListener('DOMContentLoaded', async () => {
  const { el, showToast } = window.AegisDom;
  const toastEl = document.getElementById('assetDetailToast');
  const root = document.getElementById('assetDetailRoot');
  const container = document.getElementById('assetGateControls');
  if (!root || !container) return;
  const assetId = root.dataset.assetId;

  container.querySelectorAll('[data-gate-status]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const status = btn.dataset.gateStatus;
      const res = await fetch(`/api/assets/${encodeURIComponent(assetId)}/gate`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          runtimeGateStatus: status,
          runtimeGateReason: 'Updated via Asset Detail UI',
        }),
      });
      if (res.ok) window.location.reload();
      else {
        const err = await res.json().catch(() => ({}));
        showToast(toastEl, err.error || 'Failed to update runtime gate.', false);
      }
    });
  });

  const editPanel = document.getElementById('editAssetPanel');
  const toggleEditBtn = document.getElementById('toggleEditAssetBtn');
  const cancelEditBtn = document.getElementById('cancelEditAssetBtn');
  if (toggleEditBtn && editPanel) {
    toggleEditBtn.addEventListener('click', () => editPanel.classList.toggle('hidden'));
  }
  if (cancelEditBtn && editPanel) {
    cancelEditBtn.addEventListener('click', () => editPanel.classList.add('hidden'));
  }
  if (new URLSearchParams(window.location.search).get('edit') === '1' && editPanel) {
    editPanel.classList.remove('hidden');
  }

  async function loadDetail() {
    const [aRes, fRes, arRes, apRes, rRes, incRes, actRes, gRes, buRes, uRes] = await Promise.all([
      fetch(`/api/assets/${encodeURIComponent(assetId)}`),
      fetch(`/api/frame/assessments?assetId=${encodeURIComponent(assetId)}`),
      fetch(`/api/frame/authority?assetId=${encodeURIComponent(assetId)}`),
      fetch('/api/aaef/appraisals'),
      fetch('/api/risks'),
      fetch('/api/incidents'),
      fetch('/api/actions'),
      fetch('/api/gates'),
      fetch('/api/admin/business-units'),
      fetch('/api/admin/users'),
    ]);

    let asset = {};
    if (aRes.ok) asset = (await aRes.json()).asset || {};

    if (buRes.ok) {
      const bus = (await buRes.json()).businessUnits || [];
      document.getElementById('edBu').replaceChildren(
        ...bus.map((b) => el('option', { value: b.id, textContent: `${b.code} - ${b.name}` }))
      );
    }
    if (uRes.ok) {
      const users = (await uRes.json()).users || [];
      const userOpts = [
        el('option', { value: '', textContent: 'Unassigned' }),
        ...users.map((u) => el('option', { value: u.id, textContent: `${u.name} (${u.email})` })),
      ];
      document.getElementById('edOwner').replaceChildren(...userOpts.map((o) => o.cloneNode(true)));
      document.getElementById('edOverseer').replaceChildren(...userOpts);
    }

    // Pre-fill Edit Form
    if (asset.id) {
      document.getElementById('edName').value = asset.name || '';
      document.getElementById('edType').value = asset.assetType || 'COPILOT';
      if (asset.businessUnitId) document.getElementById('edBu').value = asset.businessUnitId;
      document.getElementById('edCountry').value = asset.country || '';
      document.getElementById('edSensitivity').value = asset.dataSensitivity || 'INTERNAL';
      document.getElementById('edSourcing').value = asset.sourcingType || 'IN_HOUSE';
      document.getElementById('edVendor').value = asset.vendorName || '';
      document.getElementById('edOwner').value = asset.ownerId || '';
      document.getElementById('edOverseer').value = asset.overseerId || '';
      document.getElementById('edEscalation').value = asset.escalationPath || '';
      document.getElementById('edBudget').value = asset.quarterlyBudgetAmount ?? '';
      document.getElementById('edDesc').value = asset.description || '';
      document.getElementById('edIsAgent').checked = Boolean(asset.isAgent);
    }

    // Metadata strip
    const metaStrip = document.getElementById('assetMetaStrip');
    const metaCards = [
      ['Country', asset.country || '-'],
      ['Autonomy', asset.autonomyLevel || '-'],
      ['Sensitivity', asset.dataSensitivity || '-'],
      ['Sourcing', asset.sourcingType === 'VENDOR' ? `Vendor (${asset.vendorName || '-'})` : 'In-House'],
      ['AI Agent', asset.isAgent ? 'Enrolled (AAEF)' : 'Standard AI'],
      ['Escalation', asset.escalationPath ? 'Documented' : 'Missing'],
    ];
    metaStrip.replaceChildren(
      ...metaCards.map(([k, v]) =>
        el('div', { className: 'bg-white rounded-lg border border-slate-200 p-3 shadow-sm' }, [
          el('div', { className: 'text-[10px] font-semibold uppercase text-slate-400', textContent: k }),
          el('div', { className: 'text-xs font-semibold text-slate-800 mt-1 truncate', textContent: v }),
        ])
      )
    );

    // FRAME Envelope
    const frameBox = document.getElementById('assetFrameBox');
    const assessments = fRes.ok ? ((await fRes.json()).assessments || []) : [];
    const rules = arRes.ok ? ((await arRes.json()).rules || []) : [];
    const latestFrame = assessments[0];
    frameBox.replaceChildren(
      el('div', {}, [
        el('strong', { textContent: 'Latest Maturity: ' }),
        document.createTextNode(latestFrame ? `${Number(latestFrame.overallScore).toFixed(2)} / 4.00` : 'Unassessed'),
      ]),
      el('div', {}, [
        el('strong', { textContent: 'Escalation Path: ' }),
        document.createTextNode(asset.escalationPath || 'Not documented'),
      ]),
      el('div', {}, [
        el('strong', { textContent: 'Active Authority Rules: ' }),
        document.createTextNode(`${rules.length} rule(s)`),
      ])
    );

    // AAEF Panel
    const aaefBox = document.getElementById('assetAaefBox');
    const appraisals = apRes.ok ? ((await apRes.json()).appraisals || []).filter((ap) => ap.assetId === assetId) : [];
    const latestAp = appraisals.find((ap) => ap.status === 'COMPLETED') || appraisals[0];
    if (!asset.isAgent) {
      aaefBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'Asset is not enrolled as an AI Agent.' }));
    } else if (!latestAp) {
      aaefBox.replaceChildren(el('p', { className: 'text-slate-500', textContent: 'No AAEF appraisals recorded yet.' }));
    } else {
      aaefBox.replaceChildren(
        el('div', {}, [el('strong', { textContent: 'Profile: ' }), document.createTextNode(latestAp.profileName || '-')]),
        el('div', {}, [el('strong', { textContent: 'Trajectory: ' }), document.createTextNode(latestAp.computedTrajectory || '-')]),
        el('div', {}, [el('strong', { textContent: 'Cycle / Status: ' }), document.createTextNode(`${latestAp.cycleType} (${latestAp.status})`)]),
      );
    }

    // Linked Risks
    const risks = rRes.ok ? ((await rRes.json()).risks || []).filter((r) => r.assetId === assetId) : [];
    const rList = document.getElementById('assetRisksList');
    rList.replaceChildren(
      ...(risks.length === 0
        ? [el('p', { className: 'text-slate-400', textContent: 'No linked risks.' })]
        : risks.slice(0, 5).map((r) =>
            el('div', { className: 'p-2 rounded bg-slate-50 border border-slate-200' }, [
              el('span', { className: 'font-mono font-semibold mr-1', textContent: r.riskCode }),
              document.createTextNode(r.title),
            ])
          ))
    );

    // Recent Incidents
    const incs = incRes.ok ? ((await incRes.json()).incidents || []).filter((i) => i.assetId === assetId) : [];
    const iList = document.getElementById('assetIncidentsList');
    iList.replaceChildren(
      ...(incs.length === 0
        ? [el('p', { className: 'text-slate-400', textContent: 'No linked incidents.' })]
        : incs.slice(0, 5).map((i) =>
            el('div', { className: 'p-2 rounded bg-slate-50 border border-slate-200' }, [
              el('span', { className: 'font-semibold mr-1', textContent: `[${i.severity}]` }),
              document.createTextNode(i.title),
            ])
          ))
    );

    // Actions
    const acts = actRes.ok ? ((await actRes.json()).actions || []).filter((a) => a.assetId === assetId) : [];
    const aList = document.getElementById('assetActionsList');
    aList.replaceChildren(
      ...(acts.length === 0
        ? [el('p', { className: 'text-slate-400', textContent: 'No open actions.' })]
        : acts.slice(0, 5).map((a) =>
            el('div', { className: 'p-2 rounded bg-slate-50 border border-slate-200' }, [
              el('span', { className: 'font-semibold mr-1', textContent: `[${a.status}]` }),
              document.createTextNode(a.title),
            ])
          ))
    );

    // Stage-Gate History
    const gates = gRes.ok ? ((await gRes.json()).requests || []).filter((g) => g.assetId === assetId) : [];
    const gBox = document.getElementById('assetGateHistory');
    if (gates.length === 0) {
      gBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No stage-gate requests submitted for this asset.' }));
    } else {
      gBox.replaceChildren(
        ...gates.map((g) => {
          const children = [
            el('div', { className: 'flex items-center justify-between' }, [
              el('span', { className: 'font-semibold text-slate-800', textContent: `Target: ${g.targetLifecycleStage} (${g.targetAutonomyLevel})` }),
              el('span', { className: 'px-2 py-0.5 rounded bg-slate-100 font-semibold', textContent: g.status }),
            ]),
            el('div', { className: 'text-slate-600', textContent: g.justification || '' }),
          ];
          if (g.status === 'PENDING') {
            const notesIn = el('input', { type: 'text', placeholder: 'Decision notes...', className: 'px-2 py-1 border rounded text-xs flex-1' });
            const appBtn = el('button', { type: 'button', className: 'px-2.5 py-1 bg-emerald-600 text-white rounded text-xs', textContent: 'Approve' });
            const rejBtn = el('button', { type: 'button', className: 'px-2.5 py-1 bg-red-600 text-white rounded text-xs', textContent: 'Reject' });
            async function decide(decision) {
              const res = await fetch('/api/gates', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: g.id, status: decision, decisionNotes: notesIn.value || null }),
              });
              if (res.ok) window.location.reload();
              else showToast(toastEl, 'Failed to update stage-gate.', false);
            }
            appBtn.addEventListener('click', () => decide('APPROVED'));
            rejBtn.addEventListener('click', () => decide('REJECTED'));
            children.push(el('div', { className: 'flex gap-2 pt-2' }, [notesIn, appBtn, rejBtn]));
          }
          return el('div', { className: 'p-3 rounded border border-slate-200 bg-slate-50 space-y-1.5' }, children);
        })
      );
    }
  }

  document.getElementById('editAssetForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const budgetRaw = document.getElementById('edBudget').value;
    const res = await fetch(`/api/assets/${encodeURIComponent(assetId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: document.getElementById('edName').value,
        assetType: document.getElementById('edType').value,
        businessUnitId: document.getElementById('edBu').value || undefined,
        country: document.getElementById('edCountry').value,
        dataSensitivity: document.getElementById('edSensitivity').value,
        sourcingType: document.getElementById('edSourcing').value,
        vendorName: document.getElementById('edVendor').value,
        ownerId: document.getElementById('edOwner').value,
        overseerId: document.getElementById('edOverseer').value,
        escalationPath: document.getElementById('edEscalation').value,
        quarterlyBudgetAmount: budgetRaw !== '' ? Number(budgetRaw) : null,
        description: document.getElementById('edDesc').value,
        isAgent: document.getElementById('edIsAgent').checked,
      }),
    });
    if (res.ok) {
      window.location.href = `/assets/${encodeURIComponent(assetId)}`;
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to update asset.', false);
    }
  });

  document.getElementById('assetGateRequestForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/gates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId,
        targetLifecycleStage: document.getElementById('agTargetStage').value,
        targetAutonomyLevel: document.getElementById('agTargetAutonomy').value,
        justification: document.getElementById('agJustification').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Stage-gate promotion requested.');
      document.getElementById('agJustification').value = '';
      loadDetail();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to request stage-gate.', false);
    }
  });

  loadDetail();
});
