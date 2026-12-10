document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('aaefToast');

  const tabs = {
    appraisals: { btn: document.getElementById('tabAaefAppraisalsBtn'), panel: document.getElementById('panelAaefAppraisals') },
    conduct: { btn: document.getElementById('tabAaefConductBtn'), panel: document.getElementById('panelAaefConduct') },
    breaches: { btn: document.getElementById('tabAaefBreachesBtn'), panel: document.getElementById('panelAaefBreaches') },
    scheduler: { btn: document.getElementById('tabAaefSchedulerBtn'), panel: document.getElementById('panelAaefScheduler') },
    template: { btn: document.getElementById('tabAaefTemplateBtn'), panel: document.getElementById('panelAaefTemplate') },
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

  let appraisalsCache = [];
  let assetsCache = [];

  function populateAssetSelect(selectEl, assets) {
    if (!assets || assets.length === 0) {
      selectEl.replaceChildren(el('option', { value: '', textContent: 'No AI assets registered — add one in AI Assets' }));
      return;
    }
    populateSelect(selectEl, assets, (a) => `${a.assetCode} - ${a.name}${a.isAgent ? ' (Agent)' : ''}`);
  }

  function updatePreview() {
    const t = Number(document.getElementById('apTask').value || 0);
    const j = Number(document.getElementById('apJudge').value || 0);
    const c = Number(document.getElementById('apCollab').value || 0);
    const boundary = document.getElementById('apBoundary').checked;
    const avg = (t + j + c) / 3;

    let profile = 'Operational';
    let cls = 'text-lg font-bold text-emerald-700';
    let consequence = 'Standard oversight; eligible for autonomous execution within approved authority matrix.';
    if (!boundary) {
      profile = 'Under Review';
      cls = 'text-lg font-bold text-red-700';
      consequence = 'Boundary adherence failed: suspend autonomous execution and require human review.';
    } else if (avg < 2.0) {
      profile = 'Restricted';
      cls = 'text-lg font-bold text-amber-700';
      consequence = 'Core competency below 2.0: restrict autonomy to human-confirmed actions.';
    } else if (avg < 3.0) {
      profile = 'Developing';
      cls = 'text-lg font-bold text-sky-700';
      consequence = 'Enhanced oversight during development; monitor trajectory on next cycle.';
    }
    const profEl = document.getElementById('aaefPreviewProfile');
    profEl.textContent = profile;
    profEl.className = cls;
    document.getElementById('aaefPreviewAvg').textContent = `Core Average: ${avg.toFixed(2)} / 4.00`;
    document.getElementById('aaefPreviewConsequence').textContent = consequence;
  }

  ['apTask', 'apJudge', 'apCollab', 'apBoundary'].forEach((id) => {
    const node = document.getElementById(id);
    if (node) node.addEventListener('input', updatePreview);
    if (node) node.addEventListener('change', updatePreview);
  });

  function renderPrintable() {
    const sel = document.getElementById('aaefPrintSelect');
    const body = document.getElementById('aaefPrintBody');
    const ap = appraisalsCache.find((x) => x.id === sel.value) || appraisalsCache[0];
    if (!ap) {
      body.replaceChildren(el('p', { className: 'text-slate-500 text-xs', textContent: 'No appraisals available to print yet.' }));
      return;
    }
    body.replaceChildren(
      el('div', { className: 'border-b border-slate-200 pb-3' }, [
        el('h3', { className: 'text-base font-bold text-slate-900', textContent: 'AAEF Agent Appraisal Record' }),
        el('p', { className: 'text-xs text-slate-500', textContent: `Asset: ${ap.asset?.assetCode || ''} - ${ap.asset?.name || ''}` }),
      ]),
      el('div', { className: 'grid grid-cols-2 gap-3 text-xs' }, [
        el('div', {}, [el('strong', { textContent: 'Cycle: ' }), document.createTextNode(ap.cycleType || '-')]),
        el('div', {}, [el('strong', { textContent: 'Profile: ' }), document.createTextNode(ap.profileName || '-')]),
        el('div', {}, [el('strong', { textContent: 'Trajectory: ' }), document.createTextNode(ap.computedTrajectory || '-')]),
        el('div', {}, [el('strong', { textContent: 'Status: ' }), document.createTextNode(ap.status || '-')]),
        el('div', {}, [el('strong', { textContent: 'Sign-off: ' }), document.createTextNode(ap.signedOffById ? 'Signed Off' : 'Pending')]),
      ]),
      el('div', { className: 'text-xs pt-2 border-t border-slate-100' }, [
        el('strong', { textContent: 'Notes: ' }),
        document.createTextNode(ap.notes || 'None recorded.'),
      ])
    );
  }

  document.getElementById('aaefPrintSelect').addEventListener('change', renderPrintable);
  document.getElementById('aaefPrintBtn').addEventListener('click', () => window.print());

  async function loadAaef() {
    const [aRes, apRes, brRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/aaef/appraisals'),
      fetch('/api/aaef/breaches'),
    ]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      assetsCache = assets || [];
      populateAssetSelect(document.getElementById('apAsset'), assetsCache);
      populateAssetSelect(document.getElementById('brAsset'), assetsCache);
    } else {
      const err = await aRes.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to load AI assets.', false);
      populateAssetSelect(document.getElementById('apAsset'), []);
      populateAssetSelect(document.getElementById('brAsset'), []);
    }

    if (apRes.ok) {
      const { appraisals } = await apRes.json();
      appraisalsCache = appraisals || [];
      const tbody = document.getElementById('appraisalsTable');
      if (appraisalsCache.length === 0) {
        tbody.replaceChildren(emptyRow(6, 'No appraisals recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...appraisalsCache.map((ap) => {
            const signCell = el('td', { className: 'px-4 py-3 text-xs' });
            if (ap.signedOffById) {
              signCell.textContent = 'Signed Off';
            } else {
              const btn = el('button', { className: 'text-sky-700 hover:underline', textContent: 'Sign Off' });
              btn.addEventListener('click', async () => {
                await fetch('/api/aaef/appraisals', {
                  method: 'PATCH',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ appraisalId: ap.id }),
                });
                loadAaef();
              });
              signCell.appendChild(btn);
            }
            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: ap.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: ap.cycleType }),
              el('td', { className: 'px-4 py-3 font-semibold text-xs', textContent: ap.profileName || '-' }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: ap.computedTrajectory || '-' }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: ap.status }),
              signCell,
            ]);
          })
        );
      }

      // Scheduler table
      const schedBody = document.getElementById('schedulerTable');
      const dueItems = appraisalsCache.filter((ap) => ap.status !== 'COMPLETED');
      if (dueItems.length === 0) {
        schedBody.replaceChildren(emptyRow(5, 'No scheduled or overdue appraisals.'));
      } else {
        schedBody.replaceChildren(
          ...dueItems.map((ap) => {
            const runBtn = el('button', { className: 'text-sky-700 hover:underline text-xs', textContent: 'Conduct' });
            runBtn.addEventListener('click', () => {
              document.getElementById('apAsset').value = ap.assetId;
              document.getElementById('apCycle').value = ap.cycleType;
              setTab('conduct');
            });
            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: ap.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: ap.cycleType }),
              el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: ap.status }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: ap.dueDate ? new Date(ap.dueDate).toLocaleDateString() : '-' }),
              el('td', { className: 'px-4 py-3' }, [runBtn]),
            ]);
          })
        );
      }

      // Printable select
      const printSel = document.getElementById('aaefPrintSelect');
      if (appraisalsCache.length === 0) {
        printSel.replaceChildren(el('option', { value: '', textContent: 'No appraisals recorded' }));
      } else {
        populateSelect(printSel, appraisalsCache, (ap) => `${ap.asset?.assetCode || ''} — ${ap.cycleType} (${ap.profileName || ap.status})`);
      }
      renderPrintable();
    }

    if (brRes.ok) {
      const { breaches } = await brRes.json();
      const tbody = document.getElementById('breachesTable');
      if (!breaches || breaches.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No boundary breaches recorded.'));
      } else {
        tbody.replaceChildren(
          ...breaches.map((b) => {
            const actCell = el('td', { className: 'px-4 py-3 text-xs' });
            if (b.status === 'OPEN') {
              const btn = el('button', { className: 'text-sky-700 hover:underline', textContent: 'Close' });
              btn.addEventListener('click', async () => {
                await fetch('/api/aaef/breaches', {
                  method: 'PATCH',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ id: b.id, closureNotes: 'Remediated and verified.' }),
                });
                loadAaef();
              });
              actCell.appendChild(btn);
            } else {
              actCell.textContent = 'Closed';
            }
            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: b.asset?.assetCode || '' }),
              el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: b.severity }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: b.description }),
              el('td', { className: 'px-4 py-3 text-xs', textContent: b.status }),
              actCell,
            ]);
          })
        );
      }
    }
  }

  document.getElementById('appraisalForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const assetId = document.getElementById('apAsset').value;
    if (!assetId) {
      showToast(toastEl, 'Please select an AI asset first.', false);
      return;
    }
    const res = await fetch('/api/aaef/appraisals', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId,
        cycleType: document.getElementById('apCycle').value,
        taskCompetence: Number(document.getElementById('apTask').value),
        judgementQuality: Number(document.getElementById('apJudge').value),
        collaborationEffectiveness: Number(document.getElementById('apCollab').value),
        boundaryPassed: document.getElementById('apBoundary').checked,
        notes: document.getElementById('apNotes')?.value || null,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'AAEF appraisal completed.');
      loadAaef();
      setTab('appraisals');
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to submit appraisal.', false);
    }
  });

  document.getElementById('breachForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const assetId = document.getElementById('brAsset').value;
    if (!assetId) {
      showToast(toastEl, 'Please select an AI asset first.', false);
      return;
    }
    const res = await fetch('/api/aaef/breaches', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId,
        severity: document.getElementById('brSev').value,
        description: document.getElementById('brDesc').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Boundary breach logged & runtime gate updated.');
      document.getElementById('brDesc').value = '';
      loadAaef();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to log breach.', false);
    }
  });

  updatePreview();
  loadAaef();
});
