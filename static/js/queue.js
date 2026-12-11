document.addEventListener('DOMContentLoaded', () => {
  const { el, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('queueToast');

  async function reviewGate(id, status, decisionNotes) {
    const res = await fetch('/api/gates', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, status, decisionNotes: decisionNotes || null }),
    });
    if (res.ok) {
      showToast(toastEl, `Stage-gate ${status.toLowerCase()}.`);
      loadQueue();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to update stage-gate.', false);
    }
  }

  async function loadQueue() {
    const [aRes, gRes, actRes, apRes, rRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/gates'),
      fetch('/api/actions'),
      fetch('/api/aaef/appraisals'),
      fetch('/api/risks'),
    ]);

    const assets = aRes.ok ? ((await aRes.json()).assets || []) : [];
    const requests = gRes.ok ? ((await gRes.json()).requests || []) : [];
    const actions = actRes.ok ? ((await actRes.json()).actions || []) : [];
    const appraisals = apRes.ok ? ((await apRes.json()).appraisals || []) : [];
    const risks = rRes.ok ? ((await rRes.json()).risks || []) : [];

    populateSelect(document.getElementById('gAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);

    const pendingGates = requests.filter((r) => r.status === 'PENDING');
    const openActions = actions.filter((a) => a.status !== 'DONE');
    const pendingSignOffs = appraisals.filter((ap) => ap.status === 'COMPLETED' && !ap.signedOffById);
    const now = Date.now();
    const overdueRisks = risks.filter((r) => r.status !== 'CLOSED' && r.reviewDate && new Date(r.reviewDate).getTime() < now);
    const lapsedRoles = assets.filter((a) => !a.ownerId || !a.overseerId || !a.escalationPath);

    document.getElementById('qKpiGates').textContent = String(pendingGates.length);
    document.getElementById('qKpiActions').textContent = String(openActions.length);
    document.getElementById('qKpiAaef').textContent = String(pendingSignOffs.length);
    document.getElementById('qKpiRisks').textContent = String(overdueRisks.length);
    document.getElementById('qKpiRoles').textContent = String(lapsedRoles.length);

    // Stage-Gate Cards
    const gatesBox = document.getElementById('gatesCards');
    if (requests.length === 0) {
      gatesBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No stage-gate requests yet.' }));
    } else {
      gatesBox.replaceChildren(
        ...requests.map((r) => {
          const checks = Array.isArray(r.readinessSnapshotJson?.checks) ? r.readinessSnapshotJson.checks : [];
          const children = [
            el('div', { className: 'flex flex-wrap items-center justify-between gap-2' }, [
              el('div', { className: 'font-semibold text-slate-900' }, [
                document.createTextNode(`${r.asset?.assetCode || ''} — Target: ${r.targetLifecycleStage} (${r.targetAutonomyLevel})`),
              ]),
              el('div', { className: 'flex items-center gap-2' }, [
                el('span', {
                  className: r.readinessPassed ? 'px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 font-semibold' : 'px-2 py-0.5 rounded bg-amber-100 text-amber-800 font-semibold',
                  textContent: r.readinessPassed ? 'READINESS PASSED' : 'READINESS GAPS',
                }),
                el('span', { className: 'px-2 py-0.5 rounded bg-slate-100 font-semibold text-slate-700', textContent: r.status }),
              ]),
            ]),
            el('div', { className: 'text-[11px] text-slate-500 flex flex-wrap gap-3' }, [
              el('span', { textContent: `Requester: ${r.requestedBy || '—'}` }),
              el('span', { textContent: `Approver: ${r.reviewedBy || 'Pending'}` }),
            ]),
          ];

          if (checks.length > 0) {
            children.push(
              el(
                'div',
                { className: 'grid grid-cols-1 sm:grid-cols-2 gap-1.5 pt-1' },
                checks.map((c) =>
                  el('div', { className: 'flex items-center gap-1.5 text-[11px]' }, [
                    el('span', {
                      className: c.passed ? 'text-emerald-700 font-bold' : 'text-red-600 font-bold',
                      textContent: c.passed ? 'PASS' : 'FAIL',
                    }),
                    el('span', { className: 'text-slate-600', textContent: `${c.label || c.name || 'Check'}: ${c.detail || ''}` }),
                  ])
                )
              )
            );
          }

          if (r.status === 'PENDING') {
            const notesIn = el('input', {
              type: 'text',
              placeholder: 'Decision notes / conditions...',
              className: 'px-2.5 py-1.5 border border-slate-300 rounded text-xs flex-1 bg-white',
            });
            const appBtn = el('button', { type: 'button', className: 'px-3 py-1.5 bg-emerald-700 text-white rounded font-medium', textContent: 'Approve Promotion' });
            appBtn.addEventListener('click', () => reviewGate(r.id, 'APPROVED', notesIn.value));
            const rejBtn = el('button', { type: 'button', className: 'px-3 py-1.5 bg-red-600 text-white rounded font-medium', textContent: 'Reject' });
            rejBtn.addEventListener('click', () => reviewGate(r.id, 'REJECTED', notesIn.value));
            children.push(el('div', { className: 'flex flex-wrap gap-2 pt-2 border-t border-slate-200' }, [notesIn, appBtn, rejBtn]));
          }

          return el('div', { className: 'p-4 rounded-md border border-slate-200 bg-slate-50 space-y-2' }, children);
        })
      );
    }

    // Open Actions
    const actBox = document.getElementById('qActionsList');
    if (openActions.length === 0) {
      actBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No open actions.' }));
    } else {
      actBox.replaceChildren(
        ...openActions.map((a) => {
          const isOverdue = a.dueDate && new Date(a.dueDate).getTime() < now;
          const doneBtn = el('button', { type: 'button', className: 'text-emerald-700 hover:underline font-medium', textContent: 'Mark Done' });
          doneBtn.addEventListener('click', async () => {
            await fetch('/api/actions', {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ id: a.id, status: 'DONE' }),
            });
            loadQueue();
          });
          return el('div', { className: 'p-2.5 rounded border border-slate-200 bg-slate-50 flex items-center justify-between gap-2' }, [
            el('div', {}, [
              el('div', { className: 'font-medium text-slate-800', textContent: a.title }),
              el('div', { className: 'text-[11px] text-slate-500', textContent: `Due: ${a.dueDate ? new Date(a.dueDate).toLocaleDateString() : '-'}${isOverdue ? ' (OVERDUE)' : ''}` }),
            ]),
            doneBtn,
          ]);
        })
      );
    }

    // Pending AAEF Sign-Offs
    const aaefBox = document.getElementById('qAaefList');
    if (pendingSignOffs.length === 0) {
      aaefBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No AAEF sign-offs pending.' }));
    } else {
      aaefBox.replaceChildren(
        ...pendingSignOffs.map((ap) => {
          const signBtn = el('button', { type: 'button', className: 'text-sky-700 hover:underline font-medium', textContent: 'Sign Off' });
          signBtn.addEventListener('click', async () => {
            await fetch('/api/aaef/appraisals', {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ appraisalId: ap.id }),
            });
            loadQueue();
          });
          return el('div', { className: 'p-2.5 rounded border border-slate-200 bg-slate-50 flex items-center justify-between gap-2' }, [
            el('div', {}, [
              el('div', { className: 'font-medium text-slate-800', textContent: `${ap.asset?.assetCode || ''} — ${ap.cycleType}` }),
              el('div', { className: 'text-[11px] text-slate-500', textContent: `Profile: ${ap.profileName || '-'}` }),
            ]),
            signBtn,
          ]);
        })
      );
    }

    // Overdue Risks
    const risksBox = document.getElementById('qRisksList');
    if (overdueRisks.length === 0) {
      risksBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'No overdue risk reviews.' }));
    } else {
      risksBox.replaceChildren(
        ...overdueRisks.map((r) =>
          el('div', { className: 'p-2.5 rounded border border-red-200 bg-red-50' }, [
            el('div', { className: 'font-medium text-red-900', textContent: `${r.riskCode}: ${r.title}` }),
            el('div', { className: 'text-[11px] text-red-700', textContent: `Review due: ${new Date(r.reviewDate).toLocaleDateString()}` }),
          ])
        )
      );
    }

    // Lapsed Roles
    const rolesBox = document.getElementById('qRolesList');
    if (lapsedRoles.length === 0) {
      rolesBox.replaceChildren(el('p', { className: 'text-slate-400', textContent: 'All assets have complete governance roles.' }));
    } else {
      rolesBox.replaceChildren(
        ...lapsedRoles.map((a) =>
          el('div', { className: 'p-2.5 rounded border border-amber-200 bg-amber-50 flex items-center justify-between' }, [
            el('span', { className: 'font-medium text-amber-900', textContent: `${a.assetCode} - ${a.name}` }),
            el('a', { href: `/assets/${a.id}`, className: 'text-sky-700 hover:underline', textContent: 'Open' }),
          ])
        )
      );
    }
  }

  document.getElementById('gateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/gates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('gAsset').value,
        targetLifecycleStage: document.getElementById('gStage').value,
        targetAutonomyLevel: document.getElementById('gAut').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Stage-gate request submitted.');
      loadQueue();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to submit stage-gate.', false);
    }
  });

  loadQueue();
});
