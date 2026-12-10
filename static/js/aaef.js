document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('aaefToast');

  async function loadAaef() {
    const [aRes, apRes, brRes] = await Promise.all([
      fetch('/api/assets'),
      fetch('/api/aaef/appraisals'),
      fetch('/api/aaef/breaches'),
    ]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('apAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
      populateSelect(document.getElementById('brAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }

    if (apRes.ok) {
      const { appraisals } = await apRes.json();
      const tbody = document.getElementById('appraisalsTable');
      if (!appraisals || appraisals.length === 0) {
        tbody.replaceChildren(emptyRow(6, 'No appraisals recorded yet.'));
      } else {
        tbody.replaceChildren(
          ...appraisals.map((ap) => {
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
    const res = await fetch('/api/aaef/appraisals', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('apAsset').value,
        cycleType: document.getElementById('apCycle').value,
        taskCompetence: Number(document.getElementById('apTask').value),
        judgementQuality: Number(document.getElementById('apJudge').value),
        collaborationEffectiveness: Number(document.getElementById('apCollab').value),
        boundaryPassed: document.getElementById('apBoundary').checked,
      }),
    });
    if (res.ok) { showToast(toastEl, 'AAEF appraisal completed.'); loadAaef(); }
    else showToast(toastEl, 'Failed to submit appraisal.', false);
  });

  document.getElementById('breachForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/aaef/breaches', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('brAsset').value,
        severity: document.getElementById('brSev').value,
        description: document.getElementById('brDesc').value,
      }),
    });
    if (res.ok) { showToast(toastEl, 'Boundary breach logged & runtime gate updated.'); e.target.reset(); loadAaef(); }
    else showToast(toastEl, 'Failed to log breach.', false);
  });

  loadAaef();
});
