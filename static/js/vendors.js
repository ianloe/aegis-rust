document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('vendorsToast');

  async function loadVendors() {
    const [aRes, vRes] = await Promise.all([fetch('/api/assets'), fetch('/api/vendors')]);
    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('vAsset'), assets || [], (a) => `${a.assetCode} - ${a.name}`);
    }
    if (vRes.ok) {
      const { vendors } = await vRes.json();
      const tbody = document.getElementById('vendorsTable');
      if (!vendors || vendors.length === 0) {
        tbody.replaceChildren(emptyRow(7, 'No vendor assessments recorded.'));
        return;
      }
      tbody.replaceChildren(
        ...vendors.map((v) => {
          const editBtn = el('button', { type: 'button', className: 'text-sky-700 hover:underline text-xs font-medium', textContent: 'Edit / Assess' });
          editBtn.addEventListener('click', () => {
            document.getElementById('vAsset').value = v.assetId || '';
            document.getElementById('vName').value = v.vendorName || '';
            document.getElementById('vModel').value = v.modelName || '';
            document.getElementById('vRes').value = v.dataResidency || '';
            document.getElementById('vModelCard').value = v.modelCardUrl || '';
            document.getElementById('vRenewal').value = v.contractRenewalDate ? String(v.contractRenewalDate).slice(0, 10) : '';
            document.getElementById('vStatus').value = v.status || 'UNDER_REVIEW';
            document.getElementById('vSubs').value = v.subProcessors || '';
            document.getElementById('vZdr').checked = Boolean(v.zeroDataRetention);
            document.getElementById('vExit').value = v.exitPlan || '';
            window.scrollTo({ top: 0, behavior: 'smooth' });
          });

          return el('tr', {}, [
            el('td', { className: 'px-4 py-3 font-medium' }, [
              el('a', { href: `/assets/${v.assetId}`, className: 'text-sky-700 hover:underline', textContent: v.asset?.assetCode || '-' }),
            ]),
            el('td', { className: 'px-4 py-3' }, [
              el('div', { className: 'font-medium text-slate-900', textContent: v.vendorName }),
              el('div', { className: 'text-[11px] text-slate-500', textContent: v.modelName || '-' }),
            ]),
            el('td', { className: 'px-4 py-3 text-xs', textContent: v.dataResidency || '-' }),
            el('td', { className: 'px-4 py-3 text-xs' }, [
              el('span', {
                className: v.zeroDataRetention
                  ? 'rounded bg-emerald-100 text-emerald-800 px-2 py-0.5 font-semibold'
                  : 'rounded bg-amber-100 text-amber-800 px-2 py-0.5 font-semibold',
                textContent: v.zeroDataRetention ? 'Verified' : 'Unverified / No',
              }),
            ]),
            el('td', { className: 'px-4 py-3 text-xs', textContent: v.contractRenewalDate ? new Date(v.contractRenewalDate).toLocaleDateString() : '-' }),
            el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: v.status }),
            el('td', { className: 'px-4 py-3' }, [editBtn]),
          ]);
        })
      );
    }
  }

  document.getElementById('vendorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/vendors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('vAsset').value,
        vendorName: document.getElementById('vName').value,
        modelName: document.getElementById('vModel').value || null,
        dataResidency: document.getElementById('vRes').value,
        modelCardUrl: document.getElementById('vModelCard').value || null,
        contractRenewalDate: document.getElementById('vRenewal').value || null,
        status: document.getElementById('vStatus').value,
        subProcessors: document.getElementById('vSubs').value || null,
        zeroDataRetention: document.getElementById('vZdr').checked,
        exitPlan: document.getElementById('vExit').value || null,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Vendor assessment saved.');
      e.target.reset();
      loadVendors();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to save vendor assessment.', false);
    }
  });

  loadVendors();
});
