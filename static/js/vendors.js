document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect } = window.AegisDom;

  async function loadVendors() {
    const [aRes, vRes] = await Promise.all([fetch('/api/assets'), fetch('/api/vendors')]);
    if (aRes.ok) {
      const { assets } = await aRes.json();
      populateSelect(document.getElementById('vAsset'), assets, (a) => `${a.assetCode} - ${a.name}`);
    }
    if (vRes.ok) {
      const { vendors } = await vRes.json();
      const tbody = document.getElementById('vendorsTable');
      if (!vendors || vendors.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No vendor assessments recorded.'));
        return;
      }
      tbody.replaceChildren(
        ...vendors.map((v) =>
          el('tr', {}, [
            el('td', { className: 'px-4 py-3 font-medium', textContent: v.asset?.assetCode || '' }),
            el('td', { className: 'px-4 py-3', textContent: v.vendorName }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: v.dataResidency }),
            el('td', { className: 'px-4 py-3 text-xs', textContent: v.zeroDataRetention ? 'Yes' : 'No' }),
            el('td', { className: 'px-4 py-3 text-xs font-semibold', textContent: v.status }),
          ])
        )
      );
    }
  }

  document.getElementById('vendorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await fetch('/api/vendors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: document.getElementById('vAsset').value,
        vendorName: document.getElementById('vName').value,
        dataResidency: document.getElementById('vRes').value,
        status: document.getElementById('vStatus').value,
      }),
    });
    e.target.reset();
    loadVendors();
  });

  loadVendors();
});
