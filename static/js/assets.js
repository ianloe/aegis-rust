document.addEventListener('DOMContentLoaded', () => {
  const toggleBtn = document.getElementById('toggleCreateAssetBtn');
  const modal = document.getElementById('createModal');
  if (toggleBtn && modal) {
    toggleBtn.addEventListener('click', () => modal.classList.toggle('hidden'));
  }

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
          description: document.getElementById('aDesc').value,
        }),
      });
      if (res.ok) window.location.reload();
    });
  }
});
