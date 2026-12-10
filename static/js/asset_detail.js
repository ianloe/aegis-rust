document.addEventListener('DOMContentLoaded', () => {
  const container = document.getElementById('assetGateControls');
  if (!container) return;
  const assetId = container.dataset.assetId;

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
    });
  });
});
