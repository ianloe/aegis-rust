document.addEventListener('DOMContentLoaded', async () => {
  const { el } = window.AegisDom;
  const res = await fetch('/api/audit');
  if (!res.ok) return;
  const data = await res.json();

  const banner = document.getElementById('chainBanner');
  if (data.verification?.valid) {
    banner.className = 'mb-4 p-4 rounded-lg border border-emerald-200 bg-emerald-50 text-emerald-800 text-sm font-medium';
    banner.textContent = `Audit Chain Verified: ${data.verification.checked} hash-chained entries intact.`;
  } else {
    banner.className = 'mb-4 p-4 rounded-lg border border-red-200 bg-red-50 text-red-800 text-sm font-medium';
    banner.textContent = `Audit Chain Broken at entry: ${data.verification?.brokenEntryId}`;
  }

  document.getElementById('auditTable').replaceChildren(
    ...(data.entries || []).map((e) => {
      const stateParts = [];
      if (e.beforeState) stateParts.push(`Before: ${JSON.stringify(e.beforeState)}`);
      if (e.afterState) stateParts.push(`After: ${JSON.stringify(e.afterState)}`);
      return el('tr', {}, [
        el('td', { className: 'px-4 py-2.5 text-xs text-slate-500 whitespace-nowrap', textContent: new Date(e.createdAt).toLocaleString() }),
        el('td', { className: 'px-4 py-2.5 text-xs', textContent: e.actorEmail }),
        el('td', { className: 'px-4 py-2.5 text-xs font-semibold', textContent: e.action }),
        el('td', { className: 'px-4 py-2.5 text-xs', textContent: `${e.entityType}:${e.entityId}` }),
        el('td', { className: 'px-4 py-2.5 font-mono text-[11px] text-slate-600 max-w-[260px] truncate', textContent: stateParts.join(' | ') || '-' }),
        el('td', { className: 'px-4 py-2.5 font-mono text-[11px] text-slate-400 truncate max-w-[160px]', textContent: e.entryHash || '-' }),
      ]);
    })
  );
});
