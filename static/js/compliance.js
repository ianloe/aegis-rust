document.addEventListener('DOMContentLoaded', async () => {
  const { el } = window.AegisDom;
  const res = await fetch('/api/compliance');
  if (!res.ok) return;
  const data = await res.json();

  document.getElementById('fwCards').replaceChildren(
    ...(data.frameworks || []).map((f) =>
      el('div', { className: 'p-4 border border-slate-200 rounded-md' }, [
        el('div', { className: 'font-mono text-xs text-sky-700 font-semibold', textContent: `${f.code} (${f.version})` }),
        el('div', { className: 'font-semibold text-slate-800 mt-1', textContent: f.name }),
        el('p', { className: 'text-xs text-slate-500 mt-1', textContent: f.description }),
      ])
    )
  );

  document.getElementById('reqTable').replaceChildren(
    ...(data.requirements || []).map((r) =>
      el('tr', {}, [
        el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: r.code }),
        el('td', { className: 'px-4 py-3 font-medium', textContent: r.title }),
        el('td', { className: 'px-4 py-3 text-xs text-slate-600', textContent: r.description }),
      ])
    )
  );
});
