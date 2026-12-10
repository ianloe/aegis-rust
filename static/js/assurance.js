document.addEventListener('DOMContentLoaded', async () => {
  const { el } = window.AegisDom;
  const res = await fetch('/api/assurance');
  if (!res.ok) return;
  const d = await res.json();

  function renderCards(id, items, fmt) {
    const box = document.getElementById(id);
    if (!items || items.length === 0) {
      box.replaceChildren(el('div', { className: 'text-slate-400', textContent: 'None recorded.' }));
      return;
    }
    box.replaceChildren(
      ...items.map((x) => {
        const [title, detail] = fmt(x);
        return el('div', { className: 'p-2 bg-slate-50 rounded border' }, [
          el('strong', { textContent: title }),
          document.createTextNode(` ${detail}`),
        ]);
      })
    );
  }

  renderCards('bomList', d.bom, (x) => [x.name, `v${x.version} (${x.componentType})`]);
  renderCards('dsList', d.dataSources, (x) => [x.sourceName, `(${x.classification})`]);
  renderCards('evalList', d.evals, (x) => [x.suiteName, `: ${x.passRate}% (${x.passed ? 'PASS' : 'FAIL'})`]);
  renderCards('excList', d.exceptions, (x) => [x.title, `(${x.status})`]);
  renderCards('mcpList', d.mcpPolicies, (x) => [x.serverName, `: ${(x.allowedTools || []).join(', ')}`]);
  renderCards('a2aList', d.a2aLinks, (x) => [x.targetName, `(maxHop: ${x.maxHopDepth})`]);
});
