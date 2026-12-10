document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, safeHref } = window.AegisDom;

  async function loadEvidence() {
    const res = await fetch('/api/evidence');
    if (!res.ok) return;
    const { evidence } = await res.json();
    const tbody = document.getElementById('evTable');
    if (!evidence || evidence.length === 0) {
      tbody.replaceChildren(emptyRow(4, 'No evidence uploaded yet.'));
      return;
    }

    tbody.replaceChildren(
      ...evidence.map((ev) => {
        const linkNode =
          ev.type === 'FILE'
            ? el('a', {
                href: `/api/evidence/${encodeURIComponent(ev.id)}/download`,
                className: 'text-sky-700 hover:underline',
                textContent: ev.originalFilename || 'Download',
              })
            : el('a', {
                href: safeHref(ev.url),
                target: '_blank',
                rel: 'noopener noreferrer',
                className: 'text-sky-700 hover:underline',
                textContent: ev.url || '-',
              });

        const delBtn = el('button', { className: 'text-red-600 hover:underline', textContent: 'Delete' });
        delBtn.addEventListener('click', async () => {
          await fetch(`/api/evidence?id=${encodeURIComponent(ev.id)}`, { method: 'DELETE' });
          loadEvidence();
        });

        return el('tr', {}, [
          el('td', { className: 'px-4 py-3 font-medium', textContent: ev.title }),
          el('td', { className: 'px-4 py-3 text-xs font-mono', textContent: ev.type }),
          el('td', { className: 'px-4 py-3 text-xs' }, [linkNode]),
          el('td', { className: 'px-4 py-3 text-xs' }, [delBtn]),
        ]);
      })
    );
  }

  document.getElementById('evForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append('title', document.getElementById('evTitle').value);
    const url = document.getElementById('evUrl').value;
    if (url) fd.append('url', url);
    const file = document.getElementById('evFile').files[0];
    if (file) fd.append('file', file);
    await fetch('/api/evidence', { method: 'POST', body: fd });
    e.target.reset();
    loadEvidence();
  });

  loadEvidence();
});
