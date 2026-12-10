document.addEventListener('DOMContentLoaded', async () => {
  const box = document.getElementById('moduleContent');
  if (!box) return;
  const endpoint = box.dataset.apiEndpoint;
  if (!endpoint) return;

  try {
    const res = await fetch(endpoint);
    const data = await res.json();
    const pre = document.createElement('pre');
    pre.className = 'bg-slate-900 text-slate-100 p-4 rounded-lg overflow-x-auto text-xs';
    pre.textContent = JSON.stringify(data, null, 2);
    box.replaceChildren(pre);
  } catch (_) {
    box.textContent = 'Failed to load module data.';
  }
});
