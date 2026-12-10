// Shared DOM-safe rendering helpers for Aegis AI Governance Platform

window.AegisDom = {
  el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined) continue;
      if (k === 'className') {
        node.className = v;
      } else if (k === 'textContent') {
        node.textContent = String(v);
      } else if (k === 'checked') {
        node.checked = Boolean(v);
      } else if (k === 'value') {
        node.value = String(v);
      } else if (k.startsWith('data-')) {
        node.setAttribute(k, String(v));
      } else {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      if (typeof child === 'string' || typeof child === 'number') {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  },

  emptyRow(colspan, message) {
    return window.AegisDom.el('tr', {}, [
      window.AegisDom.el('td', { colspan, className: 'px-4 py-6 text-slate-400 text-center', textContent: message }),
    ]);
  },

  safeHref(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '#';
    const trimmed = rawUrl.trim();
    if (trimmed.startsWith('/')) return trimmed;
    try {
      const u = new URL(trimmed);
      if (u.protocol === 'https:' || u.protocol === 'http:') {
        return u.toString();
      }
    } catch (_) {
      return '#';
    }
    return '#';
  },

  populateSelect(selectEl, items, labelFn, valueFn = x => x.id) {
    const opts = (items || []).map(item =>
      window.AegisDom.el('option', { value: valueFn(item), textContent: labelFn(item) })
    );
    selectEl.replaceChildren(...opts);
  },

  showToast(el, msg, ok = true) {
    el.textContent = msg;
    el.className = ok
      ? 'mb-4 px-4 py-2.5 rounded-md text-sm font-medium bg-emerald-50 border border-emerald-200 text-emerald-800'
      : 'mb-4 px-4 py-2.5 rounded-md text-sm font-medium bg-red-50 border border-red-200 text-red-800';
  },

  text(el, value) {
    if (el) el.textContent = value === null || value === undefined ? '' : String(value);
  },
};

document.addEventListener('DOMContentLoaded', () => {
  const logoutBtn = document.getElementById('logoutBtn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST' });
      window.location.href = '/login';
    });
  }
});
