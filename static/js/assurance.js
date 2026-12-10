document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, populateSelect, showToast } = window.AegisDom;
  const toastEl = document.getElementById('assuranceToast');

  const tabs = {
    bom: { btn: document.getElementById('tabAssuranceBomBtn'), panel: document.getElementById('panelAssuranceBom') },
    lineage: { btn: document.getElementById('tabAssuranceLineageBtn'), panel: document.getElementById('panelAssuranceLineage') },
    mcp: { btn: document.getElementById('tabAssuranceMcpBtn'), panel: document.getElementById('panelAssuranceMcp') },
    exc: { btn: document.getElementById('tabAssuranceExcBtn'), panel: document.getElementById('panelAssuranceExc') },
  };

  function setTab(name) {
    for (const [key, cfg] of Object.entries(tabs)) {
      if (key === name) {
        cfg.btn.className = 'px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 text-white';
        cfg.panel.classList.remove('hidden');
      } else {
        cfg.btn.className = 'px-3 py-1.5 rounded-md text-xs font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-50';
        cfg.panel.classList.add('hidden');
      }
    }
  }
  for (const [key, cfg] of Object.entries(tabs)) {
    cfg.btn.addEventListener('click', () => setTab(key));
  }

  document.getElementById('assuranceInsightBtn').addEventListener('click', async () => {
    const box = document.getElementById('assuranceInsightBox');
    box.classList.remove('hidden');
    box.textContent = 'Generating AI assurance brief...';
    const res = await fetch('/api/ai/insights', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'ASSURANCE' }),
    });
    const data = await res.json();
    box.textContent = res.ok ? data.insight : (data.error || 'AI provider not configured.');
  });

  function populateAssetSelect(selectEl, assets) {
    if (!assets || assets.length === 0) {
      selectEl.replaceChildren(el('option', { value: '', textContent: 'No AI assets registered' }));
      return;
    }
    populateSelect(selectEl, assets, (a) => `${a.assetCode} - ${a.name}`);
  }

  function renderCards(id, items, kind, fmt) {
    const box = document.getElementById(id);
    if (!items || items.length === 0) {
      box.replaceChildren(el('div', { className: 'text-slate-400', textContent: 'None recorded.' }));
      return;
    }
    box.replaceChildren(
      ...items.map((x) => {
        const [title, detail] = fmt(x);
        const rowChildren = [
          el('div', {}, [
            el('strong', { textContent: title }),
            document.createTextNode(` ${detail}`),
          ]),
        ];
        if (kind) {
          const delBtn = el('button', {
            type: 'button',
            className: 'text-red-600 hover:underline text-[11px] shrink-0',
            textContent: 'Remove',
          });
          delBtn.addEventListener('click', async () => {
            const res = await fetch(`/api/assurance?kind=${encodeURIComponent(kind)}&id=${encodeURIComponent(x.id)}`, {
              method: 'DELETE',
            });
            if (res.ok) {
              showToast(toastEl, 'Record removed.');
              loadAssurance();
            } else {
              const err = await res.json().catch(() => ({}));
              showToast(toastEl, err.error || 'Failed to remove record.', false);
            }
          });
          rowChildren.push(delBtn);
        }
        return el('div', { className: 'p-2.5 bg-slate-50 rounded border border-slate-200 flex items-center justify-between gap-2' }, rowChildren);
      })
    );
  }

  async function setGate(assetId, status) {
    const res = await fetch(`/api/assets/${encodeURIComponent(assetId)}/gate`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ runtimeGateStatus: status, runtimeGateReason: `Updated via Assurance Console (${status})` }),
    });
    if (res.ok) {
      showToast(toastEl, `Runtime gate updated to ${status}.`);
      loadAssurance();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to update runtime gate.', false);
    }
  }

  async function loadAssurance() {
    const [aRes, res] = await Promise.all([fetch('/api/assets'), fetch('/api/assurance')]);

    if (aRes.ok) {
      const { assets } = await aRes.json();
      const list = assets || [];
      ['bomAsset', 'dsAsset', 'evalAsset', 'mcpAsset', 'a2aAsset', 'excAsset'].forEach((id) =>
        populateAssetSelect(document.getElementById(id), list)
      );

      const gateBody = document.getElementById('gateTable');
      if (list.length === 0) {
        gateBody.replaceChildren(emptyRow(4, 'No AI assets registered.'));
      } else {
        gateBody.replaceChildren(
          ...list.map((a) => {
            const st = a.runtimeGateStatus || 'ALLOW';
            const badgeCls =
              st === 'ALLOW'
                ? 'bg-emerald-100 text-emerald-800'
                : st === 'RESTRICTED'
                  ? 'bg-amber-100 text-amber-800'
                  : 'bg-red-100 text-red-800';
            const allowBtn = el('button', { type: 'button', className: 'text-emerald-700 hover:underline mr-2', textContent: 'Allow' });
            allowBtn.addEventListener('click', () => setGate(a.id, 'ALLOW'));
            const restBtn = el('button', { type: 'button', className: 'text-amber-700 hover:underline mr-2', textContent: 'Restrict' });
            restBtn.addEventListener('click', () => setGate(a.id, 'RESTRICTED'));
            const suspBtn = el('button', { type: 'button', className: 'text-red-700 hover:underline', textContent: 'Suspend' });
            suspBtn.addEventListener('click', () => setGate(a.id, 'SUSPENDED'));

            return el('tr', {}, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: `${a.assetCode} - ${a.name}` }),
              el('td', { className: 'px-4 py-3' }, [
                el('span', { className: `rounded px-2 py-0.5 text-xs font-semibold ${badgeCls}`, textContent: st }),
              ]),
              el('td', { className: 'px-4 py-3 text-xs text-slate-600', textContent: a.runtimeGateReason || '-' }),
              el('td', { className: 'px-4 py-3 text-xs' }, [allowBtn, restBtn, suspBtn]),
            ]);
          })
        );
      }
    }

    if (res.ok) {
      const d = await res.json();
      renderCards('bomList', d.bom, 'BOM', (x) => [x.name, `v${x.version} (${x.componentType})`]);
      renderCards('dsList', d.dataSources, 'DATA_SOURCE', (x) => [x.sourceName, `(${x.sourceType} · ${x.classification}${x.piiIncluded ? ' · PII' : ''})`]);
      renderCards('evalList', d.evals, 'EVAL', (x) => [x.suiteName, `(${x.evalType}): ${x.passRate}% (${x.passed ? 'PASS' : 'FAIL'})`]);
      renderCards('excList', d.exceptions, 'EXCEPTION', (x) => [x.title, `(${x.status})`]);
      renderCards('mcpList', d.mcpPolicies, 'MCP', (x) => [x.serverName, `[${x.riskTier}]: ${(x.allowedTools || []).join(', ')}`]);
      renderCards('a2aList', d.a2aLinks, null, (x) => [x.targetName, `(skills: ${(x.allowedSkills || []).join(', ')} · maxHop: ${x.maxHopDepth})`]);
      renderCards('attList', d.attestations, null, (x) => [x.attestedByName, `(${x.policyName} · ${x.businessUnit})`]);
    }
  }

  async function postKind(payload, okMsg, resetIds) {
    const res = await fetch('/api/assurance', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      showToast(toastEl, okMsg);
      (resetIds || []).forEach((id) => {
        const node = document.getElementById(id);
        if (node) node.value = '';
      });
      loadAssurance();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Operation failed.', false);
    }
  }

  document.getElementById('bomForm').addEventListener('submit', (e) => {
    e.preventDefault();
    postKind(
      {
        kind: 'BOM',
        assetId: document.getElementById('bomAsset').value,
        componentType: document.getElementById('bomType').value,
        name: document.getElementById('bomName').value,
        version: document.getElementById('bomVersion').value || '1.0',
        provider: document.getElementById('bomProvider').value || null,
      },
      'AI-BOM component added.',
      ['bomName', 'bomProvider']
    );
  });

  document.getElementById('dsForm').addEventListener('submit', (e) => {
    e.preventDefault();
    postKind(
      {
        kind: 'DATA_SOURCE',
        assetId: document.getElementById('dsAsset').value,
        sourceType: document.getElementById('dsType').value,
        sourceName: document.getElementById('dsName').value,
        classification: document.getElementById('dsClass').value,
        piiIncluded: document.getElementById('dsPii').checked,
      },
      'Data source registered.',
      ['dsName']
    );
  });

  document.getElementById('evalForm').addEventListener('submit', (e) => {
    e.preventDefault();
    postKind(
      {
        kind: 'EVAL',
        assetId: document.getElementById('evalAsset').value,
        evalType: document.getElementById('evalType').value,
        suiteName: document.getElementById('evalSuite').value,
        passRate: Number(document.getElementById('evalRate').value || 0),
        threshold: Number(document.getElementById('evalThresh').value || 90),
      },
      'Safety eval recorded.',
      ['evalSuite']
    );
  });

  document.getElementById('mcpForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const tools = document
      .getElementById('mcpTools')
      .value.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    postKind(
      {
        kind: 'MCP',
        assetId: document.getElementById('mcpAsset').value,
        riskTier: document.getElementById('mcpTier').value,
        serverName: document.getElementById('mcpServer').value,
        allowedTools: tools,
        requiresHitl: document.getElementById('mcpHitl').checked,
      },
      'MCP policy added.',
      ['mcpServer', 'mcpTools']
    );
  });

  document.getElementById('a2aForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const skills = document
      .getElementById('a2aSkills')
      .value.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    postKind(
      {
        kind: 'A2A',
        sourceAssetId: document.getElementById('a2aAsset').value,
        targetName: document.getElementById('a2aTarget').value,
        allowedSkills: skills,
        maxHopDepth: Number(document.getElementById('a2aHop').value || 2),
        allowPiiSharing: document.getElementById('a2aPii').checked,
      },
      'A2A peer link added.',
      ['a2aTarget', 'a2aSkills']
    );
  });

  document.getElementById('excForm').addEventListener('submit', (e) => {
    e.preventDefault();
    postKind(
      {
        kind: 'EXCEPTION',
        assetId: document.getElementById('excAsset').value,
        title: document.getElementById('excTitle').value,
        businessUnit: document.getElementById('excBu').value || 'Global',
      },
      'Policy exception recorded.',
      ['excTitle']
    );
  });

  document.getElementById('attForm').addEventListener('submit', (e) => {
    e.preventDefault();
    postKind(
      {
        kind: 'ATTESTATION',
        policyName: document.getElementById('attPolicy').value,
        businessUnit: document.getElementById('attBu').value || 'Global',
        attestedByName: document.getElementById('attName').value,
        attestedByEmail: document.getElementById('attEmail').value,
        trainingCompleted: document.getElementById('attTrain').checked,
      },
      'AUP attestation recorded.',
      ['attName', 'attEmail']
    );
  });

  loadAssurance();
});
