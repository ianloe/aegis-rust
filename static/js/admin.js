document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, showToast } = window.AegisDom;
  const toastEl = document.getElementById('adminToast');

  const TRAJECTORY_OPTIONS = [
    { value: 'IMPROVING', label: 'Improving' },
    { value: 'STABLE', label: 'Stable' },
    { value: 'DECLINING', label: 'Declining' },
    { value: 'BREACHED', label: 'Breached' },
  ];

  function promptStepUp(reason) {
    const currentPassword = window.prompt(`Step-up authentication required (${reason}). Enter your current password:`);
    if (!currentPassword) return null;
    const code = window.prompt('Enter your 6-digit authenticator code (leave blank if MFA is not enabled):') || undefined;
    return { currentPassword, code };
  }

  function showTab(name) {
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.remove('hidden');
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.className = 'tab-btn px-3 py-1.5 rounded-md font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-50';
    });
    const btn = document.getElementById(`tab-btn-${name}`);
    if (btn) {
      btn.className = 'tab-btn px-3 py-1.5 rounded-md font-medium bg-slate-900 text-white';
    }
  }

  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => showTab(btn.dataset.tab));
  });

  async function saveConfig(key, valueJson) {
    const res = await fetch('/api/admin/config', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'GOVERNANCE_CONFIG', key, valueJson }),
    });
    if (res.ok) showToast(toastEl, `Saved ${key} configuration.`);
    else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to save configuration.', false);
    }
  }

  function renderFrameCriteria(criteria) {
    const criteriaEl = document.getElementById('criteriaList');
    if (!criteria || criteria.length === 0) {
      criteriaEl.replaceChildren(el('p', { className: 'text-sm text-slate-500', textContent: 'No FRAME criteria found.' }));
      return;
    }

    criteriaEl.replaceChildren(
      ...criteria.map((c) => {
        const rubric = { ...(c.rubricJson || {}) };
        const titleInput = el('input', {
          type: 'text',
          value: c.title || '',
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const descInput = el('input', {
          type: 'text',
          value: c.description || '',
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });

        const levelBoxes = ['0', '1', '2', '3', '4'].map((lvl) => {
          const ta = el('textarea', {
            className: 'w-full px-2 py-1.5 border border-slate-300 rounded-md text-xs min-h-[64px]',
          });
          ta.value = rubric[lvl] || '';
          ta.addEventListener('input', () => {
            rubric[lvl] = ta.value;
          });
          return el('div', {}, [
            el('label', { className: 'block text-[11px] font-medium text-slate-500 mb-1', textContent: `Level ${lvl}` }),
            ta,
          ]);
        });

        const saveBtn = el('button', {
          type: 'button',
          className: 'px-3 py-1.5 bg-sky-700 text-white rounded-md hover:bg-sky-800 text-xs font-medium',
          textContent: 'Save Criterion',
        });
        saveBtn.addEventListener('click', async () => {
          const res = await fetch('/api/admin/config', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              type: 'FRAME_CRITERION',
              id: c.id,
              title: titleInput.value,
              description: descInput.value,
              rubricJson: rubric,
              isPlaceholder: Boolean(c.isPlaceholder),
              isActive: c.isActive !== false,
            }),
          });
          if (res.ok) {
            showToast(toastEl, `Saved FRAME criterion ${c.code}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to save FRAME criterion.', false);
          }
        });

        return el('div', { className: 'bg-white rounded-lg border border-slate-200 p-5 shadow-sm space-y-3' }, [
          el('div', { className: 'flex items-center justify-between gap-2' }, [
            el('div', { className: 'flex items-center gap-2' }, [
              el('span', { className: 'text-xs font-mono px-2 py-0.5 rounded bg-slate-100 text-slate-700', textContent: c.code }),
              el('span', { className: 'text-xs font-semibold px-2 py-0.5 rounded bg-sky-50 text-sky-800', textContent: c.dimension }),
            ]),
            saveBtn,
          ]),
          el('div', { className: 'grid grid-cols-1 md:grid-cols-2 gap-3' }, [
            el('div', {}, [
              el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Title' }),
              titleInput,
            ]),
            el('div', {}, [
              el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Description' }),
              descInput,
            ]),
          ]),
          el('div', { className: 'grid grid-cols-1 md:grid-cols-5 gap-2' }, levelBoxes),
        ]);
      })
    );
  }

  function renderAaefProfiles(profiles) {
    const profilesEl = document.getElementById('profilesList');
    if (!profiles || profiles.length === 0) {
      profilesEl.replaceChildren(el('p', { className: 'text-sm text-slate-500', textContent: 'No AAEF profiles found.' }));
      return;
    }

    profilesEl.replaceChildren(
      ...profiles.map((p) => {
        const rules = { ...(p.ruleConfigJson || {}) };
        let disallowed = Array.isArray(rules.disallowedTrajectories) ? [...rules.disallowedTrajectories] : [];

        const consInput = el('input', {
          type: 'text',
          value: p.governanceConsequence || '',
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const actInput = el('input', {
          type: 'text',
          value: p.requiredAction || '',
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const minAvgInput = el('input', {
          type: 'number',
          step: '0.1',
          min: '0',
          max: '4',
          value: String(rules.minAvgScore ?? 0),
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const minDimInput = el('input', {
          type: 'number',
          step: '0.1',
          min: '0',
          max: '4',
          value: String(rules.minDimensionScore ?? 0),
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const maxBreachInput = el('input', {
          type: 'number',
          min: '0',
          max: '999',
          value: String(rules.maxOpenBreaches ?? 0),
          className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs',
        });
        const boundarySel = el('select', { className: 'w-full px-3 py-1.5 border border-slate-300 rounded-md text-xs' }, [
          el('option', { value: 'true', textContent: 'Must pass (no breach)' }),
          el('option', { value: 'false', textContent: 'Allowed even if breached' }),
        ]);
        boundarySel.value = rules.requireBoundaryPassed ? 'true' : 'false';

        const trajCheckboxes = TRAJECTORY_OPTIONS.map((opt) => {
          const chk = el('input', { type: 'checkbox', className: 'rounded border-slate-300' });
          chk.checked = disallowed.includes(opt.value);
          chk.addEventListener('change', () => {
            if (chk.checked && !disallowed.includes(opt.value)) disallowed.push(opt.value);
            else if (!chk.checked) disallowed = disallowed.filter((t) => t !== opt.value);
          });
          return el('label', { className: 'flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer' }, [
            chk,
            el('span', { textContent: opt.label }),
          ]);
        });

        const saveBtn = el('button', {
          type: 'button',
          className: 'px-3 py-1.5 bg-sky-700 text-white rounded-md hover:bg-sky-800 text-xs font-medium',
          textContent: 'Save Rule',
        });
        saveBtn.addEventListener('click', async () => {
          const nextRules = {
            ...rules,
            minAvgScore: Math.max(0, Math.min(4, Number(minAvgInput.value || 0))),
            minDimensionScore: Math.max(0, Math.min(4, Number(minDimInput.value || 0))),
            maxOpenBreaches: Math.max(0, Number(maxBreachInput.value || 0)),
            requireBoundaryPassed: boundarySel.value === 'true',
            disallowedTrajectories: disallowed,
          };
          const res = await fetch('/api/admin/config', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              type: 'PERFORMANCE_PROFILE',
              id: p.id,
              governanceConsequence: consInput.value,
              requiredAction: actInput.value,
              ruleConfigJson: nextRules,
              isPlaceholder: Boolean(p.isPlaceholder),
            }),
          });
          if (res.ok) {
            showToast(toastEl, `Saved AAEF profile ${p.name}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to save AAEF profile.', false);
          }
        });

        return el('div', { className: 'bg-white rounded-lg border border-slate-200 p-5 shadow-sm space-y-3' }, [
          el('div', { className: 'flex items-center justify-between gap-2' }, [
            el('div', {}, [
              el('div', { className: 'flex items-center gap-2' }, [
                el('span', { className: 'font-semibold text-slate-800', textContent: p.name }),
                el('span', { className: 'text-xs font-mono px-2 py-0.5 rounded bg-slate-100', textContent: p.code }),
              ]),
              el('p', { className: 'text-xs text-slate-500 mt-0.5', textContent: p.description || '' }),
            ]),
            saveBtn,
          ]),
          el('div', {}, [
            el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Governance Consequence' }),
            consInput,
          ]),
          el('div', {}, [
            el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Required Action' }),
            actInput,
          ]),
          el('div', { className: 'rounded-md border border-slate-200 bg-slate-50 p-3 space-y-3' }, [
            el('div', { className: 'text-xs font-semibold text-slate-700', textContent: 'Assignment Thresholds' }),
            el('div', { className: 'grid grid-cols-1 sm:grid-cols-2 gap-3' }, [
              el('div', {}, [el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Min Average Score (0-4)' }), minAvgInput]),
              el('div', {}, [el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Min Dimension Score (0-4)' }), minDimInput]),
              el('div', {}, [el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Max Open Breaches' }), maxBreachInput]),
              el('div', {}, [el('label', { className: 'block text-xs font-medium text-slate-600 mb-1', textContent: 'Boundary Adherence' }), boundarySel]),
            ]),
            el('div', {}, [
              el('span', { className: 'block text-xs font-medium text-slate-600 mb-1.5', textContent: 'Disallowed Improvement Trajectories' }),
              el('div', { className: 'flex flex-wrap gap-3' }, trajCheckboxes),
            ]),
          ]),
        ]);
      })
    );
  }

  function renderBusinessUnits(businessUnits) {
    const list = businessUnits || [];
    document.getElementById('buCountLabel').textContent = String(list.length);
    const uBuSel = document.getElementById('uBu');
    if (uBuSel) {
      const prev = uBuSel.value;
      uBuSel.replaceChildren(
        el('option', { value: '', textContent: 'All / No BU' }),
        ...list.map((b) => el('option', { value: b.id, textContent: `${b.code} — ${b.name}` }))
      );
      uBuSel.value = prev;
    }

    const tbody = document.getElementById('buTableBody');
    if (list.length === 0) {
      tbody.replaceChildren(emptyRow(7, 'No business units configured.'));
      return;
    }

    tbody.replaceChildren(
      ...list.map((b) => {
        const assetCount = b._count?.assets ?? 0;
        const userCount = b._count?.users ?? 0;
        const inUse = assetCount > 0 || userCount > 0;

        const codeIn = el('input', { type: 'text', value: b.code, className: 'px-2 py-1 border border-slate-300 rounded text-xs font-mono w-24' });
        const nameIn = el('input', { type: 'text', value: b.name, className: 'px-2 py-1 border border-slate-300 rounded text-xs w-40' });
        const countryIn = el('input', { type: 'text', value: b.country, className: 'px-2 py-1 border border-slate-300 rounded text-xs w-28' });
        const headIn = el('input', { type: 'text', value: b.headName || '', placeholder: 'Optional', className: 'px-2 py-1 border border-slate-300 rounded text-xs w-32' });

        const saveBtn = el('button', {
          type: 'button',
          className: 'px-2.5 py-1 bg-sky-700 text-white rounded hover:bg-sky-800 text-xs font-medium',
          textContent: 'Save',
        });
        saveBtn.addEventListener('click', async () => {
          const res = await fetch('/api/admin/business-units', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              id: b.id,
              code: codeIn.value.trim().toUpperCase(),
              name: nameIn.value.trim(),
              country: countryIn.value.trim(),
              headName: headIn.value.trim(),
            }),
          });
          if (res.ok) {
            showToast(toastEl, `Updated business unit ${codeIn.value.trim().toUpperCase()}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to update business unit.', false);
          }
        });

        const delBtn = el('button', {
          type: 'button',
          disabled: inUse,
          title: inUse ? 'Reassign assets and users before deleting' : 'Delete business unit',
          className: inUse
            ? 'px-2.5 py-1 bg-slate-100 text-slate-400 rounded text-xs cursor-not-allowed'
            : 'px-2.5 py-1 bg-red-50 text-red-700 border border-red-200 rounded hover:bg-red-100 text-xs',
          textContent: 'Delete',
        });
        delBtn.addEventListener('click', async () => {
          if (inUse || !window.confirm(`Delete business unit "${b.name}" (${b.code})?`)) return;
          const res = await fetch(`/api/admin/business-units?id=${encodeURIComponent(b.id)}`, { method: 'DELETE' });
          if (res.ok) {
            showToast(toastEl, `Deleted business unit ${b.code}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to delete business unit.', false);
          }
        });

        return el('tr', { className: 'hover:bg-slate-50' }, [
          el('td', { className: 'px-4 py-2.5' }, [codeIn]),
          el('td', { className: 'px-4 py-2.5' }, [nameIn]),
          el('td', { className: 'px-4 py-2.5' }, [countryIn]),
          el('td', { className: 'px-4 py-2.5' }, [headIn]),
          el('td', { className: 'px-4 py-2.5 text-slate-600', textContent: String(assetCount) }),
          el('td', { className: 'px-4 py-2.5 text-slate-600', textContent: String(userCount) }),
          el('td', { className: 'px-4 py-2.5' }, [el('div', { className: 'flex items-center gap-2' }, [saveBtn, delBtn])]),
        ]);
      })
    );
  }

  function renderAssetTypes(assetTypes) {
    const list = assetTypes || [];
    const tbody = document.getElementById('assetTypesTableBody');
    if (list.length === 0) {
      tbody.replaceChildren(emptyRow(4, 'No asset types configured.'));
      return;
    }

    tbody.replaceChildren(
      ...list.map((at) => {
        const labelIn = el('input', { type: 'text', value: at.label, className: 'px-2 py-1 border border-slate-300 rounded text-xs w-56' });
        const saveBtn = el('button', {
          type: 'button',
          className: 'px-2.5 py-1 bg-sky-700 text-white rounded hover:bg-sky-800 text-xs font-medium',
          textContent: 'Save',
        });
        saveBtn.addEventListener('click', async () => {
          const res = await fetch('/api/admin/asset-types', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code: at.code, label: labelIn.value.trim() }),
          });
          if (res.ok) {
            showToast(toastEl, `Updated asset type ${at.code}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to update asset type.', false);
          }
        });

        const inUse = Number(at.assetCount || 0) > 0;
        const delBtn = el('button', {
          type: 'button',
          disabled: inUse,
          className: inUse
            ? 'px-2.5 py-1 bg-slate-100 text-slate-400 rounded text-xs cursor-not-allowed'
            : 'px-2.5 py-1 bg-red-50 text-red-700 border border-red-200 rounded hover:bg-red-100 text-xs',
          textContent: 'Delete',
        });
        delBtn.addEventListener('click', async () => {
          if (inUse) return;
          const res = await fetch(`/api/admin/asset-types?code=${encodeURIComponent(at.code)}`, { method: 'DELETE' });
          if (res.ok) {
            showToast(toastEl, `Removed asset type ${at.code}.`);
            loadAdminData();
          } else {
            const err = await res.json().catch(() => ({}));
            showToast(toastEl, err.error || 'Failed to remove asset type.', false);
          }
        });

        return el('tr', { className: 'hover:bg-slate-50' }, [
          el('td', { className: 'px-4 py-2.5 font-mono font-semibold text-slate-800', textContent: at.code }),
          el('td', { className: 'px-4 py-2.5' }, [labelIn]),
          el('td', { className: 'px-4 py-2.5 text-slate-600', textContent: String(at.assetCount || 0) }),
          el('td', { className: 'px-4 py-2.5' }, [el('div', { className: 'flex items-center gap-2' }, [saveBtn, delBtn])]),
        ]);
      })
    );
  }

  function renderIntegrations(alertsData, keysData) {
    const rulesBox = document.getElementById('adminAlertRulesList');
    const rules = alertsData?.rules || [];
    if (rules.length === 0) {
      rulesBox.replaceChildren(el('p', { className: 'text-xs text-slate-500', textContent: 'No alert rules configured.' }));
    } else {
      rulesBox.replaceChildren(
        ...rules.map((r) => {
          const chk = el('input', { type: 'checkbox', className: 'rounded border-slate-300' });
          chk.checked = Boolean(r.isEnabled);
          const chSel = el('select', { className: 'px-2 py-1 border border-slate-300 rounded text-xs' }, [
            el('option', { value: 'IN_APP', textContent: 'IN_APP' }),
            el('option', { value: 'WEBHOOK', textContent: 'WEBHOOK' }),
            el('option', { value: 'TELEGRAM', textContent: 'TELEGRAM' }),
          ]);
          chSel.value = r.channel || 'IN_APP';
          const whIn = el('input', { type: 'url', placeholder: 'New Webhook URL (optional)', className: 'px-2 py-1 border border-slate-300 rounded text-xs flex-1' });
          const tgIn = el('input', { type: 'text', value: r.telegramChatId || '', placeholder: 'Telegram Chat ID (optional)', className: 'px-2 py-1 border border-slate-300 rounded text-xs w-44' });
          const saveBtn = el('button', { type: 'button', className: 'px-2.5 py-1 bg-sky-700 text-white rounded text-xs font-medium hover:bg-sky-800', textContent: 'Save' });

          saveBtn.addEventListener('click', async () => {
            const payload = { id: r.id, isEnabled: chk.checked, channel: chSel.value };
            if (whIn.value.trim()) payload.webhookUrl = whIn.value.trim();
            if (tgIn.value.trim() && tgIn.value.trim() !== (r.telegramChatId || '')) payload.telegramChatId = tgIn.value.trim();
            if (payload.webhookUrl || payload.telegramChatId) {
              const stepUp = promptStepUp('changing alert webhook/Telegram target');
              if (!stepUp) return;
              Object.assign(payload, stepUp);
            }
            const res = await fetch('/api/alerts', {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(payload),
            });
            if (res.ok) {
              showToast(toastEl, `Updated alert rule ${r.eventType}.`);
              loadAdminData();
            } else {
              const err = await res.json().catch(() => ({}));
              showToast(toastEl, err.error || 'Failed to update alert rule.', false);
            }
          });

          return el('div', { className: 'p-3 border border-slate-200 rounded-md bg-slate-50 space-y-2 text-xs' }, [
            el('div', { className: 'flex flex-wrap items-center justify-between gap-2' }, [
              el('label', { className: 'flex items-center gap-2 font-semibold text-slate-800' }, [chk, el('span', { textContent: `${r.label} (${r.eventType})` })]),
              chSel,
            ]),
            el('div', { className: 'flex flex-wrap items-center gap-2' }, [whIn, tgIn, saveBtn]),
          ]);
        })
      );
    }

    const keysBody = document.getElementById('adminKeysTableBody');
    const keys = keysData?.keys || [];
    if (keys.length === 0) {
      keysBody.replaceChildren(emptyRow(6, 'No telemetry API keys created yet.'));
    } else {
      keysBody.replaceChildren(
        ...keys.map((k) => {
          const toggleBtn = el('button', { type: 'button', className: 'text-sky-700 hover:underline mr-2', textContent: k.isActive ? 'Disable' : 'Enable' });
          toggleBtn.addEventListener('click', async () => {
            const res = await fetch('/api/telemetry/keys', {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ id: k.id, isActive: !k.isActive }),
            });
            if (res.ok) {
              showToast(toastEl, 'Telemetry key updated.');
              loadAdminData();
            }
          });
          const revBtn = el('button', { type: 'button', className: 'text-red-700 hover:underline', textContent: 'Revoke' });
          revBtn.addEventListener('click', async () => {
            const res = await fetch(`/api/telemetry/keys?id=${encodeURIComponent(k.id)}`, { method: 'DELETE' });
            if (res.ok) {
              showToast(toastEl, 'Telemetry key revoked.');
              loadAdminData();
            }
          });
          return el('tr', { className: 'hover:bg-slate-50' }, [
            el('td', { className: 'px-4 py-2.5 font-medium', textContent: k.name }),
            el('td', { className: 'px-4 py-2.5 font-mono', textContent: `${k.keyPrefix}...` }),
            el('td', { className: 'px-4 py-2.5', textContent: (k.allowedAssetCodes || []).join(', ') }),
            el('td', { className: 'px-4 py-2.5', textContent: (k.scopes || []).join(', ') }),
            el('td', { className: 'px-4 py-2.5', textContent: k.isActive ? 'Active' : 'Disabled' }),
            el('td', { className: 'px-4 py-2.5' }, [toggleBtn, revBtn]),
          ]);
        })
      );
    }
  }

  async function loadAdminData() {
    const [cfgRes, aiRes, usrRes, buRes, atRes, alRes, keyRes] = await Promise.all([
      fetch('/api/admin/config'),
      fetch('/api/ai/config'),
      fetch('/api/admin/users'),
      fetch('/api/admin/business-units'),
      fetch('/api/admin/asset-types'),
      fetch('/api/alerts'),
      fetch('/api/telemetry/keys'),
    ]);

    if (cfgRes.ok) {
      const cfgData = await cfgRes.json();
      const map = Object.fromEntries((cfgData.configs || []).map((c) => [c.key, c.valueJson]));
      if (map.RISK_APPETITE) {
        document.getElementById('raMax').value = map.RISK_APPETITE.maxAcceptableResidualScore ?? 12;
        document.getElementById('raCritical').value = map.RISK_APPETITE.criticalThreshold ?? 16;
        document.getElementById('raBoard').value = map.RISK_APPETITE.escalateToBoardScore ?? 20;
      }
      if (map.FINANCIAL_DEFAULTS) {
        document.getElementById('finCurrency').value = map.FINANCIAL_DEFAULTS.defaultCurrency ?? 'SGD';
        document.getElementById('finRate').value = map.FINANCIAL_DEFAULTS.usdToSgdRate ?? 1.34;
        document.getElementById('finDiscount').value = map.FINANCIAL_DEFAULTS.npvDiscountRate ?? 0.08;
        document.getElementById('finHorizon').value = map.FINANCIAL_DEFAULTS.npvHorizonQuarters ?? 12;
      }
      if (map.GOVERNANCE_CADENCE) {
        document.getElementById('cadRoleDays').value = map.GOVERNANCE_CADENCE.roleReviewMaxAgeDays ?? 180;
        document.getElementById('cadDelta').value = map.GOVERNANCE_CADENCE.trajectoryDeltaThreshold ?? 0.25;
      }
      document.getElementById('allowSelfApprovalChk').checked = Boolean(map.allowSelfApproval);

      renderFrameCriteria(cfgData.criteria || []);
      renderAaefProfiles(cfgData.profiles || []);
    }

    if (aiRes.ok) {
      const { config } = await aiRes.json();
      document.getElementById('aiEnabled').checked = Boolean(config.enabled);
      document.getElementById('aiProvider').value = config.provider || 'OPENROUTER';
      document.getElementById('aiModel').value = config.model || '';
      document.getElementById('aiBaseUrl').value = config.baseUrl || '';
      document.getElementById('aiTemp').value = config.temperature ?? 0.2;
      document.getElementById('aiKeyStatus').textContent = config.hasApiKey
        ? `(Configured: ${config.maskedKey})`
        : '(Not configured)';
    }

    if (usrRes.ok) {
      const { users } = await usrRes.json();
      const tbody = document.getElementById('usersTableBody');
      if (!users || users.length === 0) {
        tbody.replaceChildren(emptyRow(5, 'No users found.'));
      } else {
        tbody.replaceChildren(
          ...users.map((u) => {
            const roleSel = el(
              'select',
              { className: 'px-2 py-1 border border-slate-300 rounded text-xs font-mono bg-white' },
              ['ASSET_OWNER', 'ASSESSOR', 'GOVERNANCE_OFFICE', 'ADMIN', 'EXECUTIVE', 'AUDITOR'].map((rc) =>
                el('option', { value: rc, textContent: rc })
              )
            );
            roleSel.value = u.role;
            roleSel.addEventListener('change', async () => {
              const nextRole = roleSel.value;
              const payload = { id: u.id, roleCode: nextRole };
              if (nextRole === 'ADMIN' || nextRole === 'GOVERNANCE_OFFICE') {
                const stepUp = promptStepUp(`promoting ${u.email} to ${nextRole}`);
                if (!stepUp) {
                  roleSel.value = u.role;
                  return;
                }
                Object.assign(payload, stepUp);
              }
              const res = await fetch('/api/admin/users', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
              });
              if (res.ok) {
                showToast(toastEl, 'User role updated.');
                loadAdminData();
              } else {
                const err = await res.json().catch(() => ({}));
                showToast(toastEl, err.error || 'Failed to update user role.', false);
                roleSel.value = u.role;
              }
            });

            const toggleBtn = el('button', {
              type: 'button',
              className: 'text-xs text-sky-700 hover:underline',
              textContent: u.isActive ? 'Disable' : 'Enable',
            });
            toggleBtn.addEventListener('click', async () => {
              const res = await fetch('/api/admin/users', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: u.id, isActive: !u.isActive }),
              });
              if (res.ok) {
                showToast(toastEl, 'User updated.');
                loadAdminData();
              } else {
                const err = await res.json().catch(() => ({}));
                showToast(toastEl, err.error || 'Failed to update user.', false);
              }
            });

            return el('tr', { className: 'hover:bg-slate-50' }, [
              el('td', { className: 'px-4 py-3 font-medium', textContent: u.name }),
              el('td', { className: 'px-4 py-3 text-slate-600', textContent: u.email }),
              el('td', { className: 'px-4 py-3' }, [roleSel]),
              el('td', { className: 'px-4 py-3' }, [
                el('span', {
                  className: `px-2 py-0.5 text-xs rounded ${u.isActive ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`,
                  textContent: u.isActive ? 'Active' : 'Disabled',
                }),
              ]),
              el('td', { className: 'px-4 py-3' }, [toggleBtn]),
            ]);
          })
        );
      }
    }

    if (buRes.ok) {
      const { businessUnits } = await buRes.json();
      renderBusinessUnits(businessUnits);
    }
    if (atRes.ok) {
      const { assetTypes } = await atRes.json();
      renderAssetTypes(assetTypes);
    }

    const alertsData = alRes.ok ? await alRes.json() : { rules: [] };
    const keysData = keyRes.ok ? await keyRes.json() : { keys: [] };
    renderIntegrations(alertsData, keysData);
  }

  document.getElementById('riskAppetiteForm').addEventListener('submit', (e) => {
    e.preventDefault();
    saveConfig('RISK_APPETITE', {
      maxAcceptableResidualScore: Number(document.getElementById('raMax').value),
      criticalThreshold: Number(document.getElementById('raCritical').value),
      escalateToBoardScore: Number(document.getElementById('raBoard').value),
    });
  });

  document.getElementById('financialForm').addEventListener('submit', (e) => {
    e.preventDefault();
    saveConfig('FINANCIAL_DEFAULTS', {
      defaultCurrency: document.getElementById('finCurrency').value,
      supportedCurrencies: ['SGD', 'USD'],
      usdToSgdRate: Number(document.getElementById('finRate').value),
      npvDiscountRate: Number(document.getElementById('finDiscount').value),
      npvHorizonQuarters: Number(document.getElementById('finHorizon').value),
    });
  });

  document.getElementById('cadenceForm').addEventListener('submit', (e) => {
    e.preventDefault();
    saveConfig('GOVERNANCE_CADENCE', {
      roleReviewMaxAgeDays: Number(document.getElementById('cadRoleDays').value),
      trajectoryDeltaThreshold: Number(document.getElementById('cadDelta').value),
    });
  });

  document.getElementById('selfApprovalForm').addEventListener('submit', (e) => {
    e.preventDefault();
    saveConfig('allowSelfApproval', document.getElementById('allowSelfApprovalChk').checked);
  });

  document.getElementById('createBuForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/admin/business-units', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: document.getElementById('buCode').value,
        name: document.getElementById('buName').value,
        country: document.getElementById('buCountry').value,
        headName: document.getElementById('buHead').value || null,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Business Unit added.');
      e.target.reset();
      loadAdminData();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to add Business Unit.', false);
    }
  });

  document.getElementById('createAssetTypeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/admin/asset-types', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: document.getElementById('atCode').value,
        label: document.getElementById('atLabel').value,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Asset type added.');
      e.target.reset();
      loadAdminData();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to add asset type.', false);
    }
  });

  document.getElementById('createUserForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const roleCode = document.getElementById('uRole').value;
    const payload = {
      name: document.getElementById('uName').value,
      email: document.getElementById('uEmail').value,
      password: document.getElementById('uPass').value,
      roleCode,
      businessUnitId: document.getElementById('uBu').value || null,
    };
    if (roleCode === 'ADMIN' || roleCode === 'GOVERNANCE_OFFICE') {
      const stepUp = promptStepUp(`creating ${roleCode} user`);
      if (!stepUp) return;
      Object.assign(payload, stepUp);
    }
    const res = await fetch('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      showToast(toastEl, 'User created.');
      e.target.reset();
      loadAdminData();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to create user.', false);
    }
  });

  document.getElementById('runDigestBtn').addEventListener('click', async () => {
    const res = await fetch('/api/alerts', { method: 'POST' });
    if (res.ok) {
      showToast(toastEl, 'Governance digest check completed.');
      loadAdminData();
    } else {
      showToast(toastEl, 'Failed to run digest check.', false);
    }
  });

  document.getElementById('adminCreateKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const assets = document.getElementById('akAssets').value.split(',').map((s) => s.trim()).filter(Boolean);
    const hasWildcard = assets.includes('*');
    const payload = {
      name: document.getElementById('akName').value,
      allowedAssetCodes: assets,
      allowAllAssets: hasWildcard,
      expiresInDays: Number(document.getElementById('akDays').value || 90),
    };
    if (hasWildcard) {
      const stepUp = promptStepUp('creating a wildcard telemetry key');
      if (!stepUp) return;
      Object.assign(payload, stepUp);
    }
    const res = await fetch('/api/telemetry/keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      const box = document.getElementById('adminNewKeyBox');
      box.textContent = `New Key (copy now — shown once): ${data.key?.rawKey || ''}`;
      box.classList.remove('hidden');
      e.target.reset();
      loadAdminData();
    } else {
      showToast(toastEl, data.error || 'Failed to create telemetry key.', false);
    }
  });

  document.getElementById('aiConfigForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const stepUp = promptStepUp('updating AI provider configuration');
    if (!stepUp) return;
    const res = await fetch('/api/ai/config', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled: document.getElementById('aiEnabled').checked,
        provider: document.getElementById('aiProvider').value,
        model: document.getElementById('aiModel').value,
        baseUrl: document.getElementById('aiBaseUrl').value,
        apiKey: document.getElementById('aiKey').value,
        temperature: Number(document.getElementById('aiTemp').value),
        ...stepUp,
      }),
    });
    if (res.ok) {
      showToast(toastEl, 'Saved BYO-AI provider settings.');
      loadAdminData();
    } else {
      const err = await res.json().catch(() => ({}));
      showToast(toastEl, err.error || 'Failed to save AI provider settings.', false);
    }
  });

  loadAdminData();
});
