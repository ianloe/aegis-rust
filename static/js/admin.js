document.addEventListener('DOMContentLoaded', () => {
  const { el, emptyRow, showToast } = window.AegisDom;
  const toastEl = document.getElementById('adminToast');

  function showTab(name) {
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
    document.getElementById(`tab-${name}`).classList.remove('hidden');
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.remove('border-sky-700', 'text-sky-700');
      b.classList.add('border-transparent', 'text-slate-600');
    });
    const btn = document.getElementById(`tab-btn-${name}`);
    btn.classList.add('border-sky-700', 'text-sky-700');
    btn.classList.remove('border-transparent', 'text-slate-600');
  }

  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => showTab(btn.dataset.tab));
  });

  async function loadAdminData() {
    const [cfgRes, aiRes, usrRes, buRes] = await Promise.all([
      fetch('/api/admin/config'),
      fetch('/api/ai/config'),
      fetch('/api/admin/users'),
      fetch('/api/admin/business-units'),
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

      const profilesEl = document.getElementById('profilesList');
      profilesEl.replaceChildren(
        ...(cfgData.profiles || []).map((p) =>
          el('div', { className: 'p-4 border border-slate-200 rounded-md' }, [
            el('div', { className: 'flex items-center justify-between mb-1' }, [
              el('span', { className: 'font-semibold text-slate-800', textContent: p.name }),
              el('span', { className: 'text-xs font-mono px-2 py-0.5 rounded bg-slate-100', textContent: p.code }),
            ]),
            el('p', { className: 'text-xs text-slate-600 mb-2', textContent: p.governanceConsequence }),
            el('div', {
              className: 'text-xs text-slate-500',
              textContent: `Min Avg: ${p.ruleConfigJson?.minAvgScore ?? 0} | Min Dim: ${p.ruleConfigJson?.minDimensionScore ?? 0} | Max Breaches: ${p.ruleConfigJson?.maxOpenBreaches ?? 0}`,
            }),
          ])
        )
      );

      const criteriaEl = document.getElementById('criteriaList');
      criteriaEl.replaceChildren(
        ...(cfgData.criteria || []).map((c) =>
          el('div', { className: 'p-3 border border-slate-200 rounded-md flex items-center justify-between' }, [
            el('div', {}, [
              el('span', { className: 'text-xs font-semibold px-2 py-0.5 rounded bg-sky-50 text-sky-800 mr-2', textContent: c.dimension }),
              el('span', { className: 'font-medium text-slate-800 text-sm', textContent: `${c.code}: ${c.title}` }),
            ]),
          ])
        )
      );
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
            const toggleBtn = el('button', {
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
              el('td', { className: 'px-4 py-3 text-xs font-mono', textContent: u.role }),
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
      const tbody = document.getElementById('buTableBody');
      tbody.replaceChildren(
        ...(businessUnits || []).map((b) =>
          el('tr', { className: 'hover:bg-slate-50' }, [
            el('td', { className: 'px-4 py-3 font-mono text-xs', textContent: b.code }),
            el('td', { className: 'px-4 py-3 font-medium', textContent: b.name }),
            el('td', { className: 'px-4 py-3 text-slate-600', textContent: b.country }),
            el('td', { className: 'px-4 py-3 text-slate-600', textContent: b.headName || '-' }),
          ])
        )
      );
    }
  }

  async function saveConfig(key, valueJson) {
    const res = await fetch('/api/admin/config', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, valueJson }),
    });
    if (res.ok) showToast(toastEl, `Saved ${key} configuration.`);
    else showToast(toastEl, 'Failed to save configuration.', false);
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

  document.getElementById('aiConfigForm').addEventListener('submit', async (e) => {
    e.preventDefault();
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

  document.getElementById('createUserForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: document.getElementById('uName').value,
        email: document.getElementById('uEmail').value,
        password: document.getElementById('uPass').value,
        roleCode: document.getElementById('uRole').value,
      }),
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
      showToast(toastEl, 'Failed to add Business Unit.', false);
    }
  });

  loadAdminData();
});
