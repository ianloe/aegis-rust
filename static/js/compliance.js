document.addEventListener('DOMContentLoaded', async () => {
  const { el, emptyRow } = window.AegisDom;

  const STATUS_META = {
    COVERED: { label: 'Covered & Effective', cls: 'bg-emerald-100 text-emerald-800' },
    PARTIAL_OR_UNTESTED: { label: 'Mapped (Untested / Partial)', cls: 'bg-amber-100 text-amber-800' },
    GAP_INEFFECTIVE: { label: 'Gap: Ineffective Control', cls: 'bg-red-100 text-red-800' },
    GAP_UNMAPPED: { label: 'Gap: Unmapped', cls: 'bg-red-100 text-red-800' },
  };

  let frameworks = [];
  let selectedCode = 'ALL';
  let statusFilter = 'ALL';

  const fwCardsEl = document.getElementById('fwCards');
  const fwSelectEl = document.getElementById('compFwSelect');
  const statusSelectEl = document.getElementById('compStatusSelect');
  const bodyEl = document.getElementById('compFrameworksBody');
  const exportBtn = document.getElementById('compExportCsvBtn');

  function computePosture(mappedControls) {
    if (!mappedControls || mappedControls.length === 0) return 'GAP_UNMAPPED';
    if (mappedControls.some((c) => c.effectiveness === 'EFFECTIVE')) return 'COVERED';
    if (mappedControls.some((c) => c.effectiveness === 'INEFFECTIVE')) return 'GAP_INEFFECTIVE';
    return 'PARTIAL_OR_UNTESTED';
  }

  function renderCards() {
    fwCardsEl.replaceChildren(
      ...frameworks.map((fw) => {
        const active = selectedCode === fw.code;
        const btn = el(
          'button',
          {
            type: 'button',
            className: active
              ? 'text-left rounded-lg border-2 border-sky-700 bg-sky-50/50 p-4 transition-colors shadow-sm'
              : 'text-left rounded-lg border border-slate-200 bg-white p-4 hover:bg-slate-50 transition-colors shadow-sm',
          },
          [
            el('div', { className: 'flex items-center justify-between gap-2' }, [
              el('span', { className: 'text-xs font-semibold text-slate-900', textContent: fw.name }),
              el('span', {
                className: 'rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-[10px] font-mono text-slate-600',
                textContent: fw.version || fw.code,
              }),
            ]),
            el('div', { className: 'mt-2 flex items-baseline justify-between' }, [
              el('span', { className: 'text-xl font-bold text-slate-900', textContent: `${fw.coveragePct}%` }),
              el('span', {
                className: 'text-[11px] text-slate-500',
                textContent: `${fw.mappedRequirements}/${fw.totalRequirements} mapped · ${fw.effectivePct}% effective`,
              }),
            ]),
          ]
        );
        btn.addEventListener('click', () => {
          selectedCode = fw.code;
          fwSelectEl.value = fw.code;
          renderAll();
        });
        return btn;
      })
    );
  }

  function renderTable() {
    const active = selectedCode === 'ALL' ? frameworks : frameworks.filter((f) => f.code === selectedCode);
    if (active.length === 0) {
      bodyEl.replaceChildren(el('p', { className: 'text-xs text-slate-500', textContent: 'No frameworks loaded.' }));
      return;
    }

    bodyEl.replaceChildren(
      ...active.map((fw) => {
        const filteredReqs = fw.requirements.filter((r) => statusFilter === 'ALL' || r.status === statusFilter);
        const rows =
          filteredReqs.length === 0
            ? [emptyRow(4, 'No requirements match this filter.')]
            : filteredReqs.map((req) => {
                const meta = STATUS_META[req.status] || STATUS_META.GAP_UNMAPPED;
                const ctrlCell =
                  req.controls.length === 0
                    ? el('span', { className: 'text-red-600 font-medium', textContent: 'No control mapped' })
                    : el(
                        'div',
                        { className: 'space-y-1' },
                        req.controls.map((c) => {
                          const effCls =
                            c.effectiveness === 'EFFECTIVE'
                              ? 'bg-emerald-100 text-emerald-800'
                              : c.effectiveness === 'INEFFECTIVE'
                                ? 'bg-red-100 text-red-800'
                                : 'bg-amber-100 text-amber-800';
                          return el('div', { className: 'flex flex-wrap items-center gap-1.5' }, [
                            el('span', {
                              className: 'rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px]',
                              textContent: c.controlCode,
                            }),
                            el('span', { textContent: c.controlTitle }),
                            el('span', { className: `rounded px-1.5 py-0.5 text-[10px] font-semibold ${effCls}`, textContent: c.effectiveness }),
                          ]);
                        })
                      );

                return el('tr', { className: 'border-b border-slate-100 last:border-0 align-top' }, [
                  el('td', { className: 'py-2.5 px-3 font-mono font-medium whitespace-nowrap text-slate-800', textContent: req.code }),
                  el('td', { className: 'py-2.5 px-3' }, [
                    el('div', { className: 'font-medium text-slate-900', textContent: req.title }),
                    el('div', { className: 'text-[11px] text-slate-500 mt-0.5', textContent: req.description }),
                  ]),
                  el('td', { className: 'py-2.5 px-3 whitespace-nowrap' }, [
                    el('span', { className: `rounded px-2 py-0.5 text-[11px] font-semibold ${meta.cls}`, textContent: meta.label }),
                  ]),
                  el('td', { className: 'py-2.5 px-3' }, [ctrlCell]),
                ]);
              });

        return el('div', { className: 'space-y-3' }, [
          el('div', { className: 'border-b border-slate-200 pb-2' }, [
            el('h3', {
              className: 'text-sm font-semibold text-slate-900',
              textContent: `${fw.name}${fw.version ? ` (${fw.version})` : ''}`,
            }),
            el('p', {
              className: 'text-xs text-slate-500',
              textContent: `${fw.mappedRequirements} of ${fw.totalRequirements} requirements mapped (${fw.coveragePct}%), ${fw.effectiveRequirements} verified effective (${fw.effectivePct}%).`,
            }),
          ]),
          el('div', { className: 'overflow-x-auto' }, [
            el('table', { className: 'w-full text-xs text-left border-collapse' }, [
              el('thead', {}, [
                el('tr', { className: 'border-b border-slate-200 bg-slate-50 text-slate-500 uppercase' }, [
                  el('th', { className: 'py-2 px-3 font-medium', textContent: 'Req Code' }),
                  el('th', { className: 'py-2 px-3 font-medium', textContent: 'Requirement' }),
                  el('th', { className: 'py-2 px-3 font-medium', textContent: 'Posture' }),
                  el('th', { className: 'py-2 px-3 font-medium', textContent: 'Mapped Controls & Effectiveness' }),
                ]),
              ]),
              el('tbody', {}, rows),
            ]),
          ]),
        ]);
      })
    );
  }

  function renderAll() {
    renderCards();
    renderTable();
  }

  function csvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  }

  exportBtn.addEventListener('click', () => {
    const active = selectedCode === 'ALL' ? frameworks : frameworks.filter((f) => f.code === selectedCode);
    const lines = ['Framework,ReqCode,Requirement,Posture,MappedControls'];
    for (const fw of active) {
      for (const req of fw.requirements) {
        if (statusFilter !== 'ALL' && req.status !== statusFilter) continue;
        const ctrls = req.controls.map((c) => `${c.controlCode} (${c.effectiveness})`).join('; ');
        lines.push([fw.name, req.code, req.title, req.status, ctrls].map(csvCell).join(','));
      }
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-compliance-${selectedCode.toLowerCase()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });

  fwSelectEl.addEventListener('change', (e) => {
    selectedCode = e.target.value;
    renderAll();
  });
  statusSelectEl.addEventListener('change', (e) => {
    statusFilter = e.target.value;
    renderAll();
  });

  const res = await fetch('/api/compliance');
  if (!res.ok) return;
  const data = await res.json();

  const rawFws = data.frameworks || [];
  const rawReqs = data.requirements || [];
  const rawMaps = data.mappings || [];

  frameworks = rawFws.map((fw) => {
    const reqs = rawReqs
      .filter((r) => r.frameworkId === fw.id)
      .map((r) => {
        const ctrls = rawMaps.filter((m) => m.requirementId === r.id);
        return {
          ...r,
          controls: ctrls,
          status: computePosture(ctrls),
        };
      });
    const total = reqs.length;
    const mapped = reqs.filter((r) => r.controls.length > 0).length;
    const effective = reqs.filter((r) => r.status === 'COVERED').length;
    return {
      ...fw,
      requirements: reqs,
      totalRequirements: total,
      mappedRequirements: mapped,
      effectiveRequirements: effective,
      coveragePct: total ? Math.round((mapped / total) * 100) : 0,
      effectivePct: total ? Math.round((effective / total) * 100) : 0,
    };
  });

  if (frameworks.length > 0) {
    selectedCode = frameworks[0].code;
  }
  fwSelectEl.replaceChildren(
    el('option', { value: 'ALL', textContent: 'All Frameworks' }),
    ...frameworks.map((fw) => el('option', { value: fw.code, textContent: fw.name }))
  );
  fwSelectEl.value = selectedCode;

  renderAll();
});
