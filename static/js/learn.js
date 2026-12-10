document.addEventListener('DOMContentLoaded', () => {
  const { el } = window.AegisDom;

  const root = document.getElementById('trainingPortalRoot');
  const userRole = root.dataset.userRole || 'EXECUTIVE';
  const isTrainerEligible = root.dataset.trainerEligible === 'true';

  const LABS = [
    {
      id: 'lab-1',
      number: 'Lab 01',
      title: 'Executive Command Centre & Board Pack Export',
      duration: '15 min',
      roles: ['EXECUTIVE', 'GOVERNANCE_OFFICE', 'ADMIN'],
      route: '/',
      routeLabel: 'Open Executive Dashboard',
      objective:
        'Review the AI portfolio posture, generate an AI Executive Briefing, and export a board-ready A4 PDF.',
      steps: [
        'Open the Executive Dashboard (/) and review the top portfolio KPIs (AI Portfolio, Avg FRAME Maturity, Risk-Adjusted ROI, Appetite & Actions).',
        'Click Generate Insight on the BYO-AI Governance Briefing card (requires a configured LLM in Admin Config).',
        'Click Export Board Pack (A4 PDF) to download a formal executive governance snapshot.',
      ],
      trainerCue:
        'Demonstrate how the A4 Board Pack PDF aggregates FRAME maturity, AAEF profiles, appetite breaches, and risk-adjusted ROI.',
    },
    {
      id: 'lab-2',
      number: 'Lab 02',
      title: 'Asset Onboarding, FRAME Maturity & AAEF Appraisals',
      duration: '25 min',
      roles: ['ASSET_OWNER', 'ASSESSOR', 'GOVERNANCE_OFFICE', 'ADMIN'],
      route: '/frame',
      routeLabel: 'Open FRAME Governance',
      objective:
        'Inspect an AI asset governance envelope and see how binary Boundary Adherence drives AAEF profiles.',
      steps: [
        'Open AI Asset Register (/assets) and inspect an autonomous agent (e.g. AI-001), noting its Owner, Overseer, and Autonomy Level.',
        'Open FRAME Governance (/frame) and review the 5-dimension maturity scores (Focus, Roles, Authority, Metrics, Evaluation).',
        'Check whether metrics are Activity-Only vs Outcome-Linked.',
        'Open AAEF Appraisals (/aaef) and verify how a Boundary Adherence failure immediately downgrades an agent to Restricted or Under Review.',
      ],
      trainerCue:
        'Emphasise that FRAME sets the enterprise envelope while AAEF evaluates individual agents inside that envelope.',
    },
    {
      id: 'lab-3',
      number: 'Lab 03',
      title: 'Risk Register, Regulatory Crosswalks & FinOps ROI',
      duration: '20 min',
      roles: ['GOVERNANCE_OFFICE', 'ASSESSOR', 'EXECUTIVE', 'AUDITOR', 'ADMIN'],
      route: '/risks',
      routeLabel: 'Open Risk & Controls',
      objective:
        'Evaluate residual risk against Risk Appetite and separate Measured vs Estimated/Assumed ROI.',
      steps: [
        'Open Risk & Controls (/risks) and inspect residual risk scores for risks breaching the configured appetite.',
        'Open Regulatory Readiness (/compliance) to review control coverage across IMDA, ISO/IEC 42001, NIST AI RMF, and the EU AI Act.',
        'Open ROI & Value (/roi) and compare Measured benefits (from verified actuals/telemetry) against Estimated and Assumed benefits.',
      ],
      trainerCue:
        'Highlight how separating Measured from Assumed benefits prevents inflated ROI claims in board reporting.',
    },
    {
      id: 'lab-4',
      number: 'Lab 04',
      title: 'Shadow AI Discovery & SASE / DNS Triage',
      duration: '20 min',
      roles: ['GOVERNANCE_OFFICE', 'ADMIN'],
      route: '/shadow-ai',
      routeLabel: 'Open Shadow AI',
      objective:
        'Review ingested SASE/DNS traffic to detect unregistered AI usage and sanction or block candidates.',
      steps: [
        'Open Shadow AI (/shadow-ai) from the sidebar.',
        'Review discovered AI services matched against the built-in 35+ AI provider catalogue, including request counts and source feeds.',
        'Practice triaging: click Sanction to approve a service, Block to flag prohibited traffic, or Dismiss.',
      ],
      trainerCue:
        'Explain that repeat traffic hitting a BLOCKED domain automatically escalates as a CRITICAL SHADOW_AI_DETECTED alert.',
    },
    {
      id: 'lab-5',
      number: 'Lab 05',
      title: 'Runtime Kill-Switch, AI-BOM, MCP / A2A & FinOps Caps',
      duration: '30 min',
      roles: ['ASSET_OWNER', 'GOVERNANCE_OFFICE', 'ADMIN'],
      route: '/assurance',
      routeLabel: 'Open Assurance & AI-BOM',
      objective:
        'Enforce runtime gates, review AI-BOM components, govern MCP tools & A2A hops, and inspect FinOps guardrails.',
      steps: [
        'Open Assurance & AI-BOM (/assurance) and inspect registered AI-BOM models, RAG data sources, and safety eval pass rates.',
        'Review MCP Server Policies (allowedTools) and A2A Peer Trust Links (maxHopDepth).',
        'In API & Integrations (/integrations), note how POST /api/telemetry/mcp-a2a flags out-of-scope tools or excessive hop depths as HIGH Boundary Breaches.',
      ],
      trainerCue:
        'Show GET /api/assets/AI-001/gate and explain how production orchestrators poll this before executing autonomous actions.',
    },
    {
      id: 'lab-6',
      number: 'Lab 06',
      title: 'BYO-AI Insights & Telegram / Webhook Alert Routing',
      duration: '20 min',
      roles: ['ADMIN', 'GOVERNANCE_OFFICE'],
      route: '/admin',
      routeLabel: 'Open Admin Config',
      objective:
        'Configure an LLM provider for AI Insights and route alerts to Slack, Teams, or Telegram.',
      steps: [
        'Open Admin Config (/admin) or API & Integrations (/integrations) and inspect alert rules such as SHADOW_AI_DETECTED and UNAPPROVED_MCP_OR_A2A.',
        'Note that each rule supports In-App Bell, Webhook (Slack / Teams), or Telegram Bot (Bot Token + Chat ID).',
        'Open Admin Config (/admin) -> AI Insights (BYO LLM), select OpenRouter, Gemini, Claude, OpenAI, or Custom OpenAI-Compatible, and save.',
      ],
      trainerCue:
        'Reassure security teams that API keys are encrypted server-side with AES-256-GCM, masked in the UI, and never sent to the browser.',
    },
  ];

  const QUIZ = [
    {
      id: 'q1',
      question: 'Which AAEF dimension is binary (pass/fail) and immediately downgrades an agent if breached?',
      options: [
        'Task Competence',
        'Boundary Adherence',
        'Collaboration Effectiveness',
        'Judgement Quality',
      ],
      correctIndex: 1,
      explanation: 'Boundary Adherence is binary; any breach downgrades the agent to Restricted or Under Review.',
    },
    {
      id: 'q2',
      question: 'What happens when an agent calls an MCP tool not listed in its approved allowedTools scope?',
      options: [
        'It is silently ignored',
        'It logs an UNAPPROVED trace, creates a HIGH Boundary Breach, restricts the gate, and fires an alert',
        'It deletes the asset from the register',
        'It only sends a weekly digest email',
      ],
      correctIndex: 1,
      explanation: 'POST /api/telemetry/mcp-a2a enforces MCP tool scopes and A2A hop limits in real time.',
    },
    {
      id: 'q3',
      question: 'Where do Administrators configure a Telegram Bot Token and Chat ID for governance alerts?',
      options: [
        'Shadow AI (/shadow-ai)',
        'API & Integrations (/integrations) or Admin Config (/admin) -> Alerts & Integrations',
        'ROI & Value (/roi)',
        'Audit Log (/audit)',
      ],
      correctIndex: 1,
      explanation: 'Both /integrations and /admin allow selecting Telegram Bot per alert rule.',
    },
    {
      id: 'q4',
      question: 'When a BLOCKED Shadow AI domain receives new SASE or DNS traffic, what alert severity is raised?',
      options: ['INFO', 'WARNING', 'CRITICAL', 'No alert is sent'],
      correctIndex: 2,
      explanation: 'Repeat traffic to a BLOCKED domain triggers a CRITICAL SHADOW_AI_DETECTED alert.',
    },
    {
      id: 'q5',
      question: 'Where are BYO-AI provider API keys stored when configured in Admin Config?',
      options: [
        'In browser localStorage',
        'Server-side in GovernanceConfig encrypted with AES-256-GCM (masked in the UI)',
        'In static image metadata',
        'In URL query parameters',
      ],
      correctIndex: 1,
      explanation: 'API keys remain encrypted server-side in PostgreSQL GovernanceConfig and are masked in UI responses.',
    },
  ];

  const STORAGE_KEY = 'aegis_training_progress_v1';
  let roleFilter = 'ALL';
  let trainerMode = false;
  let completedLabs = [];
  let answers = {};
  let quizSubmitted = false;

  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (Array.isArray(parsed)) completedLabs = parsed;
    }
  } catch {
    // Ignore storage read errors
  }

  function saveProgress() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(completedLabs));
    } catch {
      // Ignore storage write errors
    }
  }

  function toggleLab(labId) {
    if (completedLabs.includes(labId)) {
      completedLabs = completedLabs.filter((id) => id !== labId);
    } else {
      completedLabs = [...completedLabs, labId];
    }
    saveProgress();
    renderAll();
  }

  const progressTextEl = document.getElementById('learnProgressText');
  const progressBarEl = document.getElementById('learnProgressBar');
  const filterBarEl = document.getElementById('learnFilterBar');
  const trainerPanelEl = document.getElementById('trainerGuidePanel');
  const labsGridEl = document.getElementById('learnLabsGrid');
  const quizBodyEl = document.getElementById('learnQuizBody');
  const quizSubmitBtn = document.getElementById('quizSubmitBtn');
  const quizResetBtn = document.getElementById('quizResetBtn');
  const quizScoreBadge = document.getElementById('quizScoreBadge');

  function renderProgressAndFilters() {
    const pct = Math.round((completedLabs.length / LABS.length) * 100);
    progressTextEl.textContent = `Completed ${completedLabs.length} of ${LABS.length} hands-on labs (${pct}%)`;
    progressBarEl.style.width = `${pct}%`;

    const filters = [
      { id: 'ALL', label: 'All Labs (6)' },
      { id: 'MY_ROLE', label: `My Role (${userRole})` },
      { id: 'EXECUTIVE', label: 'Executive' },
      { id: 'GOVERNANCE_OFFICE', label: 'Governance' },
      { id: 'ASSET_OWNER', label: 'Engineering / Owner' },
      { id: 'ADMIN', label: 'Admin / SecOps' },
    ];

    const buttons = filters.map((btn) => {
      const active = roleFilter === btn.id;
      const b = el('button', {
        type: 'button',
        className: active
          ? 'rounded-md bg-sky-700 px-3 py-1.5 text-xs font-medium text-white'
          : 'rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50',
        textContent: btn.label,
      });
      b.addEventListener('click', () => {
        roleFilter = btn.id;
        renderAll();
      });
      return b;
    });

    if (isTrainerEligible) {
      const tb = el('button', {
        type: 'button',
        className: trainerMode
          ? 'rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white'
          : 'rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50',
        textContent: trainerMode ? 'Hide Trainer Guide' : 'Trainer Guide Mode',
      });
      tb.addEventListener('click', () => {
        trainerMode = !trainerMode;
        renderAll();
      });
      buttons.push(tb);
    }

    filterBarEl.replaceChildren(...buttons);
    if (trainerMode) {
      trainerPanelEl.classList.remove('hidden');
    } else {
      trainerPanelEl.classList.add('hidden');
    }
  }

  function renderLabs() {
    const visible =
      roleFilter === 'ALL'
        ? LABS
        : roleFilter === 'MY_ROLE'
          ? LABS.filter((l) => l.roles.includes(userRole))
          : LABS.filter((l) => l.roles.includes(roleFilter));

    labsGridEl.replaceChildren(
      ...visible.map((lab) => {
        const done = completedLabs.includes(lab.id);
        const toggleBtn = el('button', {
          type: 'button',
          className: done
            ? 'shrink-0 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800'
            : 'shrink-0 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50',
          textContent: done ? 'Completed' : 'Mark Complete',
        });
        toggleBtn.addEventListener('click', () => toggleLab(lab.id));

        const cardBody = [
          el(
            'ol',
            { className: 'list-decimal pl-5 space-y-1.5 text-xs text-slate-600' },
            lab.steps.map((s) => el('li', { className: 'leading-relaxed', textContent: s }))
          ),
        ];

        if (trainerMode) {
          cardBody.push(
            el('div', { className: 'rounded border border-sky-200 bg-sky-50 p-2.5 text-[11px] text-slate-700' }, [
              el('span', { className: 'font-semibold text-sky-800', textContent: 'Trainer Cue: ' }),
              document.createTextNode(lab.trainerCue),
            ])
          );
        }

        cardBody.push(
          el('div', { className: 'flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-100' }, [
            el(
              'div',
              { className: 'flex flex-wrap gap-1' },
              lab.roles.map((r) =>
                el('span', {
                  className: 'rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600',
                  textContent: r,
                })
              )
            ),
            el(
              'a',
              {
                href: lab.route,
                className: 'text-xs font-medium text-sky-700 hover:underline',
                textContent: `${lab.routeLabel} →`,
              }
            ),
          ])
        );

        return el(
          'div',
          {
            className: done
              ? 'rounded-lg border border-emerald-400 bg-white p-5 shadow-sm space-y-3'
              : 'rounded-lg border border-slate-200 bg-white p-5 shadow-sm space-y-3',
          },
          [
            el('div', { className: 'flex items-start justify-between gap-3' }, [
              el('div', {}, [
                el('div', { className: 'flex items-center gap-2 text-xs text-slate-500 mb-1' }, [
                  el('span', {
                    className: 'rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-[11px] font-semibold text-slate-700',
                    textContent: lab.number,
                  }),
                  el('span', { textContent: lab.duration }),
                ]),
                el('h3', { className: 'text-base font-semibold text-slate-900', textContent: lab.title }),
              ]),
              toggleBtn,
            ]),
            el('p', { className: 'text-xs text-slate-500', textContent: lab.objective }),
            el('div', { className: 'space-y-3' }, cardBody),
          ]
        );
      })
    );
  }

  function renderQuiz() {
    const score = QUIZ.reduce((sum, q) => (answers[q.id] === q.correctIndex ? sum + 1 : sum), 0);

    quizBodyEl.replaceChildren(
      ...QUIZ.map((q, qIdx) => {
        const optionNodes = q.options.map((opt, oIdx) => {
          const selected = answers[q.id] === oIdx;
          const isCorrect = q.correctIndex === oIdx;
          let cls = 'flex items-center gap-2 rounded border p-2.5 cursor-pointer text-slate-700 ';
          if (quizSubmitted && selected && isCorrect) cls += 'border-emerald-500 bg-emerald-50';
          else if (quizSubmitted && selected && !isCorrect) cls += 'border-red-500 bg-red-50';
          else if (quizSubmitted && isCorrect) cls += 'border-emerald-300 bg-emerald-50/40';
          else cls += 'border-slate-200 hover:bg-slate-50';

          const radio = el('input', {
            type: 'radio',
            name: q.id,
          });
          radio.checked = selected;
          radio.addEventListener('change', () => {
            answers[q.id] = oIdx;
          });

          return el('label', { className: cls }, [radio, el('span', { textContent: opt })]);
        });

        const children = [
          el('div', { className: 'font-semibold text-sm text-slate-900', textContent: `${qIdx + 1}. ${q.question}` }),
          el('div', { className: 'grid grid-cols-1 gap-2 sm:grid-cols-2' }, optionNodes),
        ];

        if (quizSubmitted) {
          children.push(
            el('div', { className: 'text-[11px] text-slate-600' }, [
              el('span', { className: 'font-semibold', textContent: 'Explanation: ' }),
              document.createTextNode(q.explanation),
            ])
          );
        }

        return el('div', { className: 'space-y-2 border-b border-slate-100 pb-4 last:border-b-0 last:pb-0' }, children);
      })
    );

    if (quizSubmitted) {
      quizResetBtn.classList.remove('hidden');
      quizScoreBadge.classList.remove('hidden');
      quizScoreBadge.className =
        score >= 4
          ? 'rounded px-2.5 py-1 text-xs font-semibold bg-emerald-100 text-emerald-800'
          : 'rounded px-2.5 py-1 text-xs font-semibold bg-amber-100 text-amber-800';
      quizScoreBadge.textContent = `Score: ${score} / ${QUIZ.length}`;
    } else {
      quizResetBtn.classList.add('hidden');
      quizScoreBadge.classList.add('hidden');
    }
  }

  quizSubmitBtn.addEventListener('click', () => {
    quizSubmitted = true;
    renderQuiz();
  });

  quizResetBtn.addEventListener('click', () => {
    quizSubmitted = false;
    answers = {};
    renderQuiz();
  });

  function renderAll() {
    renderProgressAndFilters();
    renderLabs();
    renderQuiz();
  }

  renderAll();
});
