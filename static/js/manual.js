document.addEventListener('DOMContentLoaded', () => {
  const { el } = window.AegisDom;

  const SECTIONS = [
    {
      id: 'getting-started',
      number: '01',
      title: 'Getting Started & Role-Based Access',
      audience: 'All Users',
      route: '/',
      summary:
        'Aegis organises all governance around a central AI Asset Register, using FRAME as the enterprise governance envelope and AAEF as the agent-level evaluation discipline inside it.',
      steps: [
        'Sign in at /login using your assigned email and password (or Passkey when registered in Security Settings).',
        'Roles fall into three access tiers: Administrator (full system configuration and user management), Editors (AI Governance Office, Asset Owner, Assessor), and Viewers (Executive and Auditor, read-only).',
        'Every write action (create, update, approval, sign-off, or deletion) is recorded in the immutable hash-chained Audit Log with before-and-after values.',
      ],
      notes: [
        'Multi-factor authentication (TOTP with QR code) and WebAuthn Passkeys can be configured on /security.',
      ],
    },
    {
      id: 'executive-dashboard',
      number: '02',
      title: 'Executive Dashboard & A4 Board Pack',
      audience: 'Executives, Governance Office, Auditors',
      route: '/',
      summary:
        'Provides a single-page portfolio view of AI assets, average FRAME maturity, AAEF profile distribution, top risks versus appetite, portfolio ROI, overdue actions, and recent incidents.',
      steps: [
        'Inspect the top KPI tiles: AI Portfolio, Avg FRAME Maturity, Risk-Adjusted ROI, and Appetite & Actions.',
        'Use Portfolio Quick Links to drill down directly to Assets, FRAME Assessments, AAEF Appraisals, Risk Register, AI-BOM & MCP/A2A, and Shadow AI Discovery.',
        'Click Export Board Pack (A4 PDF) to generate a dated, print-ready executive summary in British English.',
      ],
    },
    {
      id: 'governance-queue',
      number: '03',
      title: 'My Governance Queue & Stage-Gate Approvals',
      audience: 'Asset Owners, Assessors, Governance Office',
      route: '/queue',
      summary:
        'Your personal governance inbox showing pending lifecycle stage-gate approvals, open actions assigned to you, pending AAEF sign-offs, overdue risk reviews, and assets with lapsed role reviews.',
      steps: [
        'Open My Governance Queue from the sidebar to review items requiring your attention.',
        'To promote an AI asset (for example from Pilot to Production, or to Autonomous execution), open the asset detail page and submit a Lifecycle Stage-Gate Request.',
        'Aegis automatically evaluates readiness checks (Accountable Owner & Overseer, Authority Matrix, FRAME maturity, Risk Appetite, and AAEF Operational status) and attaches a readiness snapshot.',
        'AI Governance Office or Administrators can Approve or Reject the promotion with decision notes. Approval atomically updates the asset lifecycle stage and autonomy level.',
      ],
    },
    {
      id: 'asset-register',
      number: '04',
      title: 'AI Asset Register',
      audience: 'Asset Owners, Governance Office, Assessors',
      route: '/assets',
      summary:
        'The central register of every AI system, copilot, RAG assistant, model, autonomous agent, or vendor AI feature across the organisation.',
      steps: [
        'Click Register AI Asset to add a new asset with its Business Unit, Country, Accountable Owner, Human Overseer, Escalation Path, Lifecycle Stage, Autonomy Level, Data Sensitivity, and Sourcing Type.',
        'Tick This asset is an AI Agent to enrol the asset in AAEF 30-day, 90-day, and ongoing appraisal cycles.',
        'Use Import CSV and Export CSV for bulk updates; CSV exports automatically neutralise spreadsheet formula injection.',
        'Click any asset to open its Asset Detail Hub, which displays the FRAME governance envelope wrapping the asset inner AAEF agent evaluation.',
      ],
    },
    {
      id: 'frame-governance',
      number: '05',
      title: 'FRAME Governance Assessment',
      audience: 'Assessors, Asset Owners, Governance Office',
      route: '/frame',
      summary:
        'Captures each AI asset governance maturity across five dimensions: Focus, Roles, Authority, Metrics, and Evaluation.',
      steps: [
        'Select an asset and score each criterion from 0 to 4 with written rationale and attached evidence.',
        'Review the Portfolio Heatmap to compare maturity across all assets and dimensions.',
        'Use the Authority Matrix to define and version what the asset may do autonomously, what requires human confirmation, and what is strictly out of scope.',
        'Verify named accountable owners, human overseers, and escalation paths; assets with missing or lapsed reviews are flagged automatically.',
        'Always pair Activity Metrics (usage, volume) with Outcome Metrics (business result); Aegis warns whenever an asset only reports activity.',
      ],
    },
    {
      id: 'aaef-appraisals',
      number: '06',
      title: 'AAEF Agent Appraisal & Boundary Breaches',
      audience: 'Assessors, Governance Office',
      route: '/aaef',
      summary:
        'Evaluates AI agents as workforce members across Task Competence, Judgement Quality, Boundary Adherence (binary), Collaboration Effectiveness, and Improvement Trajectory.',
      steps: [
        'Monitor the Appraisal Scheduler for upcoming, due, and overdue 30-day, 90-day, and ongoing quarterly/biannual reviews.',
        'Run an appraisal by scoring Task Competence, Judgement Quality, and Collaboration Effectiveness (0 to 4) and recording whether Boundary Adherence passed or failed.',
        'Aegis computes Improvement Trajectory (Improving, Stable, or Degrading) from prior appraisals and assigns a Performance Profile (Operational, Developing, Restricted, or Under Review) with a transparent rule trace.',
        'Log any Boundary Breach with date, severity, authority rule breached, and remediation. Logging a breach automatically re-evaluates the agent Performance Profile and prompts the required governance consequence.',
        'AI Governance Office users record formal sign-off on the appraisal.',
      ],
    },
    {
      id: 'risk-controls',
      number: '07',
      title: 'Risk Register, Controls, Crosswalk & Incidents',
      audience: 'Risk Owners, Assessors, Governance Office',
      route: '/risks',
      summary:
        'Manages AI risks, inherent versus residual 5x5 heat maps, risk appetite thresholds, control effectiveness testing, multi-framework crosswalks, and AI incidents.',
      steps: [
        'Log risks linked to an AI asset and FRAME dimension with inherent and residual Likelihood and Impact (1 to 5), owner, and treatment (Mitigate, Accept, Transfer, Avoid).',
        'Inspect the 5x5 Heat Map to compare inherent versus residual risk and identify any Risk Appetite breaches.',
        'Record control effectiveness tests in the Control Library and link controls to FRAME, AAEF, ISO/IEC 42001, EU AI Act, NIST AI RMF, COSO, and Singapore MAS guidelines.',
        'Log AI incidents and near misses with root cause, lessons learned, and linked remediation actions.',
      ],
    },
    {
      id: 'regulatory-readiness',
      number: '08',
      title: 'Regulatory Readiness & Crosswalk Gap Analysis',
      audience: 'Governance Office, Auditors, Executives',
      route: '/compliance',
      summary:
        'Aggregates framework requirements, mapped controls, effectiveness test results, and evidence counts into a live compliance posture dashboard.',
      steps: [
        'Review framework cards (ISO/IEC 42001, EU AI Act, NIST AI RMF, Singapore MAS, IMDA) to inspect requirement-by-requirement coverage.',
        'Filter by posture status (Unmapped Gaps, Ineffective Controls, Untested/Partial, or Covered & Effective) to prioritise remediation.',
        'Export regulator-ready or auditor-ready traceability matrices from the compliance API.',
      ],
    },
    {
      id: 'vendor-due-diligence',
      number: '09',
      title: 'Vendor & Third-Party AI Due Diligence',
      audience: 'Asset Owners, Governance Office',
      route: '/vendors',
      summary:
        'Tracks external model governance for all Vendor-sourced AI assets, including data residency, zero-data-retention guarantees, sub-processors, and exit portability.',
      steps: [
        'Open Vendor Due Diligence to view all Vendor-sourced AI assets and their review status.',
        'Record the vendor model card URL, data residency region, contractual Zero Data Retention status, sub-processors, renewal date, and exit plan.',
      ],
    },
    {
      id: 'roi-value',
      number: '10',
      title: 'ROI, Value-at-Risk & Pluggable Value Models',
      audience: 'Asset Owners, Executives, Governance Office',
      route: '/roi',
      summary:
        'Tracks TCO, Net Benefit, ROI %, Payback Period, NPV, Cost per Outcome, and Risk-Adjusted Return in SGD (default) or USD, visibly distinguishing Measured from Estimated and Assumed value.',
      steps: [
        'Switch reporting currency between SGD (default) and USD at the top of the ROI & Value view.',
        'Log Cost Items (build, licence, inference and compute, people, change management, governance) and Benefit Items with a confidence rating (Measured, Estimated, or Assumed).',
        'Inspect Value-at-Risk to see how open residual risks from the Risk Register adjust net return.',
      ],
    },
    {
      id: 'evidence-audit',
      number: '11',
      title: 'Evidence Store, Actions & Immutable Audit Log',
      audience: 'All Users (Audit Log: Admin, Governance Office, Auditor)',
      route: '/evidence',
      summary:
        'Centralises uploaded evidence files (verified by magic-byte sniffing and SHA-256 integrity hashing), external links, remediation actions, and the tamper-evident audit trail.',
      steps: [
        'Upload supporting files or attach verified HTTPS URLs to any asset, assessment, risk, control, or incident from Evidence & Actions.',
        'Track action items by owner, due date, and status; overdue actions surface in My Governance Queue and the Executive Dashboard.',
        'Auditors and Governance Office users can inspect the full Audit Log (/audit) to verify who changed what, when, and the exact before/after state.',
      ],
    },
    {
      id: 'admin-integrations',
      number: '12',
      title: 'Administration, Business Units & API / Integrations',
      audience: 'Administrators, Governance Office',
      route: '/admin',
      summary:
        'Provides non-technical forms to configure Risk Appetite, Financial Defaults, FRAME rubrics, AAEF profile rules, Business Units, Users & Roles, Telemetry API keys, and Webhooks.',
      steps: [
        'In Admin Config (/admin), use Parameters & Appetite to adjust Risk Appetite thresholds, SGD/USD rate, NPV discount rate, and cadence thresholds without touching JSON or code.',
        'Use Business Units to add or manage organisational units, and Users & Roles to manage Administrators, Editors, or Viewers.',
        'In API & Integrations (/integrations), generate least-privilege Bearer tokens (aegis_..., stored as SHA-256 hashes) scoped to specific assets and capabilities (telemetry:ingest, telemetry:pydantic, telemetry:mcp_a2a, discovery:ingest, gate:read).',
        'Configure Automated Governance Alerts across In-App Bell, Webhook (Slack / Microsoft Teams), or Telegram Bot (Bot Token + Chat ID).',
      ],
    },
    {
      id: 'shadow-ai',
      number: '13',
      title: 'Shadow AI Discovery & Visibility (SASE, DNS & IdP Feeds)',
      audience: 'Governance Office, Security, Administrators',
      route: '/shadow-ai',
      summary:
        'Detects and tracks unregistered AI services across your organisation by ingesting aggregated network and identity telemetry (SASE/SWG, DNS resolver logs, IdP/OAuth grants, Cloud, and Expense feeds).',
      steps: [
        '1. Forward aggregated AI domain hits to POST /api/discovery/ingest with a Bearer aegis_... token carrying the discovery:ingest scope.',
        '2. Aegis normalises hostnames and matches them against a built-in catalogue of 35+ AI providers (ChatGPT, OpenAI API, Claude, Anthropic, Gemini, Perplexity, Groq, Cursor, Copilot, Logfire, LangSmith, etc.).',
        '3. Deduplication & Alerting: Aegis deduplicates records by (domain, businessUnit, source), incrementing requestCount and bytesUploaded. When a new unregistered domain is discovered or traffic hits a BLOCKED domain, Aegis dispatches a SHADOW_AI_DETECTED alert.',
        '4. Open Shadow AI (/shadow-ai) to Sanction, Block, or Dismiss candidates.',
      ],
    },
    {
      id: 'assurance-suite',
      number: '14',
      title: 'Assurance, Runtime Kill-Switch, AI-BOM & MCP / A2A Telemetry',
      audience: 'Governance Office, Assessors, Asset Owners, Engineering, Administrators',
      route: '/assurance',
      summary:
        'Bridges governance policy and live agent execution: enforces runtime circuit-breakers, maintains an AI Bill of Materials (AI-BOM), validates MCP tool scopes and A2A agent-to-agent delegations in real time, and tracks RAG data lineage, red-team evals, policy exceptions, and FinOps caps.',
      steps: [
        '1. Runtime Kill-Switch (GET / PATCH /api/assets/{id}/gate): Production agents poll GET /api/assets/AI-001/gate (with Bearer aegis_...) before executing high-risk autonomous actions. CRITICAL telemetry breaches automatically flip the gate to SUSPENDED.',
        '2. AI-BOM & RAG Data Lineage: Track approved foundation models, system prompts, MCP servers, tools, guardrails, Vector DBs, and PII sensitivity classifications.',
        '3. MCP Telemetry (Agent -> Tools): Stream tool calls to POST /api/telemetry/mcp-a2a; Aegis verifies server approval and allowedTools.',
        '4. A2A Telemetry (Agent -> Agent): Enforce approved peer links and maxHopDepth to prevent confused-deputy chains.',
        '5. Automatic Policy Enforcement: Unapproved MCP/A2A calls log an UNAPPROVED trace, create a HIGH Boundary Breach, restrict the runtime gate, write an immutable audit log entry, and fire an UNAPPROVED_MCP_OR_A2A alert.',
      ],
    },
    {
      id: 'ai-insights',
      number: '15',
      title: 'AI Insights (Bring Your Own LLM)',
      audience: 'Executives, Governance Office, Security, Administrators',
      route: '/admin',
      summary:
        'Connects your own LLM provider in Admin Config so leaders and governance teams can generate formatted, on-demand executive briefings directly inside Aegis.',
      steps: [
        '1. Supported Providers: In Admin Config (/admin) -> AI Insights (BYO LLM), choose OpenRouter, Google Gemini, Anthropic Claude, OpenAI, or Custom OpenAI-Compatible (e.g. Ollama, vLLM, LiteLLM).',
        '2. Security & Key Handling: API keys are encrypted at rest with AES-256-GCM, masked in the UI (****abcd), never exposed to the browser, and custom base URLs are protected against SSRF via DNS-pinned validation.',
        '3. Rate-Limited & Audited: On the Executive Dashboard (/), click Generate Insight to produce an executive briefing; every generation is rate-limited and audited under AI_INSIGHT_GENERATED.',
      ],
    },
  ];

  const searchInput = document.getElementById('manualSearchInput');
  const printBtn = document.getElementById('manualPrintBtn');
  const tocEl = document.getElementById('manualToc');
  const sectionsEl = document.getElementById('manualSections');

  printBtn.addEventListener('click', () => window.print());

  function render(query) {
    const q = (query || '').trim().toLowerCase();
    const filtered = !q
      ? SECTIONS
      : SECTIONS.filter(
          (s) =>
            s.title.toLowerCase().includes(q) ||
            s.summary.toLowerCase().includes(q) ||
            s.audience.toLowerCase().includes(q) ||
            s.steps.some((st) => st.toLowerCase().includes(q)) ||
            (s.notes || []).some((n) => n.toLowerCase().includes(q))
        );

    tocEl.replaceChildren(
      ...filtered.map((s) =>
        el(
          'a',
          {
            href: `#${s.id}`,
            className:
              'rounded border border-slate-200 px-2.5 py-1.5 hover:bg-slate-50 flex items-center gap-2 text-slate-700',
          },
          [
            el('span', { className: 'font-mono text-slate-400', textContent: s.number }),
            el('span', { className: 'font-medium truncate', textContent: s.title }),
          ]
        )
      )
    );

    if (filtered.length === 0) {
      sectionsEl.replaceChildren(
        el('div', { className: 'rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-500' }, [
          document.createTextNode(`No manual sections match "${query}".`),
        ])
      );
      return;
    }

    sectionsEl.replaceChildren(
      ...filtered.map((s) => {
        const headerChildren = [
          el('div', {}, [
            el('div', { className: 'flex flex-wrap items-center gap-2 mb-1.5' }, [
              el('span', {
                className: 'rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-[11px] font-semibold text-slate-700',
                textContent: `Section ${s.number}`,
              }),
              el('span', {
                className: 'rounded bg-sky-50 border border-sky-200 px-2 py-0.5 text-[11px] font-medium text-sky-800',
                textContent: s.audience,
              }),
            ]),
            el('h3', { className: 'text-base font-semibold text-slate-900', textContent: s.title }),
            el('p', { className: 'text-xs text-slate-500 mt-1', textContent: s.summary }),
          ]),
        ];

        if (s.route) {
          headerChildren.push(
            el(
              'a',
              {
                href: s.route,
                className:
                  'print:hidden shrink-0 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50',
                textContent: 'Open Module',
              }
            )
          );
        }

        const bodyChildren = [
          el(
            'ol',
            { className: 'list-decimal list-inside space-y-1.5 text-xs leading-relaxed text-slate-700' },
            s.steps.map((step) => el('li', { textContent: step }))
          ),
        ];

        if (s.notes && s.notes.length > 0) {
          bodyChildren.push(
            el(
              'div',
              { className: 'rounded-md border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600 space-y-1' },
              s.notes.map((n) => el('p', { textContent: n }))
            )
          );
        }

        return el('section', { id: s.id, className: 'scroll-mt-6 rounded-lg border border-slate-200 bg-white p-5 shadow-sm space-y-3' }, [
          el('div', { className: 'flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-3' }, headerChildren),
          el('div', { className: 'space-y-3' }, bodyChildren),
        ]);
      })
    );
  }

  searchInput.addEventListener('input', (e) => render(e.target.value));
  render('');
});
