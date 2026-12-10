use serde::{Deserialize, Serialize};

macro_rules! pg_enum {
    ($name:ident { $($variant:ident => $str_val:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
        #[sqlx(type_name = "text", rename_all = "SCREAMING_SNAKE_CASE")]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum $name {
            $($variant,)+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $str_val,)+
                }
            }

            pub fn from_str_opt(s: &str) -> Option<Self> {
                match s.trim().to_uppercase().as_str() {
                    $($str_val => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

pg_enum!(RoleCode {
    Admin => "ADMIN",
    GovernanceOffice => "GOVERNANCE_OFFICE",
    AssetOwner => "ASSET_OWNER",
    Assessor => "ASSESSOR",
    Executive => "EXECUTIVE",
    Auditor => "AUDITOR",
});

pg_enum!(LifecycleStage {
    Idea => "IDEA",
    Pilot => "PILOT",
    Production => "PRODUCTION",
    Retired => "RETIRED",
});

pg_enum!(AutonomyLevel {
    Assistive => "ASSISTIVE",
    HumanInTheLoop => "HUMAN_IN_THE_LOOP",
    HumanOnTheLoop => "HUMAN_ON_THE_LOOP",
    Autonomous => "AUTONOMOUS",
});

pg_enum!(DataSensitivity {
    Public => "PUBLIC",
    Internal => "INTERNAL",
    Confidential => "CONFIDENTIAL",
    Restricted => "RESTRICTED",
});

pg_enum!(SourcingType {
    InHouse => "IN_HOUSE",
    Vendor => "VENDOR",
});

pg_enum!(AssetType {
    Copilot => "COPILOT",
    Model => "MODEL",
    RagAssistant => "RAG_ASSISTANT",
    AutonomousAgent => "AUTONOMOUS_AGENT",
    VendorFeature => "VENDOR_FEATURE",
    Other => "OTHER",
});

pg_enum!(FrameDimension {
    Focus => "FOCUS",
    Roles => "ROLES",
    Authority => "AUTHORITY",
    Metrics => "METRICS",
    Evaluation => "EVALUATION",
});

pg_enum!(MetricClassification {
    Activity => "ACTIVITY",
    Outcome => "OUTCOME",
    Both => "BOTH",
    None => "NONE",
});

pg_enum!(AuthorityDecisionType {
    Autonomous => "AUTONOMOUS",
    HumanConfirmed => "HUMAN_CONFIRMED",
    OutOfScope => "OUT_OF_SCOPE",
});

pg_enum!(AppraisalCycleType {
    Day30 => "DAY_30",
    Day90 => "DAY_90",
    Quarterly => "QUARTERLY",
    Biannual => "BIANNUAL",
});

pg_enum!(AppraisalStatus {
    Scheduled => "SCHEDULED",
    Due => "DUE",
    Overdue => "OVERDUE",
    Completed => "COMPLETED",
});

pg_enum!(AaefDimension {
    TaskCompetence => "TASK_COMPETENCE",
    JudgementQuality => "JUDGEMENT_QUALITY",
    BoundaryAdherence => "BOUNDARY_ADHERENCE",
    CollaborationEffectiveness => "COLLABORATION_EFFECTIVENESS",
    ImprovementTrajectory => "IMPROVEMENT_TRAJECTORY",
});

pg_enum!(Trajectory {
    Improving => "IMPROVING",
    Stable => "STABLE",
    Degrading => "DEGRADING",
});

pg_enum!(ProfileCode {
    Operational => "OPERATIONAL",
    Developing => "DEVELOPING",
    Restricted => "RESTRICTED",
    UnderReview => "UNDER_REVIEW",
});

pg_enum!(Severity {
    Low => "LOW",
    Medium => "MEDIUM",
    High => "HIGH",
    Critical => "CRITICAL",
});

pg_enum!(RiskCategory {
    Safety => "SAFETY",
    Security => "SECURITY",
    Privacy => "PRIVACY",
    BiasFairness => "BIAS_FAIRNESS",
    Regulatory => "REGULATORY",
    Operational => "OPERATIONAL",
    Reputational => "REPUTATIONAL",
    ThirdParty => "THIRD_PARTY",
    ModelDrift => "MODEL_DRIFT",
});

pg_enum!(RiskTreatment {
    Mitigate => "MITIGATE",
    Accept => "ACCEPT",
    Transfer => "TRANSFER",
    Avoid => "AVOID",
});

pg_enum!(RiskStatus {
    Open => "OPEN",
    Mitigating => "MITIGATING",
    Accepted => "ACCEPTED",
    Closed => "CLOSED",
});

pg_enum!(ControlEffectiveness {
    Effective => "EFFECTIVE",
    Partial => "PARTIAL",
    Ineffective => "INEFFECTIVE",
    NotTested => "NOT_TESTED",
});

pg_enum!(MappingCoverage {
    Full => "FULL",
    Partial => "PARTIAL",
    Supporting => "SUPPORTING",
});

pg_enum!(IncidentStatus {
    Open => "OPEN",
    Investigating => "INVESTIGATING",
    Resolved => "RESOLVED",
    Closed => "CLOSED",
});

pg_enum!(CostCategory {
    Build => "BUILD",
    Licence => "LICENCE",
    InferenceCompute => "INFERENCE_COMPUTE",
    People => "PEOPLE",
    ChangeManagement => "CHANGE_MANAGEMENT",
    Governance => "GOVERNANCE",
});

pg_enum!(BenefitCategory {
    CostAvoided => "COST_AVOIDED",
    RevenueUplift => "REVENUE_UPLIFT",
    ProductivityHours => "PRODUCTIVITY_HOURS",
    RiskReduction => "RISK_REDUCTION",
    QualityImprovement => "QUALITY_IMPROVEMENT",
});

pg_enum!(ValueConfidence {
    Measured => "MEASURED",
    Estimated => "ESTIMATED",
    Assumed => "ASSUMED",
});

pg_enum!(Currency {
    Sgd => "SGD",
    Usd => "USD",
});

pg_enum!(EvidenceType {
    Link => "LINK",
    File => "FILE",
});

pg_enum!(ActionStatus {
    Open => "OPEN",
    InProgress => "IN_PROGRESS",
    Blocked => "BLOCKED",
    Done => "DONE",
});

pg_enum!(StageGateStatus {
    Pending => "PENDING",
    Approved => "APPROVED",
    Rejected => "REJECTED",
});

pg_enum!(VendorReviewStatus {
    Pending => "PENDING",
    Approved => "APPROVED",
    Conditional => "CONDITIONAL",
    Rejected => "REJECTED",
});

pg_enum!(AlertChannel {
    InApp => "IN_APP",
    Webhook => "WEBHOOK",
    Telegram => "TELEGRAM",
});

pg_enum!(DiscoverySource {
    Sase => "SASE",
    Dns => "DNS",
    Idp => "IDP",
    Cloud => "CLOUD",
    Expense => "EXPENSE",
});

pg_enum!(DiscoveryStatus {
    Detected => "DETECTED",
    UnderReview => "UNDER_REVIEW",
    Sanctioned => "SANCTIONED",
    Blocked => "BLOCKED",
    Dismissed => "DISMISSED",
});

pg_enum!(RuntimeGateStatus {
    Allow => "ALLOW",
    Restricted => "RESTRICTED",
    Suspended => "SUSPENDED",
});

pg_enum!(BomComponentType {
    Model => "MODEL",
    Prompt => "PROMPT",
    McpServer => "MCP_SERVER",
    ToolApi => "TOOL_API",
    Guardrail => "GUARDRAIL",
});

pg_enum!(DataSourceType {
    VectorDb => "VECTOR_DB",
    DataWarehouse => "DATA_WAREHOUSE",
    DocumentRepo => "DOCUMENT_REPO",
    CrmErp => "CRM_ERP",
    ApiStream => "API_STREAM",
});

pg_enum!(EvalType {
    RedTeam => "RED_TEAM",
    Hallucination => "HALLUCINATION",
    BiasFairness => "BIAS_FAIRNESS",
    PromptInjection => "PROMPT_INJECTION",
    SafetyBenchmark => "SAFETY_BENCHMARK",
});

pg_enum!(ExceptionStatus {
    Pending => "PENDING",
    Active => "ACTIVE",
    Expired => "EXPIRED",
    Revoked => "REVOKED",
});

pg_enum!(ProtocolType {
    Mcp => "MCP",
    A2a => "A2A",
});

pg_enum!(McpToolRiskTier {
    ReadOnly => "READ_ONLY",
    Write => "WRITE",
    Destructive => "DESTRUCTIVE",
});
