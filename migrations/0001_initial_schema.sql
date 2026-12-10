-- Aegis AI Governance Platform - Consolidated PostgreSQL Schema

DO $$ BEGIN CREATE TYPE "RoleCode" AS ENUM ('ADMIN', 'GOVERNANCE_OFFICE', 'ASSET_OWNER', 'ASSESSOR', 'EXECUTIVE', 'AUDITOR'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "LifecycleStage" AS ENUM ('IDEA', 'PILOT', 'PRODUCTION', 'RETIRED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AutonomyLevel" AS ENUM ('ASSISTIVE', 'HUMAN_IN_THE_LOOP', 'HUMAN_ON_THE_LOOP', 'AUTONOMOUS'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "DataSensitivity" AS ENUM ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "SourcingType" AS ENUM ('IN_HOUSE', 'VENDOR'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AssetType" AS ENUM ('COPILOT', 'MODEL', 'RAG_ASSISTANT', 'AUTONOMOUS_AGENT', 'VENDOR_FEATURE', 'OTHER'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "FrameDimension" AS ENUM ('FOCUS', 'ROLES', 'AUTHORITY', 'METRICS', 'EVALUATION'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "MetricClassification" AS ENUM ('ACTIVITY', 'OUTCOME', 'BOTH', 'NONE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AuthorityDecisionType" AS ENUM ('AUTONOMOUS', 'HUMAN_CONFIRMED', 'OUT_OF_SCOPE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AppraisalCycleType" AS ENUM ('DAY_30', 'DAY_90', 'QUARTERLY', 'BIANNUAL'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AppraisalStatus" AS ENUM ('SCHEDULED', 'DUE', 'OVERDUE', 'COMPLETED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AaefDimension" AS ENUM ('TASK_COMPETENCE', 'JUDGEMENT_QUALITY', 'BOUNDARY_ADHERENCE', 'COLLABORATION_EFFECTIVENESS', 'IMPROVEMENT_TRAJECTORY'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "Trajectory" AS ENUM ('IMPROVING', 'STABLE', 'DEGRADING'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ProfileCode" AS ENUM ('OPERATIONAL', 'DEVELOPING', 'RESTRICTED', 'UNDER_REVIEW'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "Severity" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "RiskCategory" AS ENUM ('SAFETY', 'SECURITY', 'PRIVACY', 'BIAS_FAIRNESS', 'REGULATORY', 'OPERATIONAL', 'REPUTATIONAL', 'THIRD_PARTY', 'MODEL_DRIFT'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "RiskTreatment" AS ENUM ('MITIGATE', 'ACCEPT', 'TRANSFER', 'AVOID'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "RiskStatus" AS ENUM ('OPEN', 'MITIGATING', 'ACCEPTED', 'CLOSED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ControlEffectiveness" AS ENUM ('EFFECTIVE', 'PARTIAL', 'INEFFECTIVE', 'NOT_TESTED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "MappingCoverage" AS ENUM ('FULL', 'PARTIAL', 'SUPPORTING'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "IncidentStatus" AS ENUM ('OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "CostCategory" AS ENUM ('BUILD', 'LICENCE', 'INFERENCE_COMPUTE', 'PEOPLE', 'CHANGE_MANAGEMENT', 'GOVERNANCE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "BenefitCategory" AS ENUM ('COST_AVOIDED', 'REVENUE_UPLIFT', 'PRODUCTIVITY_HOURS', 'RISK_REDUCTION', 'QUALITY_IMPROVEMENT'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ValueConfidence" AS ENUM ('MEASURED', 'ESTIMATED', 'ASSUMED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "Currency" AS ENUM ('SGD', 'USD'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "EvidenceType" AS ENUM ('LINK', 'FILE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ActionStatus" AS ENUM ('OPEN', 'IN_PROGRESS', 'BLOCKED', 'DONE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "StageGateStatus" AS ENUM ('PENDING', 'APPROVED', 'REJECTED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "VendorReviewStatus" AS ENUM ('PENDING', 'APPROVED', 'CONDITIONAL', 'REJECTED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "AlertChannel" AS ENUM ('IN_APP', 'WEBHOOK', 'TELEGRAM'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "DiscoverySource" AS ENUM ('SASE', 'DNS', 'IDP', 'CLOUD', 'EXPENSE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "DiscoveryStatus" AS ENUM ('DETECTED', 'UNDER_REVIEW', 'SANCTIONED', 'BLOCKED', 'DISMISSED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "RuntimeGateStatus" AS ENUM ('ALLOW', 'RESTRICTED', 'SUSPENDED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "BomComponentType" AS ENUM ('MODEL', 'PROMPT', 'MCP_SERVER', 'TOOL_API', 'GUARDRAIL'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "DataSourceType" AS ENUM ('VECTOR_DB', 'DATA_WAREHOUSE', 'DOCUMENT_REPO', 'CRM_ERP', 'API_STREAM'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "EvalType" AS ENUM ('RED_TEAM', 'HALLUCINATION', 'BIAS_FAIRNESS', 'PROMPT_INJECTION', 'SAFETY_BENCHMARK'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ExceptionStatus" AS ENUM ('ACTIVE', 'EXPIRED', 'REVOKED'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "ProtocolType" AS ENUM ('MCP', 'A2A'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE "McpToolRiskTier" AS ENUM ('READ_ONLY', 'WRITE', 'DESTRUCTIVE'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS "Organisation" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "defaultCurrency" "Currency" NOT NULL DEFAULT 'SGD',
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "BusinessUnit" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
    "code" TEXT NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "country" TEXT NOT NULL,
    "headName" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "Role" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "code" "RoleCode" NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS "User" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "email" TEXT NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "roleId" TEXT NOT NULL REFERENCES "Role"("id"),
    "businessUnitId" TEXT REFERENCES "BusinessUnit"("id"),
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "sessionVersion" INTEGER NOT NULL DEFAULT 1,
    "mfaEnabled" BOOLEAN NOT NULL DEFAULT false,
    "mfaSecret" TEXT,
    "lastTotpStep" INTEGER,
    "ssoIssuer" TEXT,
    "ssoSubject" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE ("ssoIssuer", "ssoSubject")
);

CREATE TABLE IF NOT EXISTS "AIAsset" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetCode" TEXT NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "assetType" "AssetType" NOT NULL DEFAULT 'COPILOT',
    "businessUnitId" TEXT NOT NULL REFERENCES "BusinessUnit"("id"),
    "country" TEXT NOT NULL,
    "ownerId" TEXT REFERENCES "User"("id"),
    "overseerId" TEXT REFERENCES "User"("id"),
    "escalationPath" TEXT,
    "rolesLastReviewedAt" TIMESTAMPTZ,
    "lifecycleStage" "LifecycleStage" NOT NULL DEFAULT 'IDEA',
    "autonomyLevel" "AutonomyLevel" NOT NULL DEFAULT 'ASSISTIVE',
    "dataSensitivity" "DataSensitivity" NOT NULL DEFAULT 'INTERNAL',
    "jurisdictions" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "sourcingType" "SourcingType" NOT NULL DEFAULT 'IN_HOUSE',
    "vendorName" TEXT,
    "isAgent" BOOLEAN NOT NULL DEFAULT false,
    "runtimeGateStatus" "RuntimeGateStatus" NOT NULL DEFAULT 'ALLOW',
    "runtimeGateReason" TEXT,
    "quarterlyBudgetAmount" DOUBLE PRECISION,
    "quarterlyBudgetCurrency" "Currency" NOT NULL DEFAULT 'SGD',
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "FrameCriterion" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "dimension" "FrameDimension" NOT NULL,
    "code" TEXT NOT NULL UNIQUE,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "rubricJson" JSONB NOT NULL,
    "isPlaceholder" BOOLEAN NOT NULL DEFAULT true,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "sortOrder" INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS "FrameAssessment" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "assessorId" TEXT NOT NULL REFERENCES "User"("id"),
    "assessedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "status" TEXT NOT NULL DEFAULT 'COMPLETED',
    "overallScore" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "notes" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "FrameScore" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assessmentId" TEXT NOT NULL REFERENCES "FrameAssessment"("id") ON DELETE CASCADE,
    "criterionId" TEXT NOT NULL REFERENCES "FrameCriterion"("id"),
    "score" INTEGER NOT NULL,
    "rationale" TEXT NOT NULL,
    "metricClassification" "MetricClassification" NOT NULL DEFAULT 'NONE',
    "evidenceNote" TEXT,
    UNIQUE ("assessmentId", "criterionId")
);

CREATE TABLE IF NOT EXISTS "AuthorityRule" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "version" INTEGER NOT NULL DEFAULT 1,
    "decisionType" "AuthorityDecisionType" NOT NULL,
    "scopeDescription" TEXT NOT NULL,
    "conditions" TEXT,
    "effectiveFrom" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "createdById" TEXT NOT NULL REFERENCES "User"("id"),
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "PerformanceProfile" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "code" "ProfileCode" NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "governanceConsequence" TEXT NOT NULL,
    "requiredAction" TEXT NOT NULL,
    "ruleConfigJson" JSONB NOT NULL,
    "isPlaceholder" BOOLEAN NOT NULL DEFAULT true,
    "sortOrder" INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS "AaefAppraisal" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "cycleType" "AppraisalCycleType" NOT NULL,
    "dueDate" TIMESTAMPTZ NOT NULL,
    "completedAt" TIMESTAMPTZ,
    "assessorId" TEXT REFERENCES "User"("id"),
    "status" "AppraisalStatus" NOT NULL DEFAULT 'SCHEDULED',
    "computedTrajectory" "Trajectory",
    "assignedProfileId" TEXT REFERENCES "PerformanceProfile"("id"),
    "assignmentReason" TEXT,
    "overrideProfileId" TEXT REFERENCES "PerformanceProfile"("id"),
    "overrideReason" TEXT,
    "consequenceAction" TEXT,
    "signedOffById" TEXT REFERENCES "User"("id"),
    "signedOffAt" TIMESTAMPTZ,
    "notes" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "AaefDimensionScore" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "appraisalId" TEXT NOT NULL REFERENCES "AaefAppraisal"("id") ON DELETE CASCADE,
    "dimension" "AaefDimension" NOT NULL,
    "score" DOUBLE PRECISION NOT NULL,
    "boundaryPassed" BOOLEAN,
    "rationale" TEXT NOT NULL,
    UNIQUE ("appraisalId", "dimension")
);

CREATE TABLE IF NOT EXISTS "BoundaryBreach" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "appraisalId" TEXT REFERENCES "AaefAppraisal"("id"),
    "authorityRuleId" TEXT REFERENCES "AuthorityRule"("id"),
    "occurredAt" TIMESTAMPTZ NOT NULL,
    "severity" "Severity" NOT NULL,
    "description" TEXT NOT NULL,
    "remediation" TEXT,
    "status" TEXT NOT NULL DEFAULT 'OPEN',
    "reportedById" TEXT NOT NULL REFERENCES "User"("id"),
    "closedAt" TIMESTAMPTZ,
    "closedById" TEXT REFERENCES "User"("id") ON DELETE SET NULL,
    "closureNotes" TEXT,
    "closureEvidenceUrl" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "Risk" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "riskCode" TEXT NOT NULL UNIQUE,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "frameDimension" "FrameDimension",
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "category" "RiskCategory" NOT NULL,
    "cause" TEXT NOT NULL,
    "impactDescription" TEXT NOT NULL,
    "inherentLikelihood" INTEGER NOT NULL,
    "inherentImpact" INTEGER NOT NULL,
    "residualLikelihood" INTEGER NOT NULL,
    "residualImpact" INTEGER NOT NULL,
    "financialExposure" DOUBLE PRECISION,
    "ownerId" TEXT NOT NULL REFERENCES "User"("id"),
    "treatment" "RiskTreatment" NOT NULL DEFAULT 'MITIGATE',
    "reviewDate" TIMESTAMPTZ NOT NULL,
    "status" "RiskStatus" NOT NULL DEFAULT 'OPEN',
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "Control" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "controlCode" TEXT NOT NULL UNIQUE,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL REFERENCES "User"("id"),
    "testFrequency" TEXT NOT NULL DEFAULT 'QUARTERLY',
    "lastTestedAt" TIMESTAMPTZ,
    "effectiveness" "ControlEffectiveness" NOT NULL DEFAULT 'NOT_TESTED',
    "testNotes" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "RiskControl" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "riskId" TEXT NOT NULL REFERENCES "Risk"("id") ON DELETE CASCADE,
    "controlId" TEXT NOT NULL REFERENCES "Control"("id") ON DELETE CASCADE,
    UNIQUE ("riskId", "controlId")
);

CREATE TABLE IF NOT EXISTS "Framework" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "code" TEXT NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "isActive" BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS "FrameworkRequirement" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "frameworkId" TEXT NOT NULL REFERENCES "Framework"("id") ON DELETE CASCADE,
    "code" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    UNIQUE ("frameworkId", "code")
);

CREATE TABLE IF NOT EXISTS "ControlMapping" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "controlId" TEXT NOT NULL REFERENCES "Control"("id") ON DELETE CASCADE,
    "requirementId" TEXT NOT NULL REFERENCES "FrameworkRequirement"("id") ON DELETE CASCADE,
    "coverage" "MappingCoverage" NOT NULL DEFAULT 'FULL',
    "notes" TEXT,
    UNIQUE ("controlId", "requirementId")
);

CREATE TABLE IF NOT EXISTS "Incident" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "incidentCode" TEXT NOT NULL UNIQUE,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "riskId" TEXT REFERENCES "Risk"("id"),
    "title" TEXT NOT NULL,
    "isNearMiss" BOOLEAN NOT NULL DEFAULT false,
    "occurredAt" TIMESTAMPTZ NOT NULL,
    "severity" "Severity" NOT NULL,
    "description" TEXT NOT NULL,
    "rootCause" TEXT,
    "lessonsLearned" TEXT,
    "regulatoryFramework" TEXT,
    "notificationDueAt" TIMESTAMPTZ,
    "reportedToRegulatorAt" TIMESTAMPTZ,
    "status" "IncidentStatus" NOT NULL DEFAULT 'OPEN',
    "reportedById" TEXT NOT NULL REFERENCES "User"("id"),
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "CostItem" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "category" "CostCategory" NOT NULL,
    "description" TEXT NOT NULL,
    "amount" DOUBLE PRECISION NOT NULL,
    "currency" "Currency" NOT NULL DEFAULT 'SGD',
    "quarter" TEXT NOT NULL,
    "isRecurring" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "BenefitItem" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "category" "BenefitCategory" NOT NULL,
    "description" TEXT NOT NULL,
    "plannedAmount" DOUBLE PRECISION NOT NULL,
    "actualAmount" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "currency" "Currency" NOT NULL DEFAULT 'SGD',
    "quarter" TEXT NOT NULL,
    "confidence" "ValueConfidence" NOT NULL DEFAULT 'ESTIMATED',
    "methodologyNote" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "ValueModel" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "code" TEXT NOT NULL UNIQUE,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "isPlaceholder" BOOLEAN NOT NULL DEFAULT false,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "configJson" JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS "Evidence" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "title" TEXT NOT NULL,
    "type" "EvidenceType" NOT NULL,
    "url" TEXT,
    "filePath" TEXT,
    "originalFilename" TEXT,
    "mimeType" TEXT,
    "fileSize" INTEGER,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NOT NULL,
    "uploadedById" TEXT NOT NULL REFERENCES "User"("id"),
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "Evidence_entityType_entityId_idx" ON "Evidence"("entityType", "entityId");

CREATE TABLE IF NOT EXISTS "Action" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "title" TEXT NOT NULL,
    "description" TEXT,
    "assetId" TEXT REFERENCES "AIAsset"("id") ON DELETE SET NULL,
    "ownerId" TEXT NOT NULL REFERENCES "User"("id"),
    "dueDate" TIMESTAMPTZ NOT NULL,
    "status" "ActionStatus" NOT NULL DEFAULT 'OPEN',
    "sourceType" TEXT NOT NULL,
    "sourceId" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "GovernanceConfig" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "key" TEXT NOT NULL UNIQUE,
    "valueJson" JSONB NOT NULL,
    "description" TEXT NOT NULL,
    "updatedById" TEXT,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "AuditLogEntry" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "actorId" TEXT REFERENCES "User"("id") ON DELETE SET NULL,
    "actorEmail" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NOT NULL,
    "beforeState" JSONB,
    "afterState" JSONB,
    "prevHash" TEXT,
    "entryHash" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "AuditLogEntry_entityType_entityId_idx" ON "AuditLogEntry"("entityType", "entityId");
CREATE INDEX IF NOT EXISTS "AuditLogEntry_createdAt_idx" ON "AuditLogEntry"("createdAt");

CREATE TABLE IF NOT EXISTS "StageGateRequest" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "requestedById" TEXT NOT NULL REFERENCES "User"("id"),
    "reviewedById" TEXT REFERENCES "User"("id"),
    "currentLifecycleStage" "LifecycleStage" NOT NULL,
    "targetLifecycleStage" "LifecycleStage" NOT NULL,
    "currentAutonomyLevel" "AutonomyLevel" NOT NULL,
    "targetAutonomyLevel" "AutonomyLevel" NOT NULL,
    "status" "StageGateStatus" NOT NULL DEFAULT 'PENDING',
    "readinessPassed" BOOLEAN NOT NULL DEFAULT false,
    "readinessSnapshotJson" JSONB NOT NULL,
    "justification" TEXT,
    "decisionNotes" TEXT,
    "reviewedAt" TIMESTAMPTZ,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "StageGateRequest_assetId_status_idx" ON "StageGateRequest"("assetId", "status");

CREATE TABLE IF NOT EXISTS "VendorAssessment" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL UNIQUE REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "vendorName" TEXT NOT NULL,
    "modelName" TEXT,
    "modelCardUrl" TEXT,
    "dataResidency" TEXT NOT NULL,
    "zeroDataRetention" BOOLEAN NOT NULL DEFAULT false,
    "subProcessors" TEXT,
    "contractRenewalDate" TIMESTAMPTZ,
    "exitPlanSummary" TEXT,
    "status" "VendorReviewStatus" NOT NULL DEFAULT 'PENDING',
    "notes" TEXT,
    "reviewerId" TEXT REFERENCES "User"("id"),
    "lastReviewedAt" TIMESTAMPTZ,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "TelemetryApiKey" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "keyPrefix" TEXT NOT NULL,
    "keyHash" TEXT NOT NULL UNIQUE,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "allowedAssetCodes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "expiresAt" TIMESTAMPTZ,
    "maxBenefitAmount" DOUBLE PRECISION,
    "lastUsedAt" TIMESTAMPTZ,
    "createdById" TEXT NOT NULL REFERENCES "User"("id"),
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "AlertRule" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "eventType" TEXT NOT NULL UNIQUE,
    "label" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "isEnabled" BOOLEAN NOT NULL DEFAULT true,
    "channel" "AlertChannel" NOT NULL DEFAULT 'IN_APP',
    "webhookUrl" TEXT,
    "telegramChatId" TEXT,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "AlertDelivery" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "eventType" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "severity" TEXT NOT NULL DEFAULT 'INFO',
    "entityType" TEXT,
    "entityId" TEXT,
    "channel" "AlertChannel" NOT NULL DEFAULT 'IN_APP',
    "delivered" BOOLEAN NOT NULL DEFAULT true,
    "isRead" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "AlertDelivery_isRead_createdAt_idx" ON "AlertDelivery"("isRead", "createdAt");

CREATE TABLE IF NOT EXISTS "ShadowAiCandidate" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "domain" TEXT NOT NULL,
    "providerName" TEXT NOT NULL,
    "category" TEXT NOT NULL DEFAULT 'Other AI',
    "source" "DiscoverySource" NOT NULL DEFAULT 'SASE',
    "businessUnit" TEXT NOT NULL DEFAULT 'Unassigned',
    "requestCount" INTEGER NOT NULL DEFAULT 1,
    "bytesUploaded" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "uniqueUsers" INTEGER NOT NULL DEFAULT 1,
    "status" "DiscoveryStatus" NOT NULL DEFAULT 'DETECTED',
    "matchedAssetId" TEXT REFERENCES "AIAsset"("id") ON DELETE SET NULL,
    "notes" TEXT,
    "firstSeenAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE ("domain", "businessUnit", "source")
);
CREATE INDEX IF NOT EXISTS "ShadowAiCandidate_status_lastSeenAt_idx" ON "ShadowAiCandidate"("status", "lastSeenAt");

CREATE TABLE IF NOT EXISTS "AiBomComponent" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "componentType" "BomComponentType" NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL DEFAULT '1.0',
    "provider" TEXT,
    "isApproved" BOOLEAN NOT NULL DEFAULT false,
    "notes" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "AiBomComponent_assetId_componentType_idx" ON "AiBomComponent"("assetId", "componentType");

CREATE TABLE IF NOT EXISTS "DataSourceLink" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "sourceName" TEXT NOT NULL,
    "sourceType" "DataSourceType" NOT NULL,
    "classification" "DataSensitivity" NOT NULL DEFAULT 'INTERNAL',
    "piiIncluded" BOOLEAN NOT NULL DEFAULT false,
    "retentionPolicy" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "DataSourceLink_assetId_idx" ON "DataSourceLink"("assetId");

CREATE TABLE IF NOT EXISTS "EvalScorecard" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "suiteName" TEXT NOT NULL,
    "evalType" "EvalType" NOT NULL,
    "passRate" DOUBLE PRECISION NOT NULL,
    "threshold" DOUBLE PRECISION NOT NULL DEFAULT 85,
    "passed" BOOLEAN NOT NULL,
    "notes" TEXT,
    "evaluatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "EvalScorecard_assetId_evaluatedAt_idx" ON "EvalScorecard"("assetId", "evaluatedAt");

CREATE TABLE IF NOT EXISTS "PolicyException" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT REFERENCES "AIAsset"("id") ON DELETE SET NULL,
    "title" TEXT NOT NULL,
    "businessUnit" TEXT NOT NULL,
    "justification" TEXT NOT NULL,
    "compensatingControls" TEXT NOT NULL,
    "status" "ExceptionStatus" NOT NULL DEFAULT 'ACTIVE',
    "expiresAt" TIMESTAMPTZ NOT NULL,
    "approvedBy" TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "PolicyException_status_expiresAt_idx" ON "PolicyException"("status", "expiresAt");

CREATE TABLE IF NOT EXISTS "PolicyAttestation" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "policyName" TEXT NOT NULL,
    "policyVersion" TEXT NOT NULL DEFAULT '2026.1',
    "businessUnit" TEXT NOT NULL,
    "attestedByName" TEXT NOT NULL,
    "attestedByEmail" TEXT NOT NULL,
    "trainingCompleted" BOOLEAN NOT NULL DEFAULT true,
    "attestedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "PolicyAttestation_businessUnit_attestedAt_idx" ON "PolicyAttestation"("businessUnit", "attestedAt");

CREATE TABLE IF NOT EXISTS "McpServerPolicy" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "assetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "serverName" TEXT NOT NULL,
    "endpointUrl" TEXT,
    "transport" TEXT NOT NULL DEFAULT 'STREAMABLE_HTTP',
    "authMode" TEXT NOT NULL DEFAULT 'OAUTH2',
    "allowedTools" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "riskTier" "McpToolRiskTier" NOT NULL DEFAULT 'READ_ONLY',
    "requiresHitl" BOOLEAN NOT NULL DEFAULT false,
    "isApproved" BOOLEAN NOT NULL DEFAULT false,
    "callCount" INTEGER NOT NULL DEFAULT 0,
    "lastCalledAt" TIMESTAMPTZ,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE ("assetId", "serverName")
);
CREATE INDEX IF NOT EXISTS "McpServerPolicy_assetId_idx" ON "McpServerPolicy"("assetId");

CREATE TABLE IF NOT EXISTS "A2aPeerLink" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "sourceAssetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "targetAssetId" TEXT REFERENCES "AIAsset"("id") ON DELETE SET NULL,
    "targetName" TEXT NOT NULL,
    "agentCardUrl" TEXT,
    "allowedSkills" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "maxHopDepth" INTEGER NOT NULL DEFAULT 2,
    "allowPiiSharing" BOOLEAN NOT NULL DEFAULT false,
    "isApproved" BOOLEAN NOT NULL DEFAULT false,
    "callCount" INTEGER NOT NULL DEFAULT 0,
    "lastCalledAt" TIMESTAMPTZ,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "A2aPeerLink_sourceAssetId_idx" ON "A2aPeerLink"("sourceAssetId");

CREATE TABLE IF NOT EXISTS "ProtocolCallEvent" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "protocol" "ProtocolType" NOT NULL,
    "sourceAssetId" TEXT NOT NULL REFERENCES "AIAsset"("id") ON DELETE CASCADE,
    "targetName" TEXT NOT NULL,
    "operation" TEXT NOT NULL,
    "hopDepth" INTEGER NOT NULL DEFAULT 1,
    "traceId" TEXT,
    "status" TEXT NOT NULL DEFAULT 'OK',
    "durationMs" INTEGER,
    "violationReason" TEXT,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "ProtocolCallEvent_sourceAssetId_protocol_createdAt_idx" ON "ProtocolCallEvent"("sourceAssetId", "protocol", "createdAt");

CREATE TABLE IF NOT EXISTS "WebAuthnCredential" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL REFERENCES "User"("id") ON DELETE CASCADE,
    "credentialId" TEXT NOT NULL UNIQUE,
    "publicKeySpki" TEXT NOT NULL,
    "algorithm" INTEGER NOT NULL DEFAULT -7,
    "counter" INTEGER NOT NULL DEFAULT 0,
    "deviceName" TEXT NOT NULL DEFAULT 'Passkey',
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastUsedAt" TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS "WebAuthnCredential_userId_idx" ON "WebAuthnCredential"("userId");

CREATE TABLE IF NOT EXISTS "AuthChallenge" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "challenge" TEXT NOT NULL UNIQUE,
    "userId" TEXT,
    "type" TEXT NOT NULL,
    "expiresAt" TIMESTAMPTZ NOT NULL,
    "createdAt" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "AuthChallenge_expiresAt_idx" ON "AuthChallenge"("expiresAt");
