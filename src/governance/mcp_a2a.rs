use serde::Serialize;

#[derive(Debug, Clone)]
pub struct McpPolicyRule {
    pub server_name: String,
    pub is_approved: bool,
    pub allowed_tools: Vec<String>,
    pub requires_hitl: bool,
}

#[derive(Debug, Clone)]
pub struct A2aPeerPolicyRule {
    pub target_name: String,
    pub is_approved: bool,
    pub allowed_skills: Vec<String>,
    pub max_hop_depth: i32,
    pub allow_pii_sharing: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvaluationResult {
    pub allowed: bool,
    pub reason: Option<String>,
}

pub fn evaluate_mcp_call(
    policy: Option<&McpPolicyRule>,
    server_name: &str,
    tool_name: &str,
    human_approved: bool,
) -> PolicyEvaluationResult {
    let Some(policy) = policy else {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "Unregistered MCP server \"{server_name}\" invoked tool \"{tool_name}\"."
            )),
        };
    };

    if !policy.is_approved {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "MCP server \"{server_name}\" is marked unapproved/revoked for tool \"{tool_name}\"."
            )),
        };
    }

    if policy.allowed_tools.is_empty() {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "MCP server \"{server_name}\" has an empty allowedTools list; no tools are permitted."
            )),
        };
    }

    if !policy.allowed_tools.iter().any(|t| t == tool_name) {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "Tool \"{tool_name}\" is not in the approved scope for MCP server \"{server_name}\" (allowed: {}).",
                policy.allowed_tools.join(", ")
            )),
        };
    }

    if policy.requires_hitl && !human_approved {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "MCP server \"{server_name}\" requires human-in-the-loop (HITL) approval for tool \"{tool_name}\"."
            )),
        };
    }

    PolicyEvaluationResult {
        allowed: true,
        reason: None,
    }
}

pub fn evaluate_a2a_call(
    link: Option<&A2aPeerPolicyRule>,
    target_name: &str,
    skill: &str,
    hop_depth: i32,
    contains_pii: bool,
) -> PolicyEvaluationResult {
    let Some(link) = link else {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "Unregistered A2A peer \"{target_name}\" invoked for skill \"{skill}\"."
            )),
        };
    };

    if !link.is_approved {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "A2A peer link to \"{target_name}\" is marked unapproved/revoked."
            )),
        };
    }

    if hop_depth > link.max_hop_depth {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "A2A delegation hopDepth {hop_depth} exceeded maxHopDepth {} for peer \"{target_name}\".",
                link.max_hop_depth
            )),
        };
    }

    if link.allowed_skills.is_empty() {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "A2A peer \"{target_name}\" has an empty allowedSkills list; no skills are permitted."
            )),
        };
    }

    if !link.allowed_skills.iter().any(|s| s == skill) {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "Skill \"{skill}\" is not permitted for A2A peer \"{target_name}\" (allowed: {}).",
                link.allowed_skills.join(", ")
            )),
        };
    }

    if contains_pii && !link.allow_pii_sharing {
        return PolicyEvaluationResult {
            allowed: false,
            reason: Some(format!(
                "A2A peer \"{target_name}\" does not permit PII sharing for skill \"{skill}\"."
            )),
        };
    }

    PolicyEvaluationResult {
        allowed: true,
        reason: None,
    }
}
