use serde_json::Value;

use crate::models::DiscoverySource;

pub struct AiProviderSignature {
    pub domain: &'static str,
    pub provider_name: &'static str,
    pub category: &'static str,
}

pub const AI_PROVIDER_CATALOGUE: &[AiProviderSignature] = &[
    AiProviderSignature {
        domain: "api.openai.com",
        provider_name: "OpenAI API",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "chatgpt.com",
        provider_name: "ChatGPT",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "chat.openai.com",
        provider_name: "ChatGPT",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "openai.com",
        provider_name: "OpenAI",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "api.anthropic.com",
        provider_name: "Anthropic API",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "claude.ai",
        provider_name: "Claude",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "anthropic.com",
        provider_name: "Anthropic",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "generativelanguage.googleapis.com",
        provider_name: "Google Gemini API",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "gemini.google.com",
        provider_name: "Google Gemini",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "aistudio.google.com",
        provider_name: "Google AI Studio",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "perplexity.ai",
        provider_name: "Perplexity",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "poe.com",
        provider_name: "Poe",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "api.groq.com",
        provider_name: "Groq",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "groq.com",
        provider_name: "Groq",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "api.together.xyz",
        provider_name: "Together AI",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "api.replicate.com",
        provider_name: "Replicate",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "api.cohere.ai",
        provider_name: "Cohere",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "api.mistral.ai",
        provider_name: "Mistral AI",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "chat.mistral.ai",
        provider_name: "Mistral Le Chat",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "api.deepseek.com",
        provider_name: "DeepSeek",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "chat.deepseek.com",
        provider_name: "DeepSeek",
        category: "Consumer Chat",
    },
    AiProviderSignature {
        domain: "openrouter.ai",
        provider_name: "OpenRouter",
        category: "LLM API",
    },
    AiProviderSignature {
        domain: "huggingface.co",
        provider_name: "Hugging Face",
        category: "Model Hub",
    },
    AiProviderSignature {
        domain: "ollama.ai",
        provider_name: "Ollama",
        category: "Local / Edge LLM",
    },
    AiProviderSignature {
        domain: "cursor.sh",
        provider_name: "Cursor",
        category: "Coding Assistant",
    },
    AiProviderSignature {
        domain: "cursor.com",
        provider_name: "Cursor",
        category: "Coding Assistant",
    },
    AiProviderSignature {
        domain: "api.githubcopilot.com",
        provider_name: "GitHub Copilot",
        category: "Coding Assistant",
    },
    AiProviderSignature {
        domain: "codeium.com",
        provider_name: "Windsurf / Codeium",
        category: "Coding Assistant",
    },
    AiProviderSignature {
        domain: "otter.ai",
        provider_name: "Otter.ai",
        category: "Meeting Assistant",
    },
    AiProviderSignature {
        domain: "fireflies.ai",
        provider_name: "Fireflies.ai",
        category: "Meeting Assistant",
    },
    AiProviderSignature {
        domain: "read.ai",
        provider_name: "Read.ai",
        category: "Meeting Assistant",
    },
    AiProviderSignature {
        domain: "midjourney.com",
        provider_name: "Midjourney",
        category: "Image / Media",
    },
    AiProviderSignature {
        domain: "elevenlabs.io",
        provider_name: "ElevenLabs",
        category: "Image / Media",
    },
    AiProviderSignature {
        domain: "runwayml.com",
        provider_name: "Runway",
        category: "Image / Media",
    },
    AiProviderSignature {
        domain: "smith.langchain.com",
        provider_name: "LangSmith",
        category: "Agent / Observability",
    },
    AiProviderSignature {
        domain: "logfire.pydantic.dev",
        provider_name: "Pydantic Logfire",
        category: "Agent / Observability",
    },
];

#[derive(Debug, Clone)]
pub struct MatchedAiDomain {
    pub domain: String,
    pub provider_name: String,
    pub category: String,
    pub is_known_ai: bool,
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn clean_printable_field(s: &str, max_len: usize) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn normalize_hostname(raw: &str) -> String {
    let trimmed = raw.trim().to_lowercase();
    let without_proto = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_port = without_proto.split(['/', '?']).next().unwrap_or("");
    host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string()
}

pub fn match_ai_domain(
    raw_domain: &str,
    custom_provider_name: Option<&str>,
    custom_category: Option<&str>,
) -> MatchedAiDomain {
    let domain = normalize_hostname(raw_domain);
    let custom_prov = custom_provider_name
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let custom_cat = custom_category.map(str::trim).filter(|s| !s.is_empty());

    if let Some(exact) = AI_PROVIDER_CATALOGUE.iter().find(|e| e.domain == domain) {
        return MatchedAiDomain {
            domain,
            provider_name: custom_prov.unwrap_or(exact.provider_name).to_string(),
            category: custom_cat.unwrap_or(exact.category).to_string(),
            is_known_ai: true,
        };
    }

    if let Some(suffix) = AI_PROVIDER_CATALOGUE
        .iter()
        .find(|e| domain.ends_with(&format!(".{}", e.domain)))
    {
        return MatchedAiDomain {
            domain,
            provider_name: custom_prov.unwrap_or(suffix.provider_name).to_string(),
            category: custom_cat.unwrap_or(suffix.category).to_string(),
            is_known_ai: true,
        };
    }

    MatchedAiDomain {
        provider_name: custom_prov.unwrap_or(&domain).to_string(),
        category: custom_cat.unwrap_or("Other AI").to_string(),
        domain,
        is_known_ai: false,
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedDiscoveryEvent {
    pub domain: String,
    pub provider_name: String,
    pub category: String,
    pub source: DiscoverySource,
    pub business_unit: String,
    pub request_count: i32,
    pub bytes_uploaded: f64,
    pub unique_users: i32,
    pub is_known_ai: bool,
}

fn parse_source(val: Option<&Value>) -> DiscoverySource {
    let s = val
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_uppercase())
        .unwrap_or_default();
    match s.as_str() {
        "SASE" | "SWG" | "CASB" => DiscoverySource::Sase,
        "DNS" => DiscoverySource::Dns,
        "IDP" | "OAUTH" | "SSO" => DiscoverySource::Idp,
        "CLOUD" => DiscoverySource::Cloud,
        "EXPENSE" | "FINANCE" => DiscoverySource::Expense,
        _ => DiscoverySource::Sase,
    }
}

fn as_non_neg_f64(val: Option<&Value>, fallback: f64) -> f64 {
    match val {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|x| x.is_finite() && *x >= 0.0)
            .unwrap_or(fallback),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|x| x.is_finite() && *x >= 0.0)
            .unwrap_or(fallback),
        _ => fallback,
    }
}

pub fn normalize_discovery_payload(raw_body: &Value) -> Vec<NormalizedDiscoveryEvent> {
    let items: Vec<&Value> = if let Some(arr) = raw_body.as_array() {
        arr.iter().collect()
    } else if let Some(events) = raw_body.get("events").and_then(|v| v.as_array()) {
        events.iter().collect()
    } else if raw_body.is_object() {
        vec![raw_body]
    } else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };

        let raw_domain = ["domain", "host", "destination", "appDomain"]
            .iter()
            .find_map(|k| {
                obj.get(*k)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or("");

        let custom_provider = obj.get("providerName").and_then(|v| v.as_str());
        let custom_category = obj.get("category").and_then(|v| v.as_str());
        let matched = match_ai_domain(raw_domain, custom_provider, custom_category);
        if !is_valid_hostname(&matched.domain) {
            continue;
        }
        let Some(provider_name) = clean_printable_field(&matched.provider_name, 128) else {
            continue;
        };
        let Some(category) = clean_printable_field(&matched.category, 128) else {
            continue;
        };

        if obj.get("onlyKnownAi").and_then(|v| v.as_bool()) == Some(true) && !matched.is_known_ai {
            continue;
        }

        let raw_bu = ["businessUnit", "department", "sourceGroup"]
            .iter()
            .find_map(|k| {
                obj.get(*k)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("Unassigned");
        let Some(business_unit) = clean_printable_field(raw_bu, 128) else {
            continue;
        };

        let req_count = as_non_neg_f64(
            obj.get("requestCount")
                .or_else(|| obj.get("hits"))
                .or_else(|| obj.get("count")),
            1.0,
        )
        .round()
        .max(1.0) as i32;

        let bytes_uploaded = as_non_neg_f64(
            obj.get("bytesUploaded").or_else(|| obj.get("bytesOut")),
            0.0,
        );

        let unique_users = as_non_neg_f64(obj.get("uniqueUsers").or_else(|| obj.get("users")), 1.0)
            .round()
            .max(1.0) as i32;

        results.push(NormalizedDiscoveryEvent {
            domain: matched.domain,
            provider_name,
            category,
            source: parse_source(obj.get("source").or_else(|| obj.get("feedType"))),
            business_unit,
            request_count: req_count,
            bytes_uploaded,
            unique_users,
            is_known_ai: matched.is_known_ai,
        });
    }

    results
}
