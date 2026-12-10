use chrono::{DateTime, Datelike, Utc};
use serde_json::{Map, Value};

use crate::models::{Currency, Severity};

#[derive(Debug, Clone)]
pub struct NormalizedPydanticEvent {
    pub asset_code: String,
    pub agent_name: String,
    pub model: Option<String>,
    pub status: &'static str,
    pub breach_severity: Severity,
    pub breach_reason: Option<String>,
    pub request_tokens: i64,
    pub response_tokens: i64,
    pub total_tokens: i64,
    pub requests: i64,
    pub cost_amount: Option<f64>,
    pub currency: Currency,
    pub quarter: String,
    pub duration_ms: Option<i64>,
    pub tool_calls: Option<i64>,
    pub source: &'static str,
}

pub fn get_current_quarter(date: DateTime<Utc>) -> String {
    let q = (date.month0() / 3) + 1;
    format!("{}-Q{}", date.year(), q)
}

fn as_string(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn as_number(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

fn parse_currency(val: Option<&Value>) -> Currency {
    if val.and_then(|v| v.as_str()) == Some("SGD") {
        Currency::Sgd
    } else {
        Currency::Usd
    }
}

fn parse_severity(val: Option<&Value>, fallback: Severity) -> Severity {
    val.and_then(|v| v.as_str())
        .and_then(Severity::from_str_opt)
        .unwrap_or(fallback)
}

fn extract_otlp_attributes(raw_attrs: Option<&Value>) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(raw) = raw_attrs else {
        return out;
    };
    if let Some(obj) = raw.as_object() {
        return obj.clone();
    }
    let Some(arr) = raw.as_array() else {
        return out;
    };

    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(key) = as_string(obj.get("key")) else {
            continue;
        };
        let Some(val_obj) = obj.get("value").and_then(|v| v.as_object()) else {
            continue;
        };
        if let Some(v) = val_obj.get("stringValue") {
            out.insert(key, v.clone());
        } else if let Some(v) = val_obj.get("intValue") {
            if let Some(n) = as_number(Some(v)) {
                out.insert(key, serde_json::json!(n));
            }
        } else if let Some(v) = val_obj.get("doubleValue") {
            if let Some(n) = as_number(Some(v)) {
                out.insert(key, serde_json::json!(n));
            }
        } else if let Some(v) = val_obj.get("boolValue") {
            out.insert(key, v.clone());
        }
    }
    out
}

fn is_breach_exception(exception_type: Option<&str>, status_str: Option<&str>) -> (bool, Severity) {
    let s = status_str.unwrap_or("").to_lowercase();
    let ex = exception_type.unwrap_or("").to_lowercase();

    if s == "guardrail_failed"
        || s == "usage_limit_exceeded"
        || ex.contains("usagelimitexceeded")
        || ex.contains("guardrail")
    {
        return (true, Severity::High);
    }
    if s == "model_retry_exceeded"
        || s == "error"
        || s == "breach"
        || ex.contains("unexpectedmodelbehavior")
        || ex.contains("modelretry")
        || !ex.is_empty()
    {
        return (true, Severity::Medium);
    }
    (false, Severity::Low)
}

fn normalize_direct_payload(
    obj: &Map<String, Value>,
    query_asset_code: Option<&str>,
) -> Option<NormalizedPydanticEvent> {
    let asset_code = as_string(obj.get("assetCode")).or_else(|| {
        query_asset_code
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    })?;

    let empty_map = Map::new();
    let usage = obj
        .get("usage")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let req_tokens = as_number(usage.get("request_tokens"))
        .or_else(|| as_number(usage.get("input_tokens")))
        .or_else(|| as_number(obj.get("requestTokens")))
        .unwrap_or(0.0)
        .round() as i64;
    let resp_tokens = as_number(usage.get("response_tokens"))
        .or_else(|| as_number(usage.get("output_tokens")))
        .or_else(|| as_number(obj.get("responseTokens")))
        .unwrap_or(0.0)
        .round() as i64;
    let total_tokens = as_number(usage.get("total_tokens"))
        .or_else(|| as_number(obj.get("totalTokens")))
        .map(|n| n.round() as i64)
        .unwrap_or(req_tokens + resp_tokens);
    let requests = as_number(usage.get("requests"))
        .or_else(|| as_number(obj.get("requests")))
        .unwrap_or(1.0)
        .round() as i64;

    let status_str = as_string(obj.get("status")).unwrap_or_else(|| "ok".to_string());
    let error_type = as_string(obj.get("errorType"));
    let error_msg =
        as_string(obj.get("errorMessage")).or_else(|| as_string(obj.get("description")));
    let (is_breach, default_sev) = is_breach_exception(error_type.as_deref(), Some(&status_str));

    let agent_name =
        as_string(obj.get("agentName")).unwrap_or_else(|| "pydantic-ai-agent".to_string());
    let model = as_string(obj.get("model"));
    let cost_amount = as_number(obj.get("costAmount"))
        .or_else(|| as_number(obj.get("costUsd")))
        .or_else(|| as_number(obj.get("costSgd")));
    let currency = if obj.get("costSgd").is_some_and(|v| !v.is_null()) {
        Currency::Sgd
    } else {
        parse_currency(obj.get("currency"))
    };

    let breach_reason = if is_breach {
        Some(error_msg.unwrap_or_else(|| {
            format!(
                "{agent_name} ({}) reported {}",
                model.as_deref().unwrap_or("unknown model"),
                error_type.as_deref().unwrap_or(&status_str)
            )
        }))
    } else {
        None
    };

    Some(NormalizedPydanticEvent {
        asset_code,
        agent_name,
        model,
        status: if is_breach { "breach" } else { "ok" },
        breach_severity: parse_severity(obj.get("severity"), default_sev),
        breach_reason,
        request_tokens: req_tokens,
        response_tokens: resp_tokens,
        total_tokens,
        requests,
        cost_amount,
        currency,
        quarter: as_string(obj.get("quarter")).unwrap_or_else(|| get_current_quarter(Utc::now())),
        duration_ms: as_number(obj.get("durationMs")).map(|n| n.round() as i64),
        tool_calls: as_number(obj.get("toolCalls")).map(|n| n.round() as i64),
        source: "pydantic-ai",
    })
}

fn normalize_otlp_span(
    span: &Map<String, Value>,
    resource_attrs: &Map<String, Value>,
    query_asset_code: Option<&str>,
) -> Option<NormalizedPydanticEvent> {
    let mut attrs = resource_attrs.clone();
    for (k, v) in extract_otlp_attributes(span.get("attributes")) {
        attrs.insert(k, v);
    }

    let asset_code = as_string(attrs.get("aegis.asset_code"))
        .or_else(|| as_string(attrs.get("assetCode")))
        .or_else(|| {
            query_asset_code
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })?;

    let agent_name = as_string(attrs.get("pydantic_ai.agent"))
        .or_else(|| as_string(attrs.get("gen_ai.agent.name")))
        .or_else(|| as_string(attrs.get("service.name")))
        .or_else(|| as_string(span.get("name")))
        .unwrap_or_else(|| "pydantic-logfire-agent".to_string());

    let model = as_string(attrs.get("gen_ai.request.model"))
        .or_else(|| as_string(attrs.get("gen_ai.response.model")))
        .or_else(|| as_string(attrs.get("pydantic_ai.model")));

    let req_tokens = as_number(attrs.get("gen_ai.usage.input_tokens"))
        .or_else(|| as_number(attrs.get("gen_ai.usage.prompt_tokens")))
        .unwrap_or(0.0)
        .round() as i64;
    let resp_tokens = as_number(attrs.get("gen_ai.usage.output_tokens"))
        .or_else(|| as_number(attrs.get("gen_ai.usage.completion_tokens")))
        .unwrap_or(0.0)
        .round() as i64;

    let empty_map = Map::new();
    let span_status = span
        .get("status")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);
    let otel_status_code =
        as_string(span_status.get("code")).or_else(|| as_string(attrs.get("otel.status_code")));
    let exception_type = as_string(attrs.get("exception.type"));
    let exception_msg = as_string(attrs.get("exception.message"))
        .or_else(|| as_string(span_status.get("message")))
        .or_else(|| as_string(attrs.get("logfire.msg")));

    let is_error_status = matches!(
        otel_status_code.as_deref(),
        Some("ERROR" | "STATUS_CODE_ERROR" | "2")
    );
    let (is_breach, default_sev) = is_breach_exception(
        exception_type.as_deref(),
        Some(if is_error_status { "error" } else { "ok" }),
    );

    let start_ns = as_number(span.get("startTimeUnixNano"));
    let end_ns = as_number(span.get("endTimeUnixNano"));
    let duration_ms = match (start_ns, end_ns) {
        (Some(s), Some(e)) if e >= s => Some(((e - s) / 1_000_000.0).round() as i64),
        _ => None,
    };

    Some(NormalizedPydanticEvent {
        asset_code,
        agent_name: agent_name.clone(),
        model,
        status: if is_breach { "breach" } else { "ok" },
        breach_severity: parse_severity(attrs.get("aegis.severity"), default_sev),
        breach_reason: if is_breach {
            Some(exception_msg.unwrap_or_else(|| {
                format!(
                    "{agent_name} span failed ({})",
                    exception_type
                        .as_deref()
                        .or(otel_status_code.as_deref())
                        .unwrap_or("ERROR")
                )
            }))
        } else {
            None
        },
        request_tokens: req_tokens,
        response_tokens: resp_tokens,
        total_tokens: req_tokens + resp_tokens,
        requests: 1,
        cost_amount: as_number(attrs.get("aegis.cost"))
            .or_else(|| as_number(attrs.get("gen_ai.usage.cost"))),
        currency: parse_currency(attrs.get("aegis.currency")),
        quarter: as_string(attrs.get("aegis.quarter"))
            .unwrap_or_else(|| get_current_quarter(Utc::now())),
        duration_ms,
        tool_calls: as_number(attrs.get("pydantic_ai.tool_calls")).map(|n| n.round() as i64),
        source: "logfire-otlp",
    })
}

pub fn normalize_pydantic_telemetry(
    raw_body: &Value,
    query_asset_code: Option<&str>,
) -> Vec<NormalizedPydanticEvent> {
    if let Some(arr) = raw_body.as_array() {
        return arr
            .iter()
            .flat_map(|item| normalize_pydantic_telemetry(item, query_asset_code))
            .collect();
    }

    let Some(obj) = raw_body.as_object() else {
        return Vec::new();
    };

    if let Some(resource_spans) = obj.get("resourceSpans").and_then(|v| v.as_array()) {
        let mut events = Vec::new();
        for rs in resource_spans {
            let Some(rs_obj) = rs.as_object() else {
                continue;
            };
            let resource_attrs = extract_otlp_attributes(
                rs_obj
                    .get("resource")
                    .and_then(|r| r.as_object())
                    .and_then(|r| r.get("attributes")),
            );
            let Some(scope_spans) = rs_obj.get("scopeSpans").and_then(|v| v.as_array()) else {
                continue;
            };
            for ss in scope_spans {
                let Some(spans) = ss
                    .as_object()
                    .and_then(|s| s.get("spans"))
                    .and_then(|v| v.as_array())
                else {
                    continue;
                };
                for span in spans {
                    if let Some(span_obj) = span.as_object()
                        && let Some(ev) =
                            normalize_otlp_span(span_obj, &resource_attrs, query_asset_code)
                    {
                        events.push(ev);
                    }
                }
            }
        }
        return events;
    }

    if let Some(spans) = obj.get("spans").and_then(|v| v.as_array()) {
        let empty = Map::new();
        return spans
            .iter()
            .filter_map(|s| s.as_object())
            .filter_map(|s| normalize_otlp_span(s, &empty, query_asset_code))
            .collect();
    }

    normalize_direct_payload(obj, query_asset_code)
        .into_iter()
        .collect()
}
