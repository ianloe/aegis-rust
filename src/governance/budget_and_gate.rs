use sqlx::{Postgres, Transaction};

use crate::{
    governance::{alerts::DispatchAlertInput, roi_engine::convert_currency},
    models::{Currency, RuntimeGateStatus, Severity},
};

pub fn evaluate_gate_from_breach_severity(
    current: RuntimeGateStatus,
    severity: Severity,
) -> RuntimeGateStatus {
    if severity == Severity::Critical {
        return RuntimeGateStatus::Suspended;
    }
    if severity == Severity::High && current == RuntimeGateStatus::Allow {
        return RuntimeGateStatus::Restricted;
    }
    current
}

pub struct BudgetCheckResult {
    pub spent: f64,
    pub utilization_pct: Option<f64>,
    pub alert_payload: Option<DispatchAlertInput>,
}

pub async fn check_quarterly_budget_and_alert(
    tx: &mut Transaction<'_, Postgres>,
    asset_id: &str,
    asset_code: &str,
    quarter: &str,
    quarterly_budget_amount: Option<f64>,
    quarterly_budget_currency: Currency,
) -> Result<BudgetCheckResult, sqlx::Error> {
    let rows: Vec<(f64, String)> = sqlx::query_as(
        r#"SELECT amount, currency::text FROM "CostItem" WHERE "assetId" = $1 AND quarter = $2"#,
    )
    .bind(asset_id)
    .bind(quarter)
    .fetch_all(&mut **tx)
    .await?;

    let spent: f64 = rows
        .iter()
        .map(|(amt, cur_str)| {
            let cur = Currency::from_str_opt(cur_str).unwrap_or(Currency::Sgd);
            convert_currency(*amt, cur, quarterly_budget_currency, 1.34)
        })
        .sum();

    let Some(budget) = quarterly_budget_amount.filter(|&b| b > 0.0) else {
        return Ok(BudgetCheckResult {
            spent,
            utilization_pct: None,
            alert_payload: None,
        });
    };

    let utilization_pct = (spent / budget) * 100.0;
    let alert_payload = if utilization_pct >= 80.0 {
        let exceeded = utilization_pct >= 100.0;
        Some(DispatchAlertInput {
            event_type: "BUDGET_ALERT".to_string(),
            title: if exceeded {
                format!("Budget Exceeded on {asset_code} ({quarter})")
            } else {
                format!("Budget Warning on {asset_code} ({quarter})")
            },
            message: format!(
                "{asset_code} has reached {utilization_pct:.1}% of its {quarterly_budget_currency} {budget:.0} quarterly budget ({quarterly_budget_currency} {spent:.2} spent)."
            ),
            severity: if exceeded { "CRITICAL" } else { "WARNING" }.to_string(),
            entity_type: Some("AI_ASSET".to_string()),
            entity_id: Some(asset_id.to_string()),
        })
    } else {
        None
    };

    Ok(BudgetCheckResult {
        spent,
        utilization_pct: Some(utilization_pct),
        alert_payload,
    })
}
