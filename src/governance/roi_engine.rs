use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::models::{Currency, ValueConfidence};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinancialConfig {
    pub default_currency: Currency,
    pub usd_to_sgd_rate: f64,
    pub npv_discount_rate: f64,
    pub npv_horizon_quarters: usize,
}

impl Default for FinancialConfig {
    fn default() -> Self {
        Self {
            default_currency: Currency::Sgd,
            usd_to_sgd_rate: 1.34,
            npv_discount_rate: 0.08,
            npv_horizon_quarters: 12,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CostEntryInput {
    pub amount: f64,
    pub currency: Currency,
    pub quarter: String,
}

#[derive(Debug, Clone)]
pub struct BenefitEntryInput {
    pub planned_amount: f64,
    pub actual_amount: f64,
    pub currency: Currency,
    pub quarter: String,
    pub confidence: ValueConfidence,
}

#[derive(Debug, Clone)]
pub struct LinkedRiskExposureInput {
    pub residual_likelihood: i32,
    pub residual_impact: i32,
    pub financial_exposure: Option<f64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarterlySeriesPoint {
    pub quarter: String,
    pub cost: i64,
    pub planned_benefit: i64,
    pub actual_benefit: i64,
    pub measured_benefit: i64,
    pub assumed_or_estimated_benefit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoiCalculationSummary {
    pub currency: Currency,
    pub total_cost: i64,
    pub measured_benefit: i64,
    pub estimated_benefit: i64,
    pub assumed_benefit: i64,
    pub total_benefit: i64,
    pub total_planned_benefit: i64,
    pub total_actual_benefit: i64,
    pub net_benefit: i64,
    pub measured_only_net_benefit: i64,
    pub roi_percent: f64,
    pub measured_only_roi_percent: f64,
    pub payback_months: Option<f64>,
    pub npv: i64,
    pub cost_per_outcome: i64,
    pub value_at_risk: i64,
    pub risk_adjusted_net_benefit: i64,
    pub risk_adjusted_roi_percent: f64,
    pub quarterly_series: Vec<QuarterlySeriesPoint>,
}

pub fn convert_currency(amount: f64, from: Currency, to: Currency, usd_to_sgd_rate: f64) -> f64 {
    if from == to {
        return amount;
    }
    let rate = if usd_to_sgd_rate == 0.0 {
        1.34
    } else {
        usd_to_sgd_rate
    };
    match (from, to) {
        (Currency::Usd, Currency::Sgd) => amount * rate,
        (Currency::Sgd, Currency::Usd) => amount / rate,
        _ => amount,
    }
}

fn round1(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

#[derive(Default)]
struct QuarterAccum {
    cost: f64,
    planned_benefit: f64,
    actual_benefit: f64,
    measured_benefit: f64,
    assumed_or_estimated_benefit: f64,
}

pub fn calculate_generic_roi(
    costs: &[CostEntryInput],
    benefits: &[BenefitEntryInput],
    risks: &[LinkedRiskExposureInput],
    target_currency: Currency,
    config: FinancialConfig,
) -> RoiCalculationSummary {
    let rate = if config.usd_to_sgd_rate == 0.0 {
        1.34
    } else {
        config.usd_to_sgd_rate
    };

    let mut total_cost = 0.0;
    let mut measured_benefit = 0.0;
    let mut estimated_benefit = 0.0;
    let mut assumed_benefit = 0.0;
    let mut total_planned_benefit = 0.0;
    let mut total_actual_benefit = 0.0;

    let mut quarter_map: BTreeMap<String, QuarterAccum> = BTreeMap::new();

    for c in costs {
        let val = convert_currency(c.amount, c.currency, target_currency, rate);
        total_cost += val;
        let q = if c.quarter.is_empty() {
            "2026-Q1".to_string()
        } else {
            c.quarter.clone()
        };
        quarter_map.entry(q).or_default().cost += val;
    }

    for b in benefits {
        let planned = convert_currency(b.planned_amount, b.currency, target_currency, rate);
        let actual = convert_currency(b.actual_amount, b.currency, target_currency, rate);
        let effective = if actual > 0.0 { actual } else { planned };

        total_planned_benefit += planned;
        total_actual_benefit += actual;

        let q = if b.quarter.is_empty() {
            "2026-Q1".to_string()
        } else {
            b.quarter.clone()
        };
        let entry = quarter_map.entry(q).or_default();
        entry.planned_benefit += planned;
        entry.actual_benefit += actual;

        match b.confidence {
            ValueConfidence::Measured => {
                measured_benefit += effective;
                entry.measured_benefit += effective;
            }
            ValueConfidence::Estimated => {
                estimated_benefit += effective;
                entry.assumed_or_estimated_benefit += effective;
            }
            ValueConfidence::Assumed => {
                assumed_benefit += effective;
                entry.assumed_or_estimated_benefit += effective;
            }
        }
    }

    let total_benefit = measured_benefit + estimated_benefit + assumed_benefit;
    let net_benefit = total_benefit - total_cost;
    let measured_only_net_benefit = measured_benefit - total_cost;

    let roi_percent = if total_cost > 0.0 {
        round1((net_benefit / total_cost) * 100.0)
    } else {
        0.0
    };
    let measured_only_roi_percent = if total_cost > 0.0 {
        round1((measured_only_net_benefit / total_cost) * 100.0)
    } else {
        0.0
    };

    let sorted_quarters: Vec<QuarterlySeriesPoint> = quarter_map
        .into_iter()
        .map(|(quarter, vals)| QuarterlySeriesPoint {
            quarter,
            cost: vals.cost.round() as i64,
            planned_benefit: vals.planned_benefit.round() as i64,
            actual_benefit: vals.actual_benefit.round() as i64,
            measured_benefit: vals.measured_benefit.round() as i64,
            assumed_or_estimated_benefit: vals.assumed_or_estimated_benefit.round() as i64,
        })
        .collect();

    let num_quarters = sorted_quarters.len().max(1) as f64;
    let monthly_benefit = total_benefit / (num_quarters * 3.0);
    let payback_months = if total_cost > 0.0 && monthly_benefit > 0.0 {
        Some(round1(total_cost / monthly_benefit))
    } else {
        None
    };

    let quarterly_discount = (1.0 + config.npv_discount_rate).powf(0.25) - 1.0;
    let horizon = config.npv_horizon_quarters.max(1);
    let avg_quarterly_net = if !sorted_quarters.is_empty() {
        (total_benefit - total_cost) / (sorted_quarters.len() as f64)
    } else {
        0.0
    };

    let mut npv = 0.0;
    for t in 1..=horizon {
        let cash_flow = if let Some(q_data) = sorted_quarters.get(t - 1) {
            (q_data.measured_benefit + q_data.assumed_or_estimated_benefit - q_data.cost) as f64
        } else {
            avg_quarterly_net
        };
        npv += cash_flow / (1.0 + quarterly_discount).powi(t as i32);
    }

    let outcome_count = benefits.len().max(1) as f64;
    let cost_per_outcome = (total_cost / outcome_count).round() as i64;

    let mut value_at_risk = 0.0;
    for r in risks {
        if r.status.as_deref() == Some("CLOSED") {
            continue;
        }
        let residual_score = (r.residual_likelihood * r.residual_impact).clamp(1, 25) as f64;
        if let Some(exp) = r.financial_exposure.filter(|&e| e > 0.0) {
            let converted_exp = convert_currency(exp, Currency::Sgd, target_currency, rate);
            value_at_risk += converted_exp * (r.residual_likelihood as f64 * 0.1);
        } else {
            value_at_risk += total_benefit * (residual_score / 100.0);
        }
    }

    let risk_adjusted_net_benefit = net_benefit - value_at_risk;
    let risk_adjusted_roi_percent = if total_cost > 0.0 {
        round1((risk_adjusted_net_benefit / total_cost) * 100.0)
    } else {
        0.0
    };

    RoiCalculationSummary {
        currency: target_currency,
        total_cost: total_cost.round() as i64,
        measured_benefit: measured_benefit.round() as i64,
        estimated_benefit: estimated_benefit.round() as i64,
        assumed_benefit: assumed_benefit.round() as i64,
        total_benefit: total_benefit.round() as i64,
        total_planned_benefit: total_planned_benefit.round() as i64,
        total_actual_benefit: total_actual_benefit.round() as i64,
        net_benefit: net_benefit.round() as i64,
        measured_only_net_benefit: measured_only_net_benefit.round() as i64,
        roi_percent,
        measured_only_roi_percent,
        payback_months,
        npv: npv.round() as i64,
        cost_per_outcome,
        value_at_risk: value_at_risk.round() as i64,
        risk_adjusted_net_benefit: risk_adjusted_net_benefit.round() as i64,
        risk_adjusted_roi_percent,
        quarterly_series: sorted_quarters,
    }
}
