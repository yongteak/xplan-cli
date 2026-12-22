//! S4 sensitive finance commands (`finance {summary, budget, cost-actuals, task-costs, solutions, assignment-rates}`).
//!
//! Security invariant (`INV-CLI-05`):
//! - The client never bypasses S4 authorization or fabricates financial figures.
//! - All requests are forwarded verbatim to the server v2 API, propagating `403 forbidden` responses accurately.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_gov::common::{
    auth_with_plan, encode_path_segment, ensure_non_empty_patch, format_human_summary,
    guard_destructive, normalize_batch_array, normalize_batch_map, parse_inline_json,
    read_json_input,
};
use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Subcommands for `xplan finance budget` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceBudgetAction {
    /// Get plan budget (`GET /api/v2/plans/{plan}/financials`)
    Get,
    /// Set plan budget (`PUT /api/v2/plans/{plan}/financials/budget`)
    Set {
        /// Total budget
        #[arg(long)]
        total_budget: i64,
        /// Target labor cost
        #[arg(long)]
        target_labor_cost: i64,
        /// Target solution cost
        #[arg(long)]
        target_solution_cost: i64,
        /// Target expense cost
        #[arg(long)]
        target_expense_cost: i64,
        /// Contingency reserve
        #[arg(long)]
        contingency_cost: i64,
        /// Currency code (e.g., KRW, USD)
        #[arg(long)]
        currency: Option<String>,
        /// Cost options JSON object
        #[arg(long)]
        cost_options: Option<String>,
    },
}

/// Subcommands for `xplan finance cost-actuals` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceCostActualsAction {
    /// List period cost actuals (`GET /api/v2/plans/{plan}/finance/cost-actuals`)
    Ls,
    /// Create a cost actual entry (`POST /api/v2/plans/{plan}/finance/cost-actuals`)
    Create {
        /// Period start date (`YYYY-MM-DD`)
        #[arg(long)]
        period_start: String,
        /// Period end date (`YYYY-MM-DD`)
        #[arg(long)]
        period_end: String,
        /// Actual spend amount
        #[arg(long)]
        amount: i64,
        /// Optional entry ID
        #[arg(long)]
        id: Option<String>,
        /// Linked WBS task ID
        #[arg(long)]
        wbs_task_id: Option<String>,
        /// Note
        #[arg(long)]
        note: Option<String>,
    },
    /// Update a cost actual entry (`PATCH /api/v2/plans/{plan}/finance/cost-actuals/{id}`)
    Patch {
        /// Cost actual ID
        id: String,
        /// Linked WBS task ID
        #[arg(long)]
        wbs_task_id: Option<String>,
        /// Unlink WBS task
        #[arg(long, default_value_t = false)]
        clear_wbs_task_id: bool,
        /// Period start date (`YYYY-MM-DD`)
        #[arg(long)]
        period_start: Option<String>,
        /// Period end date (`YYYY-MM-DD`)
        #[arg(long)]
        period_end: Option<String>,
        /// Actual spend amount
        #[arg(long)]
        amount: Option<i64>,
        /// Note
        #[arg(long)]
        note: Option<String>,
        /// Clear note
        #[arg(long, default_value_t = false)]
        clear_note: bool,
    },
    /// Bulk replace cost actuals (`PUT /api/v2/plans/{plan}/finance/cost-actuals`)
    Put {
        /// Input JSON file path (`{"items": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete a cost actual entry (`DELETE /api/v2/plans/{plan}/finance/cost-actuals/{id}`)
    Rm {
        /// Cost actual ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan finance task-costs` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceTaskCostsAction {
    /// List direct costs per WBS task (`GET /api/v2/plans/{plan}/finance/task-costs`)
    Ls,
    /// Set direct cost for a WBS task (`POST /api/v2/plans/{plan}/finance/task-costs`)
    Set {
        /// WBS task ID
        #[arg(long)]
        wbs_task_id: String,
        /// Actual cost
        #[arg(long)]
        actual_cost: i64,
    },
    /// Bulk replace WBS task direct costs (`PUT /api/v2/plans/{plan}/finance/task-costs`)
    Put {
        /// Input JSON file path (`{"taskActualCosts": {"taskId": 1000}}` or `{"taskId": 1000}`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete direct cost for a WBS task (`DELETE /api/v2/plans/{plan}/finance/task-costs/{wbs_task_id}`)
    Rm {
        /// WBS task ID
        wbs_task_id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Canonical solution billing cycle (`once` | `monthly` | `yearly`), accepting legacy aliases `one_time` and `annual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SolutionBillingCycle {
    #[value(name = "once", alias = "one_time")]
    Once,
    Monthly,
    #[value(name = "yearly", alias = "annual")]
    Yearly,
}

impl SolutionBillingCycle {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Monthly => "monthly",
            Self::Yearly => "yearly",
        }
    }
}

/// Subcommands for `xplan finance solutions` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceSolutionsAction {
    /// List solution and cloud costs (`GET /api/v2/plans/{plan}/finance/solutions`)
    Ls,
    /// Create a solution cost entry (`POST /api/v2/plans/{plan}/finance/solutions`)
    Create {
        /// Solution name
        #[arg(long)]
        name: String,
        /// Unit cost
        #[arg(long)]
        unit_cost: i64,
        /// Optional entry ID
        #[arg(long)]
        id: Option<String>,
        /// Category (`software` | `saas` | `cloud` | `hardware` | `license`)
        #[arg(long, value_parser = ["software", "saas", "cloud", "hardware", "license"])]
        category: Option<String>,
        /// Vendor name
        #[arg(long, default_value = "")]
        vendor: String,
        /// Billing cycle (`once` | `monthly` | `yearly`)
        #[arg(long, value_enum)]
        billing_cycle: Option<SolutionBillingCycle>,
        /// Quantity
        #[arg(long)]
        quantity: Option<f64>,
        /// Total cost
        #[arg(long)]
        total_cost: Option<i64>,
        /// Start date (`YYYY-MM-DD`)
        #[arg(long)]
        start_date: Option<String>,
        /// End date (`YYYY-MM-DD`)
        #[arg(long)]
        end_date: Option<String>,
        /// Assigned resource ID
        #[arg(long)]
        assigned_resource_id: Option<String>,
        /// Status (`planned` | `contracted` | `active` | `terminated`)
        #[arg(long, value_parser = ["planned", "contracted", "active", "terminated"])]
        status: Option<String>,
        /// Notes
        #[arg(long)]
        notes: Option<String>,
    },
    /// Update a solution cost entry (`PATCH /api/v2/plans/{plan}/finance/solutions/{id}`)
    Patch {
        /// Solution ID
        id: String,
        /// Solution name
        #[arg(long)]
        name: Option<String>,
        /// Category (`software` | `saas` | `cloud` | `hardware` | `license`)
        #[arg(long, value_parser = ["software", "saas", "cloud", "hardware", "license"])]
        category: Option<String>,
        /// Vendor name
        #[arg(long)]
        vendor: Option<String>,
        /// Billing cycle (`once` | `monthly` | `yearly`)
        #[arg(long, value_enum)]
        billing_cycle: Option<SolutionBillingCycle>,
        /// Unit cost
        #[arg(long)]
        unit_cost: Option<i64>,
        /// Quantity
        #[arg(long)]
        quantity: Option<f64>,
        /// Total cost
        #[arg(long)]
        total_cost: Option<i64>,
        /// Start date (`YYYY-MM-DD`)
        #[arg(long)]
        start_date: Option<String>,
        /// End date (`YYYY-MM-DD`)
        #[arg(long)]
        end_date: Option<String>,
        /// Assigned resource ID
        #[arg(long)]
        assigned_resource_id: Option<String>,
        /// Status (`planned` | `contracted` | `active` | `terminated`)
        #[arg(long, value_parser = ["planned", "contracted", "active", "terminated"])]
        status: Option<String>,
        /// Notes
        #[arg(long)]
        notes: Option<String>,
    },
    /// Bulk replace solution costs (`PUT /api/v2/plans/{plan}/finance/solutions`)
    Put {
        /// Input JSON file path (`{"items": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete a solution cost entry (`DELETE /api/v2/plans/{plan}/finance/solutions/{id}`)
    Rm {
        /// Solution ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan finance assignment-rates` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceAssignmentRatesAction {
    /// List assignment billing rates (`GET /api/v2/plans/{plan}/finance/assignment-rates`)
    Ls,
    /// Set billing rate for an assignment (`PUT /api/v2/plans/{plan}/finance/assignment-rates/{assignment_id}`)
    Set {
        /// Assignment ID
        assignment_id: String,
        /// Monthly rate
        #[arg(long)]
        monthly_rate: Option<i64>,
        /// Daily rate
        #[arg(long)]
        daily_rate: Option<i64>,
        /// Billing rate
        #[arg(long)]
        billing_rate: Option<i64>,
    },
    /// Bulk replace assignment billing rates (`PUT /api/v2/plans/{plan}/finance/assignment-rates`)
    Put {
        /// Input JSON file path (`{"assignmentRates": {...}}` or `{...}`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete billing rate for an assignment (`DELETE /api/v2/plans/{plan}/finance/assignment-rates/{assignment_id}`)
    Rm {
        /// Assignment ID
        assignment_id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan finance` (all S4 sensitive, server enforces `cost.view`).
#[derive(Debug, Subcommand)]
pub(crate) enum FinanceAction {
    /// [S4] Get plan financial summary (`GET /api/v2/plans/{plan}/financials`)
    Summary,
    /// [S4] View and configure plan budget
    Budget {
        #[command(subcommand)]
        action: FinanceBudgetAction,
    },
    /// [S4] Manage period cost actuals
    CostActuals {
        #[command(subcommand)]
        action: FinanceCostActualsAction,
    },
    /// [S4] Manage direct costs per WBS task
    TaskCosts {
        #[command(subcommand)]
        action: FinanceTaskCostsAction,
    },
    /// [S4] Manage solution and cloud costs
    Solutions {
        #[command(subcommand)]
        action: FinanceSolutionsAction,
    },
    /// [S4] Manage assignment billing rates
    AssignmentRates {
        #[command(subcommand)]
        action: FinanceAssignmentRatesAction,
    },
}

pub(crate) fn execute_finance(
    action: &FinanceAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceAction::Summary => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/financials"))?;
            let human = format_human_summary("Financial summary (S4)", &resp);
            Ok((resp, human))
        }
        FinanceAction::Budget { action } => execute_budget(action, runtime),
        FinanceAction::CostActuals { action } => execute_cost_actuals(action, runtime),
        FinanceAction::TaskCosts { action } => execute_task_costs(action, runtime),
        FinanceAction::Solutions { action } => execute_solutions(action, runtime),
        FinanceAction::AssignmentRates { action } => execute_assignment_rates(action, runtime),
    }
}

fn execute_budget(
    action: &FinanceBudgetAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceBudgetAction::Get => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/financials"))?;
            let budget_view = json!({
                "planId": resp.get("planId").cloned().unwrap_or_else(|| json!(plan_id)),
                "budget": resp.get("budget").cloned().unwrap_or(Value::Null),
            });
            let human = format_human_summary("Plan budget (S4)", &budget_view);
            Ok((budget_view, human))
        }
        FinanceBudgetAction::Set {
            total_budget,
            target_labor_cost,
            target_solution_cost,
            target_expense_cost,
            contingency_cost,
            currency,
            cost_options,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("totalBudget".to_string(), json!(total_budget));
            body.insert("targetLaborCost".to_string(), json!(target_labor_cost));
            body.insert(
                "targetSolutionCost".to_string(),
                json!(target_solution_cost),
            );
            body.insert("targetExpenseCost".to_string(), json!(target_expense_cost));
            body.insert("contingencyCost".to_string(), json!(contingency_cost));
            if let Some(v) = currency {
                body.insert("currency".to_string(), json!(v));
            }
            if let Some(raw) = cost_options {
                body.insert(
                    "costOptions".to_string(),
                    parse_inline_json(raw, "--cost-options")?,
                );
            }
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/financials/budget"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Plan budget saved (S4)", &resp);
            Ok((resp, human))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn execute_cost_actuals(
    action: &FinanceCostActualsAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceCostActualsAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp =
                client.get_json(&format!("/api/v2/plans/{plan_seg}/finance/cost-actuals"))?;
            let human = format_human_summary("Cost actuals (S4)", &resp);
            Ok((resp, human))
        }
        FinanceCostActualsAction::Create {
            period_start,
            period_end,
            amount,
            id,
            wbs_task_id,
            note,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("periodStart".to_string(), json!(period_start));
            body.insert("periodEnd".to_string(), json!(period_end));
            body.insert("amount".to_string(), json!(amount));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = wbs_task_id {
                body.insert("wbsTaskId".to_string(), json!(v));
            }
            if let Some(v) = note {
                body.insert("note".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/finance/cost-actuals"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Cost actual created (S4)", &resp);
            Ok((resp, human))
        }
        FinanceCostActualsAction::Patch {
            id,
            wbs_task_id,
            clear_wbs_task_id,
            period_start,
            period_end,
            amount,
            note,
            clear_note,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if *clear_wbs_task_id {
                body.insert("wbsTaskId".to_string(), Value::Null);
            } else if let Some(v) = wbs_task_id {
                body.insert("wbsTaskId".to_string(), json!(v));
            }
            if let Some(v) = period_start {
                body.insert("periodStart".to_string(), json!(v));
            }
            if let Some(v) = period_end {
                body.insert("periodEnd".to_string(), json!(v));
            }
            if let Some(v) = amount {
                body.insert("amount".to_string(), json!(v));
            }
            if *clear_note {
                body.insert("note".to_string(), Value::Null);
            } else if let Some(v) = note {
                body.insert("note".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "finance cost-actuals patch")?;
            let resp = client.patch_json(
                &format!("/api/v2/plans/{plan_seg}/finance/cost-actuals/{id_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Cost actual updated (S4)", &resp);
            Ok((resp, human))
        }
        FinanceCostActualsAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw =
                read_json_input(file.as_deref(), data.as_deref(), "finance cost-actuals put")?;
            let body = normalize_batch_array(raw, "items", "finance cost-actuals put")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/finance/cost-actuals"),
                &body,
            )?;
            let human = format_human_summary("Cost actuals bulk saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceCostActualsAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("finance cost-actuals rm {id}"),
                &format!("Confirm deletion with: xplan finance cost-actuals rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{plan_seg}/finance/cost-actuals/{id_seg}"
            ))?;
            let human = format_human_summary("Cost actual deleted (S4)", &resp);
            Ok((resp, human))
        }
    }
}

fn execute_task_costs(
    action: &FinanceTaskCostsAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceTaskCostsAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/finance/task-costs"))?;
            let human = format_human_summary("Task direct costs (S4)", &resp);
            Ok((resp, human))
        }
        FinanceTaskCostsAction::Set {
            wbs_task_id,
            actual_cost,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let body = json!({
                "wbsTaskId": wbs_task_id,
                "actualCost": actual_cost,
            });
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/finance/task-costs"),
                Some(&body),
            )?;
            let human = format_human_summary("Task direct cost saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceTaskCostsAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "finance task-costs put")?;
            let body = normalize_batch_map(raw, "taskActualCosts", "finance task-costs put")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/finance/task-costs"),
                &body,
            )?;
            let human = format_human_summary("Task direct costs bulk saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceTaskCostsAction::Rm { wbs_task_id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("finance task-costs rm {wbs_task_id}"),
                &format!("Confirm deletion with: xplan finance task-costs rm {wbs_task_id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let task_seg = encode_path_segment(wbs_task_id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{plan_seg}/finance/task-costs/{task_seg}"
            ))?;
            let human = format_human_summary("Task direct cost deleted (S4)", &resp);
            Ok((resp, human))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn execute_solutions(
    action: &FinanceSolutionsAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceSolutionsAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/finance/solutions"))?;
            let human = format_human_summary("Solution costs (S4)", &resp);
            Ok((resp, human))
        }
        FinanceSolutionsAction::Create {
            name,
            unit_cost,
            id,
            category,
            vendor,
            billing_cycle,
            quantity,
            total_cost,
            start_date,
            end_date,
            assigned_resource_id,
            status,
            notes,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("name".to_string(), json!(name));
            body.insert("vendor".to_string(), json!(vendor));
            body.insert("unitCost".to_string(), json!(unit_cost));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = category {
                body.insert("category".to_string(), json!(v));
            }
            if let Some(v) = billing_cycle {
                body.insert("billingCycle".to_string(), json!(v.as_str()));
            }
            if let Some(v) = quantity {
                body.insert("quantity".to_string(), json!(v));
            }
            if let Some(v) = total_cost {
                body.insert("totalCost".to_string(), json!(v));
            }
            if let Some(v) = start_date {
                body.insert("startDate".to_string(), json!(v));
            }
            if let Some(v) = end_date {
                body.insert("endDate".to_string(), json!(v));
            }
            if let Some(v) = assigned_resource_id {
                body.insert("assignedResourceId".to_string(), json!(v));
            }
            if let Some(v) = status {
                body.insert("status".to_string(), json!(v));
            }
            if let Some(v) = notes {
                body.insert("notes".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/finance/solutions"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Solution cost created (S4)", &resp);
            Ok((resp, human))
        }
        FinanceSolutionsAction::Patch {
            id,
            name,
            category,
            vendor,
            billing_cycle,
            unit_cost,
            quantity,
            total_cost,
            start_date,
            end_date,
            assigned_resource_id,
            status,
            notes,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = name {
                body.insert("name".to_string(), json!(v));
            }
            if let Some(v) = category {
                body.insert("category".to_string(), json!(v));
            }
            if let Some(v) = vendor {
                body.insert("vendor".to_string(), json!(v));
            }
            if let Some(v) = billing_cycle {
                body.insert("billingCycle".to_string(), json!(v.as_str()));
            }
            if let Some(v) = unit_cost {
                body.insert("unitCost".to_string(), json!(v));
            }
            if let Some(v) = quantity {
                body.insert("quantity".to_string(), json!(v));
            }
            if let Some(v) = total_cost {
                body.insert("totalCost".to_string(), json!(v));
            }
            if let Some(v) = start_date {
                body.insert("startDate".to_string(), json!(v));
            }
            if let Some(v) = end_date {
                body.insert("endDate".to_string(), json!(v));
            }
            if let Some(v) = assigned_resource_id {
                body.insert("assignedResourceId".to_string(), json!(v));
            }
            if let Some(v) = status {
                body.insert("status".to_string(), json!(v));
            }
            if let Some(v) = notes {
                body.insert("notes".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "finance solutions patch")?;
            let resp = client.patch_json(
                &format!("/api/v2/plans/{plan_seg}/finance/solutions/{id_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Solution cost updated (S4)", &resp);
            Ok((resp, human))
        }
        FinanceSolutionsAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "finance solutions put")?;
            let body = normalize_batch_array(raw, "items", "finance solutions put")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/finance/solutions"),
                &body,
            )?;
            let human = format_human_summary("Solution costs bulk saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceSolutionsAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("finance solutions rm {id}"),
                &format!("Confirm deletion with: xplan finance solutions rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{plan_seg}/finance/solutions/{id_seg}"
            ))?;
            let human = format_human_summary("Solution cost deleted (S4)", &resp);
            Ok((resp, human))
        }
    }
}

fn execute_assignment_rates(
    action: &FinanceAssignmentRatesAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        FinanceAssignmentRatesAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!(
                "/api/v2/plans/{plan_seg}/finance/assignment-rates"
            ))?;
            let human = format_human_summary("Assignment rates (S4)", &resp);
            Ok((resp, human))
        }
        FinanceAssignmentRatesAction::Set {
            assignment_id,
            monthly_rate,
            daily_rate,
            billing_rate,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let assign_seg = encode_path_segment(assignment_id)?;
            let mut body = Map::new();
            if let Some(v) = monthly_rate {
                body.insert("monthlyRate".to_string(), json!(v));
            }
            if let Some(v) = daily_rate {
                body.insert("dailyRate".to_string(), json!(v));
            }
            if let Some(v) = billing_rate {
                body.insert("billingRate".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "finance assignment-rates set")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/finance/assignment-rates/{assign_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Assignment rate saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceAssignmentRatesAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(
                file.as_deref(),
                data.as_deref(),
                "finance assignment-rates put",
            )?;
            let body = normalize_batch_map(raw, "assignmentRates", "finance assignment-rates put")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/finance/assignment-rates"),
                &body,
            )?;
            let human = format_human_summary("Assignment rates bulk saved (S4)", &resp);
            Ok((resp, human))
        }
        FinanceAssignmentRatesAction::Rm { assignment_id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("finance assignment-rates rm {assignment_id}"),
                &format!(
                    "Confirm deletion with: xplan finance assignment-rates rm {assignment_id} --yes"
                ),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let assign_seg = encode_path_segment(assignment_id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{plan_seg}/finance/assignment-rates/{assign_seg}"
            ))?;
            let human = format_human_summary("Assignment rate deleted (S4)", &resp);
            Ok((resp, human))
        }
    }
}
